// Package ladder turns advertisements into endpoints to probe, and probe
// results into delivery-ladder levels.
package ladder

import (
	"crypto/sha1"
	"encoding/hex"
	"net"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/davidrxyang/http3-scan/internal/altsvc"
	"github.com/davidrxyang/http3-scan/internal/fetch"
	"github.com/davidrxyang/http3-scan/internal/record"
)

// Advertisement flags.
const (
	FlagDraftALPN         = "draft_alpn"           // h3-NN token (IETF draft)
	FlagGQUIC             = "gquic_alpn"           // h3-Q050, h3-T051: Google QUIC versions
	FlagDraftOnly         = "draft_only"           // origin advertises no plain h3, only draft or gQUIC tokens
	FlagMixedModes        = "https_rr_mixed_modes" // AliasMode and ServiceMode records in one RRset
	FlagAltSvcMalformed   = "altsvc_malformed"     // some Alt-Svc value failed to parse
	FlagAltHost           = "altsvc_alt_host"      // alternative names a different host
	FlagAltAddrUnresolved = "alt_host_unresolved"  // no A/AAAA for the host to connect to
	FlagAlias             = "https_rr_alias"       // reached through an AliasMode record
	FlagHintOnly          = "https_rr_hint_only"   // target had no A (or AAAA) records, used the hint
	FlagHintMismatch      = "https_rr_hint_mismatch"
	FlagPortDisagree      = "signals_port_disagree" // Alt-Svc and HTTPS RR h3 ports differ
	FlagALPNDisagree      = "signals_alpn_disagree" // Alt-Svc and HTTPS RR h3 tokens differ
)

// SkipRobots is the skip reason for an endpoint whose request URL robots.txt
// disallows.
const SkipRobots = "robots_txt"

// IsH3 reports whether an ALPN token is h3, an h3 draft, or gQUIC over h3.
func IsH3(alpn string) bool { return alpn == "h3" || strings.HasPrefix(alpn, "h3-") }

// IsGQUIC reports whether a token names a Google QUIC version (h3-Q050,
// h3-T051) rather than an IETF draft.
func IsGQUIC(alpn string) bool {
	return strings.HasPrefix(alpn, "h3-Q") || strings.HasPrefix(alpn, "h3-T")
}

// origin is one origin seen for a domain.
type origin struct {
	name       string // scheme://host[:port]
	host       string
	port       int
	requestURL string
	altSvc     *altsvc.Result
	robots     bool // robots.txt disallows requestURL, so it is not requested over HTTP/3 either
}

// Options controls endpoint building.
type Options struct {
	IPv6        bool // probe IPv6 addresses; otherwise mark them skipped
	ProbeDrafts bool // probe h3-NN tokens; quic-go only speaks QUIC v1/v2, so off by default
}

// Endpoints builds the probe list for one domain from its baseline fetch and
// the DNS data (keyed by host).
func Endpoints(f record.Fetch, dnsByHost map[string]record.HostDNS, opt Options) []record.Endpoint {
	var eps []record.Endpoint
	for _, o := range origins(f) {
		var alt, rr []record.Endpoint
		var flags []string

		if o.altSvc != nil {
			if o.altSvc.Malformed() {
				flags = append(flags, FlagAltSvcMalformed)
			}
			for _, e := range o.altSvc.Entries {
				if !IsH3(e.ALPN) {
					continue
				}
				host := e.Host
				if host == "" {
					host = o.host
				} else if !strings.EqualFold(host, o.host) {
					flags = appendUniq(flags, FlagAltHost)
				}
				host = strings.Trim(host, "[]")
				v4, v6 := addrs(host, dnsByHost)
				alt = append(alt, expand(f.Target, o, record.SourceAltSvc, e.ALPN, host, e.Port, v4, v6, opt)...)
			}
		}

		if o.port == 443 {
			if h, ok := dnsByHost[o.host]; ok {
				var rrFlags []string
				rr, rrFlags = httpsEndpoints(f.Target, o, h, dnsByHost, opt)
				flags = append(flags, rrFlags...)
			}
		}

		if len(alt) == 0 && len(rr) == 0 {
			continue
		}
		signals := "both"
		switch {
		case len(rr) == 0:
			signals = "altsvc_only"
		case len(alt) == 0:
			signals = "https_rr_only"
		default:
			if !slices.Equal(ports(alt), ports(rr)) {
				flags = append(flags, FlagPortDisagree)
			}
			// Only h3 itself counts; extra draft tokens are flagged separately.
			if slices.Contains(alpns(alt), "h3") != slices.Contains(alpns(rr), "h3") {
				flags = append(flags, FlagALPNDisagree)
			}
		}
		all := append(alt, rr...)
		if !slices.Contains(alpns(all), "h3") {
			flags = append(flags, FlagDraftOnly)
		}
		for i := range all {
			all[i].Signals = signals
			all[i].Flags = append(slices.Clone(flags), all[i].Flags...)
			switch {
			case IsGQUIC(all[i].ALPN):
				all[i].Flags = append(all[i].Flags, FlagGQUIC)
			case all[i].ALPN != "h3":
				all[i].Flags = append(all[i].Flags, FlagDraftALPN)
			}
			sort.Strings(all[i].Flags)
			all[i].Flags = slices.Compact(all[i].Flags)
			if o.robots {
				all[i].Skip = SkipRobots
			}
		}
		eps = append(eps, all...)
	}
	return dedupe(eps)
}

// dedupe merges endpoints with the same ID, e.g. two Alt-Svc entries for the
// same alternative that differ only in "ma", or two ServiceMode records with
// the same target. Flags are merged; the first row is kept.
func dedupe(eps []record.Endpoint) []record.Endpoint {
	at := map[string]int{}
	var out []record.Endpoint
	for _, e := range eps {
		i, ok := at[e.ID]
		if !ok {
			at[e.ID] = len(out)
			out = append(out, e)
			continue
		}
		f := append(out[i].Flags, e.Flags...)
		sort.Strings(f)
		out[i].Flags = slices.Compact(f)
	}
	return out
}

// origins lists the https origins for a domain: the domain itself plus every
// redirect hop, each with the Alt-Svc header from its first response.
func origins(f record.Fetch) []origin {
	seen := map[string]bool{}
	var out []origin
	add := func(rawURL string, as *altsvc.Result, robots bool) {
		u, err := url.Parse(rawURL)
		if err != nil || u.Scheme != "https" {
			return
		}
		name := fetch.Origin(u)
		if seen[name] {
			return
		}
		seen[name] = true
		port := 443
		if p := u.Port(); p != "" {
			port, _ = strconv.Atoi(p)
		}
		out = append(out, origin{name: name, host: strings.ToLower(u.Hostname()), port: port, requestURL: rawURL, altSvc: as, robots: robots})
	}
	for i := range f.Hops {
		h := &f.Hops[i]
		var as *altsvc.Result
		if len(h.AltSvcRaw) > 0 {
			as = &h.AltSvc
		}
		if h.Error != "" && h.Status == 0 {
			as = nil
		}
		add(h.URL, as, h.Error == fetch.ErrRobots)
	}
	add("https://"+f.Domain+"/", nil, false) // no response: HTTPS RR only
	return out
}

// httpsEndpoints follows the HTTPS records of o.host (RFC 9460).
func httpsEndpoints(t record.Target, o origin, h record.HostDNS, dnsByHost map[string]record.HostDNS, opt Options) ([]record.Endpoint, []string) {
	var flags []string
	recs := h.HTTPS
	owner := o.host
	// Follow AliasMode records (priority 0) a few levels. RRset order is
	// arbitrary, so look at every record; if AliasMode and ServiceMode are
	// mixed, the ServiceMode records are ignored (RFC 9460, Section 2.4.2).
	for depth := 0; depth < 4; depth++ {
		i := slices.IndexFunc(recs, func(r record.HTTPSRecord) bool { return r.Priority == 0 })
		if i < 0 {
			break
		}
		flags = appendUniq(flags, FlagAlias)
		if len(recs) > 1 {
			flags = appendUniq(flags, FlagMixedModes)
		}
		target := recs[i].Target
		if target == "." || target == "" {
			return nil, flags // "." alias means no service
		}
		next, ok := dnsByHost[strings.ToLower(target)]
		if !ok {
			return nil, flags
		}
		owner, recs = next.Host, next.HTTPS
	}

	var eps []record.Endpoint
	for _, r := range recs {
		if r.Priority == 0 {
			continue
		}
		target := r.Target
		if target == "." || target == "" {
			target = owner
		}
		port := r.Port
		if port == 0 {
			port = o.port
		}
		v4, v6 := addrs(target, dnsByHost)
		var f []string
		v4, f = withHints(v4, r.IPv4Hint)
		flags = appendUniq(flags, f...)
		v6, f = withHints(v6, r.IPv6Hint)
		flags = appendUniq(flags, f...)
		for _, a := range r.ALPN {
			if IsH3(a) {
				eps = append(eps, expand(t, o, record.SourceHTTPSRR, a, target, port, v4, v6, opt)...)
			}
		}
	}
	return eps, flags
}

// withHints uses the hint addresses when DNS gave none, and flags hints that
// disagree with DNS.
func withHints(dns, hints []string) ([]string, []string) {
	switch {
	case len(hints) == 0:
		return dns, nil
	case len(dns) == 0:
		return hints, []string{FlagHintOnly}
	case !sameSet(dns, hints):
		return dns, []string{FlagHintMismatch}
	}
	return dns, nil
}

// SkipReason says why an endpoint should not be probed under opt, or "".
func SkipReason(e record.Endpoint, opt Options) string {
	switch {
	case e.Family == "none":
		return "no_address"
	case IsGQUIC(e.ALPN):
		return "gquic_alpn" // quic-go cannot speak Google QUIC
	case e.ALPN != "h3" && !opt.ProbeDrafts:
		return "draft_alpn"
	case e.Family == "ipv6" && !opt.IPv6:
		return "no_ipv6"
	}
	return ""
}

// expand makes one endpoint per address.
func expand(t record.Target, o origin, source, alpn, host string, port int, v4, v6 []string, opt Options) []record.Endpoint {
	base := record.Endpoint{
		Target:     t,
		Origin:     o.name,
		OriginHost: o.host,
		RequestURL: o.requestURL,
		Source:     source,
		ALPN:       alpn,
		AltHost:    host,
		Port:       port,
	}
	if len(v4) == 0 && len(v6) == 0 {
		e := base
		e.Family = "none"
		e.Skip = "no_address"
		e.Flags = []string{FlagAltAddrUnresolved}
		e.ID = id(e)
		return []record.Endpoint{e}
	}
	var out []record.Endpoint
	for _, a := range v4 {
		e := base
		e.Address, e.Family = a, "ipv4"
		e.Skip = SkipReason(e, opt)
		e.ID = id(e)
		out = append(out, e)
	}
	for _, a := range v6 {
		e := base
		e.Address, e.Family = a, "ipv6"
		e.Skip = SkipReason(e, opt)
		e.ID = id(e)
		out = append(out, e)
	}
	return out
}

func addrs(host string, dnsByHost map[string]record.HostDNS) (v4, v6 []string) {
	if ip := net.ParseIP(host); ip != nil {
		if ip.To4() != nil {
			return []string{ip.String()}, nil
		}
		return nil, []string{ip.String()}
	}
	h, ok := dnsByHost[strings.ToLower(host)]
	if !ok {
		return nil, nil
	}
	return h.A, h.AAAA
}

func id(e record.Endpoint) string {
	s := strings.Join([]string{e.Domain, e.Origin, e.Source, e.ALPN, e.AltHost, strconv.Itoa(e.Port), e.Address}, "|")
	sum := sha1.Sum([]byte(s))
	return hex.EncodeToString(sum[:8])
}

func ports(eps []record.Endpoint) []int {
	var out []int
	for _, e := range eps {
		if e.ALPN == "h3" && !slices.Contains(out, e.Port) {
			out = append(out, e.Port)
		}
	}
	slices.Sort(out)
	return out
}

func alpns(eps []record.Endpoint) []string {
	var out []string
	for _, e := range eps {
		if !slices.Contains(out, e.ALPN) {
			out = append(out, e.ALPN)
		}
	}
	slices.Sort(out)
	return out
}

func sameSet(a, b []string) bool {
	a, b = slices.Clone(a), slices.Clone(b)
	slices.Sort(a)
	slices.Sort(b)
	return slices.Equal(slices.Compact(a), slices.Compact(b))
}

func appendUniq(s []string, vs ...string) []string {
	for _, v := range vs {
		if !slices.Contains(s, v) {
			s = append(s, v)
		}
	}
	return s
}
