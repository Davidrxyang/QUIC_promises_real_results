// Package dnsq queries A, AAAA and HTTPS records through one recursive resolver.
package dnsq

import (
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/davidrxyang/http3-scan/internal/record"
)

// Resolver sends queries to a single recursive resolver.
type Resolver struct {
	Server  string // host:port
	Timeout time.Duration
	Tries   int
}

// SystemResolver returns a Resolver for the first nameserver in
// /etc/resolv.conf.
func SystemResolver() (*Resolver, error) {
	cfg, err := dns.ClientConfigFromFile("/etc/resolv.conf")
	if err != nil {
		return nil, err
	}
	if len(cfg.Servers) == 0 {
		return nil, fmt.Errorf("no nameserver in /etc/resolv.conf")
	}
	return &Resolver{Server: net.JoinHostPort(cfg.Servers[0], cfg.Port), Timeout: 3 * time.Second, Tries: 3}, nil
}

// Query sends one query, retrying on timeout and falling back to TCP on
// truncation.
func (r *Resolver) Query(name string, qtype uint16) (*dns.Msg, error) {
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), qtype)
	m.SetEdns0(1232, false)

	c := &dns.Client{Timeout: r.Timeout}
	var err error
	for i := 0; i < max(r.Tries, 1); i++ {
		var resp *dns.Msg
		resp, _, err = c.Exchange(m, r.Server)
		if err != nil {
			continue
		}
		if resp.Truncated {
			tc := &dns.Client{Net: "tcp", Timeout: r.Timeout}
			resp, _, err = tc.Exchange(m, r.Server)
			if err != nil {
				continue
			}
		}
		return resp, nil
	}
	return nil, err
}

// Host queries A, AAAA and HTTPS for host.
func (r *Resolver) Host(host string) record.HostDNS {
	out := record.HostDNS{Host: host, Time: time.Now().UTC(), Lookups: map[string]record.Lookup{}}

	if resp, ok := r.lookup(&out, host, dns.TypeA); ok {
		for _, rr := range resp.Answer {
			switch v := rr.(type) {
			case *dns.CNAME:
				out.CNAMEs = append(out.CNAMEs, strings.TrimSuffix(v.Target, "."))
			case *dns.A:
				out.A = append(out.A, v.A.String())
			}
		}
	}
	if resp, ok := r.lookup(&out, host, dns.TypeAAAA); ok {
		for _, rr := range resp.Answer {
			if v, ok := rr.(*dns.AAAA); ok {
				out.AAAA = append(out.AAAA, v.AAAA.String())
			}
		}
	}
	if resp, ok := r.lookup(&out, host, dns.TypeHTTPS); ok {
		for _, rr := range resp.Answer {
			if v, ok := rr.(*dns.HTTPS); ok {
				out.HTTPS = append(out.HTTPS, convertHTTPS(v))
			}
		}
	}
	return out
}

// Addrs returns the A and AAAA addresses of host.
func (r *Resolver) Addrs(host string) (v4, v6 []string) {
	h := r.Host(host)
	return h.A, h.AAAA
}

func (r *Resolver) lookup(out *record.HostDNS, host string, qtype uint16) (*dns.Msg, bool) {
	name := dns.TypeToString[qtype]
	resp, err := r.Query(host, qtype)
	if err != nil {
		out.Lookups[name] = record.Lookup{Error: err.Error()}
		return nil, false
	}
	out.Lookups[name] = record.Lookup{Rcode: dns.RcodeToString[resp.Rcode]}
	return resp, resp.Rcode == dns.RcodeSuccess
}

func convertHTTPS(v *dns.HTTPS) record.HTTPSRecord {
	rec := record.HTTPSRecord{
		Priority: v.Priority,
		Target:   v.Target,
		Raw:      v.String(),
	}
	if rec.Target != "." {
		rec.Target = strings.TrimSuffix(rec.Target, ".")
	}
	for _, kv := range v.Value {
		switch p := kv.(type) {
		case *dns.SVCBAlpn:
			rec.ALPN = append(rec.ALPN, p.Alpn...)
		case *dns.SVCBNoDefaultAlpn:
			rec.NoDefaultALPN = true
		case *dns.SVCBPort:
			rec.Port = int(p.Port)
		case *dns.SVCBIPv4Hint:
			for _, ip := range p.Hint {
				rec.IPv4Hint = append(rec.IPv4Hint, ip.String())
			}
		case *dns.SVCBIPv6Hint:
			for _, ip := range p.Hint {
				rec.IPv6Hint = append(rec.IPv6Hint, ip.String())
			}
		case *dns.SVCBECHConfig:
			rec.ECH = true
		}
	}
	return rec
}
