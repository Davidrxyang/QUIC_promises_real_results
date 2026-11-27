// Package vantage records where a run was made from: public addresses, ASN,
// resolver and local network settings. Everything is looked up through DNS
// (Cloudflare's whoami and Team Cymru's IP-to-ASN), so no web service is
// contacted.
package vantage

import (
	"fmt"
	"net"
	"os"
	"runtime"
	"runtime/debug"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// ToolVersion is bumped when probing or classification behavior changes.
const ToolVersion = "0.4"

// Info describes the vantage point at one moment.
type Info struct {
	Label       string            `json:"label"`
	Stage       string            `json:"stage"`
	Time        time.Time         `json:"time"`
	Hostname    string            `json:"hostname"`
	ToolVersion string            `json:"tool_version"`
	VCS         string            `json:"vcs,omitempty"` // git revision, if built in a checkout
	GoVersion   string            `json:"go_version"`
	Resolver    string            `json:"resolver"`
	LocalAddrs  []string          `json:"local_addrs,omitempty"`
	MTU         map[string]int    `json:"mtu,omitempty"` // up, non-loopback interfaces
	PublicIPv4  string            `json:"public_ipv4,omitempty"`
	PublicIPv6  string            `json:"public_ipv6,omitempty"`
	ASN4        string            `json:"asn_v4,omitempty"` // Team Cymru TXT answer
	ASN6        string            `json:"asn_v6,omitempty"`
	IPv6        bool              `json:"ipv6"` // public IPv6 lookup over IPv6 worked
	Errors      map[string]string `json:"errors,omitempty"`
}

// Collect gathers the vantage details. resolver is host:port of the
// recursive resolver the run uses.
func Collect(label, stage, resolver string) Info {
	in := Info{
		Label:       label,
		Stage:       stage,
		Time:        time.Now().UTC(),
		ToolVersion: ToolVersion,
		GoVersion:   runtime.Version(),
		Resolver:    resolver,
		MTU:         map[string]int{},
		Errors:      map[string]string{},
	}
	in.Hostname, _ = os.Hostname()
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, s := range bi.Settings {
			if s.Key == "vcs.revision" {
				in.VCS = s.Value
			}
		}
	}
	if ifs, err := net.Interfaces(); err == nil {
		for _, ifc := range ifs {
			if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
				continue
			}
			in.MTU[ifc.Name] = ifc.MTU
			addrs, _ := ifc.Addrs()
			for _, a := range addrs {
				in.LocalAddrs = append(in.LocalAddrs, ifc.Name+" "+a.String())
			}
		}
	}

	var err error
	if in.PublicIPv4, err = whoami("1.1.1.1:53"); err != nil {
		in.Errors["public_ipv4"] = err.Error()
	}
	if in.PublicIPv6, err = whoami("[2606:4700:4700::1111]:53"); err != nil {
		in.Errors["public_ipv6"] = err.Error()
	}
	in.IPv6 = in.PublicIPv6 != ""
	if in.PublicIPv4 != "" {
		if in.ASN4, err = cymru(in.PublicIPv4, resolver); err != nil {
			in.Errors["asn_v4"] = err.Error()
		}
	}
	if in.PublicIPv6 != "" {
		if in.ASN6, err = cymru(in.PublicIPv6, resolver); err != nil {
			in.Errors["asn_v6"] = err.Error()
		}
	}
	if len(in.Errors) == 0 {
		in.Errors = nil
	}
	return in
}

// whoami asks Cloudflare's resolver which address the query came from.
func whoami(server string) (string, error) {
	m := new(dns.Msg)
	m.SetQuestion("whoami.cloudflare.", dns.TypeTXT)
	m.Question[0].Qclass = dns.ClassCHAOS
	c := &dns.Client{Timeout: 3 * time.Second}
	resp, _, err := c.Exchange(m, server)
	if err != nil {
		return "", err
	}
	for _, rr := range resp.Answer {
		if t, ok := rr.(*dns.TXT); ok && len(t.Txt) > 0 {
			return t.Txt[0], nil
		}
	}
	return "", fmt.Errorf("no TXT answer (rcode %s)", dns.RcodeToString[resp.Rcode])
}

// cymru maps an address to "ASN | prefix | CC | registry | date" through
// Team Cymru's DNS interface.
func cymru(ip, resolver string) (string, error) {
	addr := net.ParseIP(ip)
	if addr == nil {
		return "", fmt.Errorf("bad address %q", ip)
	}
	var name string
	if v4 := addr.To4(); v4 != nil {
		name = fmt.Sprintf("%d.%d.%d.%d.origin.asn.cymru.com.", v4[3], v4[2], v4[1], v4[0])
	} else {
		rev, err := dns.ReverseAddr(addr.String()) // x.x....ip6.arpa.
		if err != nil {
			return "", err
		}
		name = strings.TrimSuffix(rev, "ip6.arpa.") + "origin6.asn.cymru.com."
	}
	m := new(dns.Msg)
	m.SetQuestion(name, dns.TypeTXT)
	c := &dns.Client{Timeout: 3 * time.Second}
	resp, _, err := c.Exchange(m, resolver)
	if err != nil {
		return "", err
	}
	for _, rr := range resp.Answer {
		if t, ok := rr.(*dns.TXT); ok && len(t.Txt) > 0 {
			return strings.Join(t.Txt, ""), nil
		}
	}
	return "", fmt.Errorf("no TXT answer (rcode %s)", dns.RcodeToString[resp.Rcode])
}
