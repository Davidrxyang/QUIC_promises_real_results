package ladder

import (
	"slices"
	"testing"

	"github.com/davidrxyang/http3-scan/internal/altsvc"
	"github.com/davidrxyang/http3-scan/internal/fetch"
	"github.com/davidrxyang/http3-scan/internal/record"
)

func fetchWith(altSvc string) record.Fetch {
	hops := []record.Hop{
		{URL: "https://example.com/", Origin: "https://example.com", Status: 301, Location: "https://www.example.com/"},
		{URL: "https://www.example.com/", Origin: "https://www.example.com", Status: 200},
	}
	if altSvc != "" {
		hops[1].AltSvcRaw = []string{altSvc}
		hops[1].AltSvc = altsvc.ParseString(altSvc)
	}
	return record.Fetch{
		Target:      record.Target{Domain: "example.com", Tier: record.TierTop},
		Hops:        hops,
		FinalURL:    "https://www.example.com/",
		FinalStatus: 200,
		Title:       "Example",
	}
}

func TestEndpointsBothSignals(t *testing.T) {
	f := fetchWith(`h3=":443", h3-29=":443"`)
	dns := map[string]record.HostDNS{
		"example.com": {Host: "example.com", A: []string{"192.0.2.1"}},
		"www.example.com": {Host: "www.example.com", A: []string{"192.0.2.2"}, AAAA: []string{"2001:db8::2"},
			HTTPS: []record.HTTPSRecord{{Priority: 1, Target: ".", ALPN: []string{"h2", "h3"}, Port: 8443}}},
	}
	eps := Endpoints(f, dns, Options{})

	var probed, skipped int
	for _, e := range eps {
		if e.Origin != "https://www.example.com" {
			t.Errorf("unexpected origin %s", e.Origin)
		}
		if e.Signals != "both" {
			t.Errorf("signals = %s", e.Signals)
		}
		if !slices.Contains(e.Flags, FlagPortDisagree) {
			t.Errorf("missing port disagreement flag: %v", e.Flags)
		}
		if e.Skip == "" {
			probed++
			if e.Address != "192.0.2.2" {
				t.Errorf("probed address %s", e.Address)
			}
		} else {
			skipped++
		}
	}
	// h3 via Alt-Svc and HTTPS RR on IPv4; skipped: IPv6 x3 and h3-29 IPv4.
	if probed != 2 || skipped != 4 {
		t.Errorf("probed %d skipped %d; endpoints %+v", probed, skipped, eps)
	}
}

func TestEndpointsAliasAndHints(t *testing.T) {
	f := fetchWith("")
	dns := map[string]record.HostDNS{
		"example.com": {Host: "example.com",
			HTTPS: []record.HTTPSRecord{{Priority: 0, Target: "cdn.example.net"}}},
		"cdn.example.net": {Host: "cdn.example.net",
			HTTPS: []record.HTTPSRecord{{Priority: 1, Target: ".", ALPN: []string{"h3"}, IPv4Hint: []string{"198.51.100.1"}}}},
	}
	eps := Endpoints(f, dns, Options{})
	if len(eps) != 1 {
		t.Fatalf("got %+v", eps)
	}
	e := eps[0]
	if e.Origin != "https://example.com" || e.AltHost != "cdn.example.net" || e.Address != "198.51.100.1" || e.Signals != "https_rr_only" {
		t.Errorf("got %+v", e)
	}
	for _, fl := range []string{FlagAlias, FlagHintOnly} {
		if !slices.Contains(e.Flags, fl) {
			t.Errorf("missing %s in %v", fl, e.Flags)
		}
	}
}

func TestClassify(t *testing.T) {
	f := fetchWith(`h3=":443"`)
	ep := record.Endpoint{RequestURL: "https://www.example.com/"}
	tests := []struct {
		a     record.Attempt
		level int
	}{
		{record.Attempt{Stage: record.StageUDP}, 0},
		{record.Attempt{Stage: record.StageQUIC}, 1},
		{record.Attempt{Stage: record.StageALPN}, 1},
		{record.Attempt{Stage: record.StageCert}, 2},
		{record.Attempt{Stage: record.StageHTTP}, 3},
		{record.Attempt{Stage: record.StageDone, HTTPStatus: 403}, 4},
		{record.Attempt{Stage: record.StageDone, HTTPStatus: 200, Title: "Example"}, 5},
		{record.Attempt{Stage: record.StageSkipped}, -1},
		{record.Attempt{Stage: record.StageLocal}, -1},
		{record.Attempt{}, -1}, // empty result must not count as a response
	}
	for _, tt := range tests {
		c := Classify(record.Probe{Endpoint: ep, Result: tt.a}, &f)
		if c.Level != tt.level {
			t.Errorf("%s/%d: level %d, want %d (%s)", tt.a.Stage, tt.a.HTTPStatus, c.Level, tt.level, c.Reason)
		}
	}

	// A redirect hop matches only if the redirect target matches.
	redir := record.Endpoint{RequestURL: "https://example.com/"}
	c := Classify(record.Probe{Endpoint: redir, Result: record.Attempt{Stage: record.StageDone, HTTPStatus: 301, HTTPLocation: "https://www.example.com/"}}, &f)
	if c.Level != 5 {
		t.Errorf("matching redirect: level %d (%s)", c.Level, c.Reason)
	}
	c = Classify(record.Probe{Endpoint: redir, Result: record.Attempt{Stage: record.StageDone, HTTPStatus: 301, HTTPLocation: "https://other.example/"}}, &f)
	if c.Level != 4 || c.Reason != "redirect_differs" {
		t.Errorf("different redirect: level %d (%s)", c.Level, c.Reason)
	}
}

func TestSameTarget(t *testing.T) {
	same := [][2]string{
		{"", ""},
		{"https://a.example/x?t=1", "https://a.example/x?t=2"},
		{"https://A.example", "https://a.example/"},
		{"https://a.example/x#f", "https://a.example/x"},
		{"https://a.example:443/x", "https://a.example/x"},
	}
	diff := [][2]string{
		{"https://a.example/x", "https://a.example/y"},
		{"https://a.example/", "https://b.example/"},
		{"https://a.example/", "http://a.example/"},
		{"", "https://a.example/"},
		{"https://a.example:8443/", "https://a.example/"},
	}
	for _, p := range same {
		if !SameTarget(p[0], p[1]) {
			t.Errorf("should match: %q %q", p[0], p[1])
		}
	}
	for _, p := range diff {
		if SameTarget(p[0], p[1]) {
			t.Errorf("should differ: %q %q", p[0], p[1])
		}
	}
}

func TestClassifyBotFilter(t *testing.T) {
	f := fetchWith("")
	f.Hops[1].Status, f.Hops[1].Challenge = 403, "cloudflare_challenge"
	ep := record.Endpoint{RequestURL: "https://www.example.com/"}
	c := Classify(record.Probe{Endpoint: ep, Result: record.Attempt{Stage: record.StageDone, HTTPStatus: 200}}, &f)
	if c.Level != 4 || c.Reason != "bot_filter_h2" {
		t.Errorf("h2 challenge: level %d (%s)", c.Level, c.Reason)
	}
	f.Hops[1].Status, f.Hops[1].Challenge = 200, ""
	c = Classify(record.Probe{Endpoint: ep, Result: record.Attempt{Stage: record.StageDone, HTTPStatus: 403, Challenge: "akamai_block"}}, &f)
	if c.Level != 4 || c.Reason != "bot_filter_h3" {
		t.Errorf("h3 challenge: level %d (%s)", c.Level, c.Reason)
	}
}

func TestSkipReason(t *testing.T) {
	tests := []struct {
		alpn, family string
		opt          Options
		want         string
	}{
		{"h3", "ipv4", Options{}, ""},
		{"h3", "ipv6", Options{}, "no_ipv6"},
		{"h3", "ipv6", Options{IPv6: true}, ""},
		{"h3-29", "ipv6", Options{IPv6: true}, "draft_alpn"}, // re-enabling IPv6 must not un-skip drafts
		{"h3-29", "ipv4", Options{ProbeDrafts: true}, ""},
		{"h3", "none", Options{IPv6: true}, "no_address"},
	}
	for _, tt := range tests {
		e := record.Endpoint{ALPN: tt.alpn, Family: tt.family}
		if got := SkipReason(e, tt.opt); got != tt.want {
			t.Errorf("%s/%s %+v: got %q, want %q", tt.alpn, tt.family, tt.opt, got, tt.want)
		}
	}
}

func TestEndpointsDedupe(t *testing.T) {
	// Same alternative twice (different ma), and two ServiceMode records
	// with the same target and h3.
	f := fetchWith(`h3=":443"; ma=86400, h3=":443"; ma=3600`)
	dns := map[string]record.HostDNS{
		"www.example.com": {Host: "www.example.com", A: []string{"192.0.2.2"},
			HTTPS: []record.HTTPSRecord{
				{Priority: 1, Target: ".", ALPN: []string{"h3"}, ECH: true},
				{Priority: 2, Target: ".", ALPN: []string{"h3", "h2"}},
			}},
	}
	eps := Endpoints(f, dns, Options{})
	ids := map[string]bool{}
	for _, e := range eps {
		if ids[e.ID] {
			t.Fatalf("duplicate ID %s in %+v", e.ID, eps)
		}
		ids[e.ID] = true
	}
	if len(eps) != 2 {
		t.Errorf("want 2 endpoints (one per source), got %d", len(eps))
	}
}

func TestEndpointsAliasAnyPosition(t *testing.T) {
	f := fetchWith("")
	dns := map[string]record.HostDNS{
		"example.com": {Host: "example.com", A: []string{"192.0.2.1"},
			HTTPS: []record.HTTPSRecord{
				{Priority: 1, Target: ".", ALPN: []string{"h3"}},
				{Priority: 0, Target: "cdn.example.net"},
			}},
		"cdn.example.net": {Host: "cdn.example.net", A: []string{"198.51.100.1"},
			HTTPS: []record.HTTPSRecord{{Priority: 1, Target: ".", ALPN: []string{"h3"}}}},
	}
	eps := Endpoints(f, dns, Options{})
	if len(eps) != 1 || eps[0].AltHost != "cdn.example.net" || !slices.Contains(eps[0].Flags, FlagMixedModes) {
		t.Errorf("got %+v", eps)
	}
}

func TestGQUIC(t *testing.T) {
	f := fetchWith(`h3-Q050=":443", h3-29=":443", h3=":443"`)
	dns := map[string]record.HostDNS{"www.example.com": {Host: "www.example.com", A: []string{"192.0.2.2"}}}
	for _, e := range Endpoints(f, dns, Options{ProbeDrafts: true}) {
		switch e.ALPN {
		case "h3-Q050":
			if e.Skip != "gquic_alpn" || !slices.Contains(e.Flags, FlagGQUIC) || slices.Contains(e.Flags, FlagDraftALPN) {
				t.Errorf("gQUIC: %+v", e)
			}
		case "h3-29":
			if e.Skip != "" || !slices.Contains(e.Flags, FlagDraftALPN) {
				t.Errorf("draft with -probe-drafts: %+v", e)
			}
		}
	}
}

func TestClassifyOriginUnresponsive(t *testing.T) {
	f := fetchWith("")
	ep := record.Endpoint{RequestURL: "https://www.example.com/"}
	timeout := record.Attempt{Stage: record.StageHTTP, ErrorClass: "timeout"}
	if c := Classify(record.Probe{Endpoint: ep, Result: timeout}, &f); c.Reason != "timeout" {
		t.Errorf("HTTP/2 worked, so an HTTP/3 timeout stays a timeout: %s", c.Reason)
	}
	f.Hops[1].Status = 522
	if c := Classify(record.Probe{Endpoint: ep, Result: timeout}, &f); c.Level != 3 || c.Reason != "origin_unresponsive" {
		t.Errorf("HTTP/2 got 522: level %d (%s)", c.Level, c.Reason)
	}
}

func TestClassifyBothChallenged(t *testing.T) {
	f := fetchWith("")
	f.Hops[1].Status, f.Hops[1].Challenge = 403, "cloudflare_challenge"
	ep := record.Endpoint{RequestURL: "https://www.example.com/"}
	c := Classify(record.Probe{Endpoint: ep, Result: record.Attempt{Stage: record.StageDone, HTTPStatus: 403, Challenge: "cloudflare_challenge"}}, &f)
	if c.Level != 5 || c.Reason != "equivalent_challenged" {
		t.Errorf("both challenged: level %d (%s)", c.Level, c.Reason)
	}
}

func TestEndpointsRobots(t *testing.T) {
	f := fetchWith("")
	f.Hops[1] = record.Hop{URL: "https://www.example.com/", Origin: "https://www.example.com", Robots: "disallow", Error: fetch.ErrRobots}
	dns := map[string]record.HostDNS{
		"www.example.com": {Host: "www.example.com", A: []string{"192.0.2.2"},
			HTTPS: []record.HTTPSRecord{{Priority: 1, Target: ".", ALPN: []string{"h3"}}}},
	}
	eps := Endpoints(f, dns, Options{})
	if len(eps) != 1 || eps[0].Skip != SkipRobots {
		t.Errorf("endpoints %+v", eps)
	}
}
