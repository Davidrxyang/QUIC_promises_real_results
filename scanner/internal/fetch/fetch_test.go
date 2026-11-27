package fetch

import (
	"net/http"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestChallenge(t *testing.T) {
	cf := http.Header{"Server": {"cloudflare"}}
	tests := []struct {
		status int
		h      http.Header
		body   string
		want   string
	}{
		{200, http.Header{"Cf-Mitigated": {"challenge"}}, "", "cloudflare_challenge"},
		{403, cf, "<title>Just a moment...</title>", "cloudflare_challenge"},
		{403, cf, "<title>Attention Required! | Cloudflare</title>", "cloudflare_challenge"},
		{403, http.Header{"Server": {"AkamaiGHost"}}, "<H1>Access Denied</H1>", "akamai_block"},
		{403, http.Header{}, "<H1>Access Denied</H1> Reference #18.abc", "akamai_block"},
		{429, http.Header{}, "please solve the captcha", "captcha"},
		{403, cf, "<title>Forbidden</title>", ""},
		{200, cf, "Just a moment", ""},                   // 200 without the header is a normal page
		{403, http.Header{}, "scroll to the bottom", ""}, // no false match on "bot"
		{200, http.Header{}, "<title>Client Challenge</title>", "client_challenge"},
		{200, http.Header{}, "<title>Pardon Our Interruption</title>", "imperva_challenge"},
		{200, http.Header{}, "<title>Client Challenges in Physics</title>", ""},
	}
	for _, tt := range tests {
		if got := Challenge(tt.status, tt.h, []byte(tt.body)); got != tt.want {
			t.Errorf("%d %v %q: got %q, want %q", tt.status, tt.h, tt.body, got, tt.want)
		}
	}
}

func TestRetryable(t *testing.T) {
	yes := []string{
		`Get "https://a/": dial tcp: lookup a: i/o timeout`,
		`Get "https://a/": context deadline exceeded`,
		`Get "https://a/": dial tcp 1.2.3.4:443: connect: connection refused`,
	}
	no := []string{
		`Get "https://a/": dial tcp: lookup a on 127.0.0.53:53: no such host`,
		`Get "https://a/": tls: failed to verify certificate: x509: certificate is valid for b, not a`,
		`Get "https://a/": remote error: tls: handshake failure`,
	}
	for _, s := range yes {
		if !retryable(s) {
			t.Errorf("should retry: %s", s)
		}
	}
	for _, s := range no {
		if retryable(s) {
			t.Errorf("should not retry: %s", s)
		}
	}
	if !unreachable(no[0]) || unreachable(no[1]) {
		t.Errorf("unreachable: NXDOMAIN is unreachable, a certificate error is not")
	}
	for _, s := range append(yes, no...) {
		if !noSite(s) {
			t.Errorf("should try www.: %s", s)
		}
	}
	if noSite(`Get "https://a/": stream error: stream ID 1; INTERNAL_ERROR`) {
		t.Errorf("an HTTP-level error is not a missing site")
	}
}

func TestTitle(t *testing.T) {
	if got := Title([]byte("<html><TITLE>\n  Hello\t World </TITLE>")); got != "Hello World" {
		t.Errorf("got %q", got)
	}
	long := "<title>" + strings.Repeat("é", 150) + "</title>"
	if got := Title([]byte(long)); !utf8.ValidString(got) || len(got) > 200 {
		t.Errorf("truncation broke UTF-8 or length: %d bytes", len(got))
	}
}

func TestChallengeLocation(t *testing.T) {
	for loc, want := range map[string]string{
		"https://www.google.com/sorry/index?continue=https://google.co.bw/": "google_sorry",
		"https://example.com/captcha?r=1":                                   "captcha_redirect",
		"https://www.google.com/":                                           "",
	} {
		if got := ChallengeLocation(loc); got != want {
			t.Errorf("%s: got %q, want %q", loc, got, want)
		}
	}
}
