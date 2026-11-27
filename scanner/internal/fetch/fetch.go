// Package fetch gets the HTTP/2-over-TCP baseline for a domain, recording
// every redirect hop and its Alt-Svc header.
package fetch

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/davidrxyang/http3-scan/internal/altsvc"
	"github.com/davidrxyang/http3-scan/internal/limit"
	"github.com/davidrxyang/http3-scan/internal/record"
)

// ErrRobots is the hop error for a page that robots.txt disallows; the page
// was not requested.
const ErrRobots = "disallowed by robots.txt"

// MaxBody caps how much of a body is read.
const MaxBody = 2 << 20

// ServerHeaders are the response headers kept for provider attribution.
var ServerHeaders = []string{"Server", "Via", "X-Served-By", "X-Cache", "CF-Ray", "X-Amz-Cf-Id", "X-Powered-By"}

// SetHeaders sets the request headers. The HTTP/2 baseline and the HTTP/3
// probe use the same headers, so servers see the same request on both.
func SetHeaders(req *http.Request, userAgent string) {
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	// Accept-Encoding is left to the client so both decompress gzip themselves.
}

// Fetcher does baseline fetches.
type Fetcher struct {
	UserAgent    string
	Timeout      time.Duration // per request
	MaxRedirects int
	Retries      int // extra tries after a network error (not after an HTTP response)
	RetryDelay   time.Duration
	Skip         func(host string) bool // do-not-scan check for redirect targets; may be nil
	Limit        limit.Chain            // per-address/prefix spacing of requests; empty for none
	Robots       bool                   // check each origin's robots.txt before requesting a page there
	client       *http.Client
	robotsCache  sync.Map // origin -> *robotsEntry
}

// New returns a Fetcher. roots may be nil to use the system roots.
func New(userAgent string, timeout time.Duration, roots *x509.CertPool) *Fetcher {
	tr := &http.Transport{
		Proxy:               nil,
		DialContext:         (&net.Dialer{Timeout: timeout}).DialContext,
		TLSClientConfig:     &tls.Config{RootCAs: roots, CipherSuites: baselineCiphers()},
		ForceAttemptHTTP2:   true,
		TLSHandshakeTimeout: timeout,
		DisableKeepAlives:   true,
	}
	return &Fetcher{
		UserAgent:    userAgent,
		Timeout:      timeout,
		MaxRedirects: 10,
		Retries:      1,
		RetryDelay:   time.Second,
		client: &http.Client{
			Transport: tr,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

// Fetch requests https://<domain>/ and follows redirects by hand. If the
// bare domain has no working HTTPS server (DNS, connection or TLS failure),
// it tries https://www.<domain>/ instead, as many Tranco entries are not
// websites at the apex.
func (f *Fetcher) Fetch(ctx context.Context, t record.Target) record.Fetch {
	out := record.Fetch{Target: t, Time: time.Now().UTC()}
	stop := f.follow(ctx, "https://"+t.Domain+"/", &out)
	if out.FinalStatus == 0 && len(out.Hops) == 1 && noSite(out.Hops[0].Error) &&
		!strings.HasPrefix(t.Domain, "www.") && net.ParseIP(hostOnly(t.Domain)) == nil {
		out.WWWFallback = true
		stop = f.follow(ctx, "https://www."+t.Domain+"/", &out)
	}
	if out.FinalStatus == 0 {
		// No final response: report why (the last hop error, or why the
		// redirect chain stopped).
		out.Error = stop
		if n := len(out.Hops); n > 0 && out.Hops[n-1].Error != "" {
			out.Error = out.Hops[n-1].Error
		}
	}
	return out
}

// follow requests next and follows https redirects. It returns why it
// stopped without a final response, or "" (the hop error says the rest).
func (f *Fetcher) follow(ctx context.Context, next string, out *record.Fetch) string {
	for i := 0; i <= f.MaxRedirects; i++ {
		u, err := url.Parse(next)
		if err == nil && f.Skip != nil && f.Skip(u.Hostname()) {
			out.Hops = append(out.Hops, record.Hop{URL: next, Origin: Origin(u), Error: "excluded by the do-not-scan list"})
			return ""
		}
		verdict := ""
		if f.Robots {
			verdict = f.robots(ctx, next)
			if verdict == RobotsDisallow {
				out.Hops = append(out.Hops, record.Hop{URL: next, Origin: Origin(u), Robots: verdict, Error: ErrRobots})
				return ""
			}
		}
		hop, final := f.hopWithRetry(ctx, next, out)
		hop.Robots = verdict
		out.Hops = append(out.Hops, hop)
		if hop.Error != "" || final {
			return ""
		}
		loc, err := url.Parse(hop.Location)
		if err != nil || loc.Scheme != "https" {
			// Alt-Svc only matters for https; the chain ends here.
			return "redirect to a non-https URL: " + hop.Location
		}
		next = hop.Location
	}
	return "too many redirects"
}

func (f *Fetcher) hopWithRetry(ctx context.Context, rawURL string, out *record.Fetch) (record.Hop, bool) {
	var hop record.Hop
	var final bool
	for try := 0; try <= f.Retries; try++ {
		if try > 0 {
			select {
			case <-ctx.Done():
				return hop, true
			case <-time.After(f.RetryDelay):
			}
		}
		release := f.wait(ctx, rawURL)
		start := time.Now()
		hop, final = f.hop(ctx, rawURL, out)
		hop.MS = float64(time.Since(start).Microseconds()) / 1000
		release()
		hop.Tries = try + 1
		if hop.Error == "" || !retryable(hop.Error) {
			break
		}
	}
	return hop, final
}

// wait holds a request until the server's prefix may get another one. The
// host is resolved here only to find the prefix (the lookup is answered from
// the resolver's cache when the request resolves it again); the request's
// own timeout starts after the wait.
func (f *Fetcher) wait(ctx context.Context, rawURL string) func() {
	if !f.Limit.Active() {
		return func() {}
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return func() {}
	}
	addr := u.Hostname()
	if net.ParseIP(addr) == nil {
		lctx, cancel := context.WithTimeout(ctx, f.Timeout)
		ips, err := net.DefaultResolver.LookupIPAddr(lctx, addr)
		cancel()
		if err != nil || len(ips) == 0 {
			return func() {} // the request fails on its own
		}
		addr = ips[0].IP.String()
	}
	release, err := f.Limit.Wait(ctx, addr)
	if err != nil {
		return func() {}
	}
	return release
}

// unreachable reports whether an error means no web server answered at all.
func unreachable(msg string) bool {
	for _, s := range []string{"no such host", "i/o timeout", "connection refused", "no route to host",
		"network is unreachable", "context deadline exceeded", "server misbehaving"} {
		if strings.Contains(msg, s) {
			return true
		}
	}
	return false
}

// noSite reports whether an error means there is no working HTTPS site at
// this name: nothing answered, or the TLS handshake or certificate failed.
func noSite(msg string) bool {
	return unreachable(msg) || strings.Contains(msg, "tls: ") || strings.Contains(msg, "x509: ")
}

// retryable is true for network errors that may be transient. NXDOMAIN and
// certificate errors are not.
func retryable(msg string) bool {
	return unreachable(msg) && !strings.Contains(msg, "no such host")
}

// hop performs one request. final is true when the response is not a redirect.
func (f *Fetcher) hop(ctx context.Context, rawURL string, out *record.Fetch) (record.Hop, bool) {
	hop := record.Hop{URL: rawURL}
	u, err := url.Parse(rawURL)
	if err != nil {
		hop.Error = err.Error()
		return hop, true
	}
	hop.Origin = Origin(u)

	ctx, cancel := context.WithTimeout(ctx, f.Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		hop.Error = err.Error()
		return hop, true
	}
	SetHeaders(req, f.UserAgent)

	resp, err := f.client.Do(req)
	if err != nil {
		hop.Error = err.Error()
		return hop, true
	}
	defer resp.Body.Close()

	hop.Proto = resp.Proto
	hop.Status = resp.StatusCode
	hop.AltSvcRaw = resp.Header.Values("Alt-Svc")
	if len(hop.AltSvcRaw) > 0 {
		hop.AltSvc = altsvc.Parse(hop.AltSvcRaw)
	}

	if loc := resp.Header.Get("Location"); loc != "" && isRedirect(resp.StatusCode) {
		if lu, err := u.Parse(loc); err == nil {
			hop.Location = lu.String()
		} else {
			hop.Location = loc
		}
		hop.Challenge = ChallengeLocation(hop.Location)
		io.Copy(io.Discard, io.LimitReader(resp.Body, MaxBody))
		return hop, false
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxBody))
	if err != nil && !errors.Is(err, io.EOF) {
		hop.BodyError = err.Error()
	}
	hop.Challenge = Challenge(resp.StatusCode, resp.Header, body)
	out.FinalURL = rawURL
	out.FinalStatus = resp.StatusCode
	out.Title = Title(body)
	out.BodySize = int64(len(body))
	out.Server = map[string]string{}
	for _, h := range ServerHeaders {
		if v := resp.Header.Get(h); v != "" {
			out.Server[h] = v
		}
	}
	return hop, true
}

// baselineCiphers adds the TLS 1.2 RSA key-exchange suites that Go no longer
// offers by default. Some sites (huawei.com) still require them, and the
// baseline exists to read their Alt-Svc header, not to judge their TLS.
// TLS 1.3 suites are not configurable and stay on.
func baselineCiphers() []uint16 {
	var ids []uint16
	for _, c := range tls.CipherSuites() {
		ids = append(ids, c.ID)
	}
	for _, c := range tls.InsecureCipherSuites() {
		if strings.HasPrefix(c.Name, "TLS_RSA_WITH_AES") {
			ids = append(ids, c.ID)
		}
	}
	return ids
}

func isRedirect(code int) bool {
	switch code {
	case 301, 302, 303, 307, 308:
		return true
	}
	return false
}

// Origin returns scheme://host[:port] with the default port omitted.
func Origin(u *url.URL) string {
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if port == "" || (u.Scheme == "https" && port == "443") || (u.Scheme == "http" && port == "80") {
		return u.Scheme + "://" + host
	}
	return u.Scheme + "://" + host + ":" + port
}

func hostOnly(d string) string {
	if u, err := url.Parse("https://" + d); err == nil {
		return u.Hostname()
	}
	return d
}

var titleRE = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)

// Title extracts the HTML title, with whitespace collapsed.
func Title(body []byte) string {
	m := titleRE.FindSubmatch(body)
	if m == nil {
		return ""
	}
	t := strings.Join(strings.Fields(string(m[1])), " ")
	if len(t) > 200 {
		t = t[:200]
		for !utf8.ValidString(t) {
			t = t[:len(t)-1]
		}
	}
	return t
}

// Challenge names a bot-filter or challenge page, or returns "". These
// responses say more about how the server treats our client than about
// whether the protocol works, so they are kept apart from real differences.
func Challenge(status int, h http.Header, body []byte) string {
	if h.Get("Cf-Mitigated") != "" {
		return "cloudflare_challenge"
	}
	// Some filters serve their challenge with status 200; the title gives
	// them away.
	if c := ChallengeTitle(Title(body)); c != "" {
		return c
	}
	if status != 403 && status != 429 && status != 503 {
		return ""
	}
	b := strings.ToLower(string(body[:min(len(body), 64<<10)]))
	server := strings.ToLower(h.Get("Server"))
	switch {
	case strings.Contains(server, "cloudflare") &&
		(strings.Contains(b, "just a moment") || strings.Contains(b, "cf-chl") || strings.Contains(b, "attention required")):
		return "cloudflare_challenge"
	case strings.Contains(b, "access denied") && (strings.Contains(b, "reference #") || strings.Contains(server, "akamai")):
		return "akamai_block"
	case strings.Contains(b, "captcha"):
		return "captcha"
	case strings.Contains(b, "request blocked") || strings.Contains(b, "request unsuccessful"):
		return "other_block"
	}
	return ""
}

// challengeTitles are page titles of bot-filter and challenge pages.
var challengeTitles = map[string]string{
	"just a moment...":                 "cloudflare_challenge",
	"attention required! | cloudflare": "cloudflare_challenge",
	"client challenge":                 "client_challenge",
	"access denied":                    "access_denied",
	"pardon our interruption":          "imperva_challenge",
	"request rejected":                 "request_rejected",
	"ddos-guard":                       "ddos_guard",
}

// ChallengeTitle names a challenge page from its title, or returns "".
func ChallengeTitle(title string) string {
	return challengeTitles[strings.ToLower(strings.TrimSpace(title))]
}

// ChallengeLocation names a redirect to a bot-filter page (Google's
// "unusual traffic" page at /sorry/, captcha pages), or returns "".
func ChallengeLocation(loc string) string {
	l := strings.ToLower(loc)
	switch {
	case strings.Contains(l, "google.com/sorry/"):
		return "google_sorry"
	case strings.Contains(l, "captcha"):
		return "captcha_redirect"
	}
	return ""
}
