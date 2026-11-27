package probe

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

// AIAFetcher fetches intermediate certificates from the AIA "CA Issuers"
// URL of a leaf certificate (RFC 5280 4.2.2.1), as Chrome on some platforms
// and Firefox (through its intermediate cache) effectively do. Go does not,
// so a server that omits its intermediate fails as unknown_authority for
// us while it may work in a browser. Results are cached per URL: the same
// few CA URLs serve millions of sites, so the CAs see little traffic.
type AIAFetcher struct {
	Client    *http.Client
	UserAgent string
	MaxDepth  int // intermediates to chase up the chain; default 3

	mu    sync.Mutex
	cache map[string]*aiaEntry
}

type aiaEntry struct {
	once  sync.Once
	certs []*x509.Certificate
	err   error
}

// NewAIAFetcher returns a fetcher with a 5 s timeout per URL.
func NewAIAFetcher(userAgent string) *AIAFetcher {
	return &AIAFetcher{Client: &http.Client{Timeout: 5 * time.Second}, UserAgent: userAgent}
}

// Check verifies chain[0] for host again, adding intermediates fetched over
// AIA. It returns "ok" if the chain then verifies, else a short reason.
func (f *AIAFetcher) Check(ctx context.Context, chain []*x509.Certificate, host string, roots *x509.CertPool) string {
	if len(chain) == 0 {
		return "no certificate"
	}
	leaf := chain[0]
	inter := x509.NewCertPool()
	for _, c := range chain[1:] {
		inter.AddCert(c)
	}
	depth := f.MaxDepth
	if depth == 0 {
		depth = 3
	}
	cur, fetched := leaf, 0
	var lastErr error
	for range depth {
		urls := httpURLs(cur.IssuingCertificateURL)
		if len(urls) == 0 {
			break
		}
		got, err := f.fetch(ctx, urls[0])
		if err != nil {
			lastErr = err
			break
		}
		for _, c := range got {
			inter.AddCert(c)
		}
		fetched += len(got)
		_, err = leaf.Verify(x509.VerifyOptions{DNSName: host, Roots: roots, Intermediates: inter})
		if err == nil {
			return "ok"
		}
		lastErr = err
		cur = got[0]
	}
	switch {
	case fetched == 0 && lastErr == nil:
		return "no_aia_url"
	case fetched == 0:
		return "fetch_failed: " + short(lastErr)
	case lastErr != nil:
		return "still_fails: " + short(lastErr)
	}
	return "still_fails"
}

func httpURLs(in []string) []string {
	var out []string
	for _, u := range in {
		if strings.HasPrefix(u, "http://") || strings.HasPrefix(u, "https://") {
			out = append(out, u)
		}
	}
	return out
}

func short(err error) string {
	s := err.Error()
	if len(s) > 120 {
		s = s[:120]
	}
	return s
}

func (f *AIAFetcher) fetch(ctx context.Context, url string) ([]*x509.Certificate, error) {
	f.mu.Lock()
	if f.cache == nil {
		f.cache = map[string]*aiaEntry{}
	}
	e := f.cache[url]
	if e == nil {
		e = &aiaEntry{}
		f.cache[url] = e
	}
	f.mu.Unlock()
	e.once.Do(func() { e.certs, e.err = f.get(ctx, url) })
	return e.certs, e.err
}

func (f *AIAFetcher) get(ctx context.Context, url string) ([]*x509.Certificate, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	if f.UserAgent != "" {
		req.Header.Set("User-Agent", f.UserAgent)
	}
	resp, err := f.Client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return nil, err
	}
	return parseCerts(body)
}

// parseCerts reads DER or PEM certificates. PKCS#7 bundles (.p7c) are not
// parsed and reported as an error.
func parseCerts(b []byte) ([]*x509.Certificate, error) {
	if c, err := x509.ParseCertificate(b); err == nil {
		return []*x509.Certificate{c}, nil
	}
	var out []*x509.Certificate
	for {
		var blk *pem.Block
		blk, b = pem.Decode(b)
		if blk == nil {
			break
		}
		if blk.Type != "CERTIFICATE" {
			continue
		}
		if c, err := x509.ParseCertificate(blk.Bytes); err == nil {
			out = append(out, c)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("no DER or PEM certificate (PKCS#7 not supported)")
	}
	return out, nil
}
