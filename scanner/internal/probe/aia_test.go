package probe

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// chain makes root -> intermediate -> leaf for "example.test"; the leaf's
// AIA URL is aiaURL.
func chain(t *testing.T, aiaURL string) (root, inter, leaf *x509.Certificate) {
	t.Helper()
	mk := func(tmpl, parent *x509.Certificate, pub, signer *ecdsa.PrivateKey) *x509.Certificate {
		der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &pub.PublicKey, signer)
		if err != nil {
			t.Fatal(err)
		}
		c, _ := x509.ParseCertificate(der)
		return c
	}
	key := func() *ecdsa.PrivateKey { k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader); return k }
	rk, ik, lk := key(), key(), key()
	now := time.Now()
	ca := func(n int64, cn string) *x509.Certificate {
		return &x509.Certificate{SerialNumber: big.NewInt(n), Subject: pkix.Name{CommonName: cn},
			NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
			KeyUsage: x509.KeyUsageCertSign}
	}
	rt := ca(1, "root")
	root = mk(rt, rt, rk, rk)
	inter = mk(ca(2, "inter"), root, ik, rk)
	lt := &x509.Certificate{SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "example.test"},
		DNSNames: []string{"example.test"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, IssuingCertificateURL: []string{aiaURL}}
	leaf = mk(lt, inter, lk, ik)
	return
}

func TestAIA(t *testing.T) {
	var inter *x509.Certificate
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		switch r.URL.Path {
		case "/der":
			w.Write(inter.Raw)
		case "/pem":
			pem.Encode(w, &pem.Block{Type: "CERTIFICATE", Bytes: inter.Raw})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	for _, c := range []struct{ path, want string }{
		{"/der", "ok"}, {"/pem", "ok"}, {"/missing", "fetch_failed: HTTP 404"},
	} {
		root, in, leaf := chain(t, srv.URL+c.path)
		inter = in
		roots := x509.NewCertPool()
		roots.AddCert(root)
		f := NewAIAFetcher("test")
		if got := f.Check(context.Background(), []*x509.Certificate{leaf}, "example.test", roots); got != c.want {
			t.Errorf("%s: got %q, want %q", c.path, got, c.want)
		}
		// Cached: a second check does not fetch again.
		before := hits.Load()
		f.Check(context.Background(), []*x509.Certificate{leaf}, "example.test", roots)
		if hits.Load() != before {
			t.Errorf("%s: fetched again instead of using the cache", c.path)
		}
	}

	// Wrong name: the chain completes, the hostname still fails.
	root, in, leaf := chain(t, srv.URL+"/der")
	inter = in
	roots := x509.NewCertPool()
	roots.AddCert(root)
	if got := NewAIAFetcher("").Check(context.Background(), []*x509.Certificate{leaf}, "other.test", roots); !strings.HasPrefix(got, "still_fails") {
		t.Errorf("wrong name: got %q", got)
	}
	// No AIA URL.
	leaf.IssuingCertificateURL = nil
	if got := NewAIAFetcher("").Check(context.Background(), []*x509.Certificate{leaf}, "example.test", roots); got != "no_aia_url" {
		t.Errorf("no URL: got %q", got)
	}
}
