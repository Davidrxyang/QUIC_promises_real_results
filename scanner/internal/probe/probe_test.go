package probe

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/http"
	"os"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"

	"github.com/davidrxyang/http3-scan/internal/record"
)

// h3Server starts a local HTTP/3 server for localhost and returns its port,
// a pool trusting its certificate, and the headers of the last request.
func h3Server(t *testing.T) (int, *x509.CertPool, func() http.Header) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "localhost"},
		DNSNames:              []string{"localhost"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(leaf)

	var mu sync.Mutex
	var last http.Header
	srv := &http3.Server{
		TLSConfig: http3.ConfigureTLSConfig(&tls.Config{
			Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		}),
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			last = r.Header.Clone()
			mu.Unlock()
			w.Write([]byte("<title>ok</title>"))
		}),
	}
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve(pc)
	t.Cleanup(func() { srv.Close() })
	return pc.LocalAddr().(*net.UDPAddr).Port, pool, func() http.Header {
		mu.Lock()
		defer mu.Unlock()
		return last
	}
}

func TestProbeVariants(t *testing.T) {
	port, pool, headers := h3Server(t)
	ep := record.Endpoint{ID: "test", OriginHost: "localhost", ALPN: "h3", Port: port, Address: "127.0.0.1",
		RequestURL: "https://localhost:" + strconv.Itoa(port) + "/"}
	qdir := t.TempDir()
	cases := []struct {
		name         string
		p            Prober
		accept, lang string
		gzip         bool
	}{
		{"default", Prober{}, "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8", "en-US,en;q=0.9", true},
		{"minimal headers", Prober{MinimalHeaders: true}, "*/*", "", false},
		{"classic key share, small packets", Prober{ClassicKeyShare: true, SmallPackets: true},
			"text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8", "en-US,en;q=0.9", true},
		{"qlog", Prober{QlogDir: qdir}, "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8", "en-US,en;q=0.9", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := c.p
			p.Timeout, p.Roots, p.UserAgent = 2*time.Second, pool, "test-agent"
			got := p.Probe(context.Background(), ep)
			if got.Result.Stage != record.StageDone || got.Result.HTTPStatus != 200 {
				t.Fatalf("stage %s status %d error %q", got.Result.Stage, got.Result.HTTPStatus, got.Result.Error)
			}
			h := headers()
			if h.Get("User-Agent") != "test-agent" || h.Get("Accept") != c.accept || h.Get("Accept-Language") != c.lang {
				t.Errorf("headers %v", h)
			}
			if gz := h.Get("Accept-Encoding") == "gzip"; gz != c.gzip {
				t.Errorf("Accept-Encoding %q, want gzip %v", h.Get("Accept-Encoding"), c.gzip)
			}
			sp := got.Result.ServerParams
			if sp == nil || sp.InitialMaxData == 0 || sp.MaxUDPPayloadSize == 0 {
				t.Errorf("server transport parameters not recorded: %+v", sp)
			}
			if got.Result.FirstReplyMS <= 0 {
				t.Errorf("first_reply_ms %v, want > 0", got.Result.FirstReplyMS)
			}
		})
	}
	files, _ := os.ReadDir(qdir)
	if len(files) != 1 {
		t.Fatalf("%d qlog files, want 1", len(files))
	}
	if info, _ := files[0].Info(); info.Size() == 0 {
		t.Error("empty qlog")
	}
}
