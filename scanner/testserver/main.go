// Command testserver runs one local HTTPS + HTTP/3 setup per ladder case on
// 127.0.0.1, so the scanner can be checked end to end without the Internet.
//
// It writes a fresh CA to <dir>/ca.pem; pass that to h3scan with -test-ca.
// The targets for these cases are in lists/testserver.txt.
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"flag"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

const page = "<html><head><title>scanner test page</title></head><body>ok</body></html>"

// udpMode says what listens on the case's UDP port.
type udpMode int

const (
	udpH3            udpMode = iota // normal HTTP/3, same handler as TCP
	udpH3Error                      // HTTP/3 answers 500
	udpWrongCert                    // HTTP/3 with a certificate for another name
	udpWrongALPN                    // QUIC that only offers ALPN "not-h3"
	udpNone                         // nothing: ICMP port unreachable
	udpBlackhole                    // socket that reads and never answers
	udpTokenRedirect                // HTTP/3 redirects to a fresh token URL, like TCP
)

type testCase struct {
	port   int
	name   string
	altSvc string // Alt-Svc header sent over TCP
	udp    udpMode
	expect string
	tcp    http.HandlerFunc // TCP response; okHandler if nil
}

var cases = []testCase{
	{8443, "ok", `h3=":8443"; ma=60`, udpH3, "level 5", nil},
	{8444, "h3_500", `h3=":8444"; ma=60`, udpH3Error, "level 4 (status_differs)", nil},
	{8445, "wrong_cert", `h3=":8445"; ma=60`, udpWrongCert, "level 2 (cert_hostname)", nil},
	{8446, "wrong_alpn", `h3=":8446"; ma=60`, udpWrongALPN, "level 1 (tls_alert)", nil},
	{8447, "no_udp", `h3=":8447"; ma=60`, udpNone, "level 0 (icmp_unreachable)", nil},
	{8448, "draft_only", `h3-29=":8448"; ma=60`, udpH3, "skipped (draft_alpn), flag draft_only", nil},
	{8449, "malformed", `h3=":8449", h3=:8449`, udpH3, "level 5, flag altsvc_malformed", nil},
	{8450, "wrong_port", `h3=":9450"; ma=60`, udpH3, "level 0 (icmp_unreachable) on port 9450", nil},
	{8451, "blackhole", `h3=":8451"; ma=60`, udpBlackhole, "level 0 (timeout), 2 attempts", nil},
	{8452, "bot_filter_h2", `h3=":8452"; ma=60`, udpH3, "level 4 (bot_filter_h2)", challengeHandler},
	{8453, "token_redirect", `h3=":8453"; ma=60`, udpTokenRedirect, "level 5 (redirect query ignored)", tokenRedirect},
}

// challengeHandler mimics a Cloudflare challenge page shown only over TCP.
func challengeHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cf-Mitigated", "challenge")
	w.Header().Set("Server", "cloudflare")
	w.WriteHeader(http.StatusForbidden)
	fmt.Fprint(w, "<html><head><title>Just a moment...</title></head></html>")
}

var tokenN atomic.Int64

// tokenRedirect redirects / to a landing page with a per-request token.
func tokenRedirect(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/" {
		http.Redirect(w, r, fmt.Sprintf("/landing?t=%d", tokenN.Add(1)), http.StatusFound)
		return
	}
	okHandler(w, r)
}

func main() {
	dir := flag.String("dir", "testserver/certs", "where to write ca.pem")
	flag.Parse()

	ca, good, wrong := makeCerts(*dir)
	_ = ca

	for _, c := range cases {
		go serveTCP(c, good)
		switch c.udp {
		case udpH3:
			go serveH3(c, good, okHandler)
		case udpH3Error:
			go serveH3(c, good, func(w http.ResponseWriter, r *http.Request) {
				http.Error(w, "broken on purpose", http.StatusInternalServerError)
			})
		case udpWrongCert:
			go serveH3(c, wrong, okHandler)
		case udpWrongALPN:
			go serveWrongALPN(c, good)
		case udpBlackhole:
			go serveBlackhole(c)
		case udpTokenRedirect:
			go serveH3(c, good, tokenRedirect)
		}
		fmt.Printf("%-11s https://localhost:%d  Alt-Svc: %-24s expect %s\n", c.name, c.port, c.altSvc, c.expect)
	}
	fmt.Printf("\nCA written to %s\n", filepath.Join(*dir, "ca.pem"))
	select {}
}

func okHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html")
	fmt.Fprint(w, page)
}

func addr(port int) string { return fmt.Sprintf("127.0.0.1:%d", port) }

func serveTCP(c testCase, cert tls.Certificate) {
	srv := &http.Server{
		Addr: addr(c.port),
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Alt-Svc", c.altSvc)
			if c.tcp != nil {
				c.tcp(w, r)
				return
			}
			okHandler(w, r)
		}),
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}},
	}
	log.Fatal(srv.ListenAndServeTLS("", ""))
}

func serveH3(c testCase, cert tls.Certificate, h http.HandlerFunc) {
	srv := &http3.Server{
		Addr:      addr(c.port),
		Handler:   h,
		TLSConfig: http3.ConfigureTLSConfig(&tls.Config{Certificates: []tls.Certificate{cert}}),
	}
	log.Fatal(srv.ListenAndServe())
}

func serveWrongALPN(c testCase, cert tls.Certificate) {
	ln, err := quic.ListenAddr(addr(c.port), &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"not-h3"},
	}, nil)
	if err != nil {
		log.Fatal(err)
	}
	for {
		conn, err := ln.Accept(context.Background())
		if err != nil {
			log.Fatal(err)
		}
		conn.CloseWithError(0, "")
	}
}

func serveBlackhole(c testCase) {
	pc, err := net.ListenPacket("udp", addr(c.port))
	if err != nil {
		log.Fatal(err)
	}
	buf := make([]byte, 2048)
	for {
		if _, _, err := pc.ReadFrom(buf); err != nil {
			log.Fatal(err)
		}
	}
}

// makeCerts creates a CA, a leaf for localhost/127.0.0.1, and a leaf for
// wrong.example, all signed by the CA.
func makeCerts(dir string) (ca *x509.Certificate, good, wrong tls.Certificate) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		log.Fatal(err)
	}
	caKey := mustKey()
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "http3-scan test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(7 * 24 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		log.Fatal(err)
	}
	ca, _ = x509.ParseCertificate(caDER)
	pemData := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	if err := os.WriteFile(filepath.Join(dir, "ca.pem"), pemData, 0o644); err != nil {
		log.Fatal(err)
	}

	leaf := func(serial int64, names []string, ips []net.IP) tls.Certificate {
		key := mustKey()
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: names[0]},
			DNSNames:     names,
			IPAddresses:  ips,
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(7 * 24 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
		if err != nil {
			log.Fatal(err)
		}
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	}
	good = leaf(2, []string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")})
	wrong = leaf(3, []string{"wrong.example"}, nil)
	return ca, good, wrong
}

func mustKey() *ecdsa.PrivateKey {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		log.Fatal(err)
	}
	return k
}
