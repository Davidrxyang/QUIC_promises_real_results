// Command h3variant probes endpoints with one quic-go client variant for the
// L3 client check (the client check in the paper's validation). It reads endpoint JSON lines
// (as in endpoints.jsonl) on stdin and writes one probe JSON line per
// endpoint on stdout, one attempt each, no rate limiting: the caller
// (scripts/l3_check.py) schedules the probes.
//
//	Q0  the scanner's probe, unchanged
//	Q1  aioquic's request headers: User-Agent and "accept: */*", no gzip
//	Q2  aioquic-like packets: X25519 only, 1200-byte packets, no PMTU discovery
package main

import (
	"bufio"
	"context"
	"crypto/x509"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/davidrxyang/http3-scan/internal/probe"
	"github.com/davidrxyang/http3-scan/internal/record"
)

func main() {
	variant := flag.String("variant", "Q0", "Q0, Q1 or Q2")
	timeout := flag.Duration("timeout", 10*time.Second, "handshake timeout")
	reqTimeout := flag.Duration("request-timeout", 10*time.Second, "HTTP/3 request timeout")
	ua := flag.String("user-agent", "", "User-Agent (the scanner's)")
	testCA := flag.String("test-ca", "", "extra root CA (PEM); only for the local test server")
	qlogDir := flag.String("qlog", "", "write a qlog per connection to this directory")
	flag.Parse()

	p := &probe.Prober{Timeout: *timeout, RequestTimeout: *reqTimeout, UserAgent: *ua, QlogDir: *qlogDir}
	switch *variant {
	case "Q0":
	case "Q1":
		p.MinimalHeaders = true
	case "Q2":
		p.ClassicKeyShare, p.SmallPackets = true, true
	default:
		fail("unknown variant %q", *variant)
	}
	if *testCA != "" {
		pool, err := x509.SystemCertPool()
		if err != nil {
			pool = x509.NewCertPool()
		}
		pem, err := os.ReadFile(*testCA)
		if err != nil || !pool.AppendCertsFromPEM(pem) {
			fail("%s: no certificates", *testCA)
		}
		p.Roots = pool
	}

	sc := bufio.NewScanner(os.Stdin)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	enc := json.NewEncoder(os.Stdout)
	for sc.Scan() {
		var ep record.Endpoint
		if err := json.Unmarshal(sc.Bytes(), &ep); err != nil {
			fail("bad endpoint: %v", err)
		}
		if err := enc.Encode(p.Probe(context.Background(), ep)); err != nil {
			fail("%v", err)
		}
	}
	if err := sc.Err(); err != nil {
		fail("%v", err)
	}
}

func fail(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "h3variant: "+format+"\n", a...)
	os.Exit(1)
}
