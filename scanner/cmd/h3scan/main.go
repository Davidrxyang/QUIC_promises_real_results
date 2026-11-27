// Command h3scan runs the measurement pipeline, one stage per subcommand.
// Each stage reads the previous stage's JSON-lines output from the run
// directory and writes its own. See DESIGN.md.
package main

import (
	"crypto/x509"
	"flag"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/davidrxyang/http3-scan/internal/dnsq"
	"github.com/davidrxyang/http3-scan/internal/ladder"
	"github.com/davidrxyang/http3-scan/internal/limit"
	"github.com/davidrxyang/http3-scan/internal/vantage"
)

// common holds flags shared by all stages.
type common struct {
	run     string
	workers int
	contact string
	testCA  string
	timeout time.Duration
	fetchTO time.Duration
	vantage string
	exclude string
	skip    func(string) bool // do-not-scan check, loaded from exclude
	dnsAddr string

	ipRate     float64 // connection starts per second per address; 0 = no limit
	ipConc     int     // concurrent connections per address
	prefixRate float64 // connection starts per second per /24 or /48; 0 = no limit
	prefixConc int     // concurrent connections per /24 or /48
	resume     bool    // fetch/probe: keep existing output, do only what is missing
	robots     bool    // fetch: honor robots.txt
}

// limiter returns the per-address and per-prefix limits for the fetch and
// probe stages; both are off unless -ip-rate / -prefix-rate are set.
func (c *common) limiter() limit.Chain {
	return limit.Chain{limit.NewPerAddress(c.ipRate, c.ipConc), limit.New(c.prefixRate, c.prefixConc)}
}

// resolver returns the recursive resolver for the dns stage: -resolver if
// given, else the first nameserver in /etc/resolv.conf.
func (c *common) resolver() (*dnsq.Resolver, error) {
	if c.dnsAddr == "" {
		return dnsq.SystemResolver()
	}
	addr := c.dnsAddr
	if _, _, err := net.SplitHostPort(addr); err != nil {
		addr = net.JoinHostPort(strings.Trim(addr, "[]"), "53")
	}
	return &dnsq.Resolver{Server: addr, Timeout: 3 * time.Second, Tries: 3}, nil
}

func (c *common) register(fs *flag.FlagSet) {
	fs.StringVar(&c.run, "run", "", "run directory (default data/<UTC timestamp> for sample/all)")
	fs.StringVar(&c.dnsAddr, "resolver", "", "recursive resolver for A/AAAA/HTTPS queries, host[:port] (default: /etc/resolv.conf)")
	fs.StringVar(&c.exclude, "exclude", "lists/exclude.txt", "do-not-scan list, enforced at every stage")
	fs.StringVar(&c.vantage, "vantage", "", "vantage point label, e.g. cloud-nyc, campus-uva, home (default: hostname)")
	fs.IntVar(&c.workers, "workers", 10, "concurrent workers")
	fs.StringVar(&c.contact, "contact", "", "contact email or URL for the User-Agent")
	fs.StringVar(&c.testCA, "test-ca", "", "extra root CA (PEM) to trust; only for the local test server")
	fs.DurationVar(&c.timeout, "timeout", 5*time.Second, "QUIC handshake / HTTP/3 request timeout")
	fs.DurationVar(&c.fetchTO, "fetch-timeout", 10*time.Second, "HTTP/2 baseline request timeout")
	fs.Float64Var(&c.ipRate, "ip-rate", 0, "fetch/probe: at most this many connection starts per second per server address; 0 = no limit")
	fs.IntVar(&c.ipConc, "ip-conc", 2, "fetch/probe: at most this many connections at a time per server address (with -ip-rate)")
	fs.Float64Var(&c.prefixRate, "prefix-rate", 0, "fetch/probe: at most this many connection starts per second per /24 (IPv4) or /48 (IPv6); 0 = no limit")
	fs.IntVar(&c.prefixConc, "prefix-conc", 20, "fetch/probe: at most this many connections at a time per /24 or /48 (with -prefix-rate)")
	fs.BoolVar(&c.robots, "robots", true, "fetch: check each origin's robots.txt and do not request pages it disallows for http3-scan or *")
	fs.BoolVar(&c.resume, "resume", false, "fetch/probe: keep the stage's existing output and do only the missing domains/endpoints (after an interrupted run)")
}

func (c *common) userAgent() string {
	// "Mozilla/5.0 (compatible; ...)" is the usual form for research crawlers;
	// the rest names the study.
	ua := "Mozilla/5.0 (compatible; http3-scan/" + vantage.ToolVersion + "; HTTP/3 deployment research, University of Virginia"
	if c.contact != "" {
		ua += "; contact: " + c.contact
	}
	return ua + ")"
}

// roots returns nil (system roots) unless -test-ca is set.
func (c *common) roots() (*x509.CertPool, error) {
	if c.testCA == "" {
		return nil, nil
	}
	pool, err := x509.SystemCertPool()
	if err != nil {
		pool = x509.NewCertPool()
	}
	pem, err := os.ReadFile(c.testCA)
	if err != nil {
		return nil, err
	}
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("%s: no certificates found", c.testCA)
	}
	return pool, nil
}

func (c *common) path(name string) string { return filepath.Join(c.run, name) }

func (c *common) requireRun() {
	if c.run == "" {
		fatalf("-run is required")
	}
}

func (c *common) defaultRun() {
	if c.run == "" {
		c.run = filepath.Join("data", time.Now().UTC().Format("20060102T150405Z"))
	}
	if err := os.MkdirAll(c.run, 0o755); err != nil {
		fatalf("%v", err)
	}
}

const usage = `usage: h3scan <stage> [flags]

stages, in order:
  sample     draw targets from a Tranco list (or a plain list) -> targets.jsonl
  fetch      HTTP/2 baseline + Alt-Svc for every target       -> fetch.jsonl
  dns        A, AAAA, HTTPS for every host seen               -> dns.jsonl
  endpoints  combine advertisements into endpoints             -> endpoints.jsonl
  probe      QUIC + HTTP/3 probe of every endpoint             -> probes.jsonl
  classify   assign ladder levels                              -> classified.jsonl
  all        run every stage after sample on an existing run

run "h3scan <stage> -h" for flags.
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	stage, args := os.Args[1], os.Args[2:]
	fs := flag.NewFlagSet(stage, flag.ExitOnError)
	var c common
	c.register(fs)

	var run func()
	switch stage {
	case "sample":
		run = sampleCmd(fs, &c)
	case "fetch":
		run = func() { c.requireRun(); fetchStage(&c) }
	case "dns":
		run = func() { c.requireRun(); dnsStage(&c) }
	case "endpoints":
		opt := endpointFlags(fs)
		union := fs.String("union", "", "comma-separated run dirs whose endpoints are added (probe the same IPs from here)")
		run = func() { c.requireRun(); endpointsStage(&c, *opt, *union) }
	case "probe":
		p := probeFlags(fs)
		run = func() { c.requireRun(); probeStage(&c, p) }
	case "classify":
		run = func() { c.requireRun(); classifyStage(&c) }
	case "all":
		opt := endpointFlags(fs)
		union := fs.String("union", "", "comma-separated run dirs whose endpoints are added")
		p := probeFlags(fs)
		run = func() {
			c.requireRun()
			fetchStage(&c)
			dnsStage(&c)
			endpointsStage(&c, *opt, *union)
			probeStage(&c, p)
			classifyStage(&c)
		}
	case "-h", "--help", "help":
		fmt.Print(usage)
		return
	default:
		fmt.Fprintf(os.Stderr, "unknown stage %q\n\n%s", stage, usage)
		os.Exit(2)
	}
	fs.Parse(args)
	if c.vantage == "" {
		c.vantage, _ = os.Hostname()
	}
	var err error
	if c.skip, err = loadExclude(c.exclude); err != nil {
		fatalf("%v", err)
	}
	logf("stage %s: run %s, vantage %s", stage, c.run, c.vantage)
	start := time.Now()
	run()
	logf("stage %s done in %s", stage, time.Since(start).Round(time.Millisecond))
}

func endpointFlags(fs *flag.FlagSet) *ladder.Options {
	o := &ladder.Options{}
	fs.BoolVar(&o.IPv6, "ipv6", false, "probe IPv6 addresses (the laptop has no IPv6 route)")
	fs.BoolVar(&o.ProbeDrafts, "probe-drafts", false, "also probe h3-NN draft tokens (over QUIC v1)")
	return o
}

func logf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, time.Now().Format("15:04:05 ")+format+"\n", args...)
}

func fatalf(format string, args ...any) {
	logf("error: "+format, args...)
	os.Exit(1)
}

// loadExclude loads a do-not-scan list: one domain per line, # comments.
// A domain also excludes its subdomains.
func loadExclude(path string) (func(string) bool, error) {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return func(string) bool { return false }, nil
	}
	if err != nil {
		return nil, err
	}
	var list []string
	for _, line := range strings.Split(string(data), "\n") {
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		if line = strings.ToLower(strings.TrimSpace(line)); line != "" {
			list = append(list, line)
		}
	}
	return func(d string) bool {
		d = strings.ToLower(d)
		for _, x := range list {
			if d == x || strings.HasSuffix(d, "."+x) {
				return true
			}
		}
		return false
	}, nil
}
