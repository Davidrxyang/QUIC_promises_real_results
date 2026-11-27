package main

import (
	"bufio"
	"context"
	"encoding/csv"
	"encoding/json"
	"flag"
	"io"
	"math/rand/v2"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/davidrxyang/http3-scan/internal/fetch"
	"github.com/davidrxyang/http3-scan/internal/jsonl"
	"github.com/davidrxyang/http3-scan/internal/ladder"
	"github.com/davidrxyang/http3-scan/internal/probe"
	"github.com/davidrxyang/http3-scan/internal/record"
	"github.com/davidrxyang/http3-scan/internal/vantage"
)

// ---- sample ----

func sampleCmd(fs *flag.FlagSet, c *common) func() {
	tranco := fs.String("tranco", "", "Tranco CSV (rank,domain)")
	list := fs.String("list", "", "plain list of domains instead of Tranco (one per line)")
	tier := fs.String("tier", record.TierTest, "tier name for -list targets")
	controls := fs.String("controls", "lists/controls.txt", "control domains ('' for none)")
	perTier := fs.Int("per-tier", 100, "domains per Tranco tier; 0 = every domain of the tier (breadth scan)")
	seed := fs.Uint64("seed", 1, "random seed")
	advFrom := fs.String("advertising-from", "", "comma-separated run dirs: take only the domains that advertised h3 in any of them")

	return func() {
		c.defaultRun()
		skip := c.skip
		var targets []record.Target
		seen := map[string]bool{}
		add := func(t record.Target) {
			if skip(t.Domain) {
				logf("excluded %s", t.Domain)
				return
			}
			if seen[t.Domain] {
				return
			}
			seen[t.Domain] = true
			targets = append(targets, t)
		}
		// Tranco tiers first: a domain drawn for a tier keeps its rank and
		// tier, even if it is also a control or in another list.
		if *tranco != "" {
			ranked, err := readTranco(*tranco)
			if err != nil {
				fatalf("%v", err)
			}
			rng := rand.New(rand.NewPCG(*seed, *seed))
			tiers := []struct {
				name   string
				lo, hi int // inclusive ranks
			}{
				{record.TierTop, 1, 10_000},
				{record.TierMid, 10_001, 100_000},
				{record.TierTail, 100_001, 1_000_000},
			}
			for _, tr := range tiers {
				var pool []record.Target
				for _, t := range ranked {
					if t.Rank >= tr.lo && t.Rank <= tr.hi {
						pool = append(pool, record.Target{Domain: t.Domain, Rank: t.Rank, Tier: tr.name})
					}
				}
				// Shuffle the whole tier, then skip excluded domains, so an
				// opt-out replaces one domain instead of reshuffling the tier.
				rng.Shuffle(len(pool), func(i, j int) { pool[i], pool[j] = pool[j], pool[i] })
				var picked []record.Target
				for _, t := range pool {
					if *perTier > 0 && len(picked) == *perTier {
						break
					}
					if !skip(t.Domain) && !seen[t.Domain] {
						seen[t.Domain] = true
						picked = append(picked, t)
					}
				}
				sort.Slice(picked, func(i, j int) bool { return picked[i].Rank < picked[j].Rank })
				targets = append(targets, picked...)
			}
		}
		for _, dir := range strings.Split(*advFrom, ",") {
			if dir = strings.TrimSpace(dir); dir == "" {
				continue
			}
			for _, e := range mustRead[record.Endpoint](filepath.Join(dir, "endpoints.jsonl")) {
				add(e.Target)
			}
		}
		if *controls != "" {
			ds, err := readList(*controls)
			if err != nil {
				fatalf("%v", err)
			}
			for _, d := range ds {
				if seen[d] {
					logf("control %s is already a target; it keeps its tier", d)
				}
				add(record.Target{Domain: d, Tier: record.TierControl})
			}
		}
		if *list != "" {
			ds, err := readList(*list)
			if err != nil {
				fatalf("%v", err)
			}
			for _, d := range ds {
				add(record.Target{Domain: d, Tier: *tier})
			}
		}
		if len(targets) == 0 {
			fatalf("no targets: give -tranco, -list and/or -advertising-from")
		}

		w := create(c.path("targets.jsonl"))
		for _, t := range targets {
			w.Write(t)
		}
		closeW(w)
		writeMeta(c, "sample", map[string]any{
			"tranco": filepath.Base(*tranco), "list": *list, "controls": *controls, "advertising_from": *advFrom,
			"per_tier": *perTier, "seed": *seed, "targets": len(targets),
		})
		logf("%d targets -> %s", len(targets), c.path("targets.jsonl"))
	}
}

func readList(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		if line = strings.TrimSpace(line); line != "" {
			out = append(out, strings.ToLower(line))
		}
	}
	return out, sc.Err()
}

func readTranco(path string) ([]record.Target, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	r := csv.NewReader(bufio.NewReader(f))
	r.FieldsPerRecord = 2
	var out []record.Target
	for {
		row, err := r.Read()
		if err != nil {
			if err == io.EOF {
				return out, nil
			}
			return nil, err
		}
		rank, err := strconv.Atoi(row[0])
		if err != nil {
			continue // header or junk
		}
		out = append(out, record.Target{Domain: strings.ToLower(row[1]), Rank: rank})
	}
}

// ---- fetch ----

// recordVantage appends the vantage details to vantage.jsonl, so every
// network stage of a run says where it ran from.
func recordVantage(c *common, stage string) vantage.Info {
	server := ""
	if res, err := c.resolver(); err == nil {
		server = res.Server
	}
	in := vantage.Collect(c.vantage, stage, server)
	f, err := os.OpenFile(c.path("vantage.jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		fatalf("%v", err)
	}
	defer f.Close()
	b, _ := json.Marshal(in)
	f.Write(append(b, '\n'))
	logf("vantage %s: %s %s / %s %s", in.Label, in.PublicIPv4, asnOf(in.ASN4), in.PublicIPv6, asnOf(in.ASN6))
	return in
}

func asnOf(s string) string {
	if i := strings.IndexByte(s, '|'); i >= 0 {
		return "AS" + strings.TrimSpace(s[:i])
	}
	return s
}

func fetchStage(c *common) {
	recordVantage(c, "fetch")
	targets := mustRead[record.Target](c.path("targets.jsonl"))
	roots, err := c.roots()
	if err != nil {
		fatalf("%v", err)
	}
	f := fetch.New(c.userAgent(), c.fetchTO, roots)
	f.Skip = c.skip
	f.Limit = c.limiter()
	f.Robots = c.robots
	// Open the output first: with -resume this cuts off a record that was
	// half-written when the run stopped, before the finished ones are read.
	w := output(c, "fetch.jsonl")
	done := map[string]bool{}
	if c.resume {
		eachOptional(c.path("fetch.jsonl"), func(r record.Fetch) { done[r.Domain] = true })
		logf("resume: %d domains already fetched", len(done))
	}
	var kept []record.Target
	for _, t := range targets {
		if c.skip(t.Domain) {
			logf("excluded %s", t.Domain)
			continue
		}
		if !done[t.Domain] {
			kept = append(kept, t)
		}
	}
	targets = kept
	var ok, www, robots atomic.Int64
	forEach(targets, c.workers, func(t record.Target) {
		r := f.Fetch(context.Background(), t)
		if r.Error == fetch.ErrRobots {
			robots.Add(1)
		}
		if r.Error == "" {
			ok.Add(1)
			if r.WWWFallback {
				www.Add(1)
			}
		}
		w.Write(r)
	})
	closeW(w)
	logf("fetched %d/%d domains with a response (%d via www. fallback, %d disallowed by robots.txt)",
		ok.Load(), len(targets), www.Load(), robots.Load())
}

// ---- dns ----

func dnsStage(c *common) {
	targets := mustRead[record.Target](c.path("targets.jsonl"))
	recordVantage(c, "dns")
	res, err := c.resolver()
	if err != nil {
		fatalf("%v", err)
	}
	logf("resolver %s", res.Server)

	seen := map[string]bool{}
	var next []string
	want := func(h string) {
		h = strings.ToLower(strings.Trim(h, "[]"))
		if h == "" || h == "." || seen[h] || isIP(h) || c.skip(h) {
			return
		}
		seen[h] = true
		next = append(next, h)
	}
	for _, t := range targets {
		want(hostOnly(t.Domain))
	}
	// Streamed: only the host names are kept.
	eachOptional(c.path("fetch.jsonl"), func(f record.Fetch) {
		for _, h := range f.Hops {
			if u, err := url.Parse(h.URL); err == nil {
				want(u.Hostname())
			}
			for _, e := range h.AltSvc.Entries {
				want(e.Host)
			}
		}
	})

	w := create(c.path("dns.jsonl"))
	total := 0
	// Query in rounds so HTTPS alias and service targets get looked up too.
	for round := 0; len(next) > 0 && round < 4; round++ {
		hosts := next
		next = nil
		var mu sync.Mutex
		forEach(hosts, c.workers, func(h string) {
			r := res.Host(h)
			w.Write(r)
			mu.Lock()
			for _, rr := range r.HTTPS {
				want(rr.Target)
			}
			mu.Unlock()
		})
		total += len(hosts)
	}
	closeW(w)
	logf("queried %d hosts", total)
}

func hostOnly(d string) string {
	if u, err := url.Parse("https://" + d); err == nil {
		return u.Hostname()
	}
	return d
}

func isIP(h string) bool { return strings.Count(h, ":") > 1 || strings.Trim(h, "0123456789.") == "" }

// ---- endpoints ----

func endpointsStage(c *common, opt ladder.Options, union string) {
	byHost := map[string]record.HostDNS{}
	for _, h := range readOptional[record.HostDNS](c.path("dns.jsonl")) {
		byHost[h.Host] = h
	}
	if strings.TrimSpace(union) == "" {
		endpointsStream(c, opt, byHost)
		return
	}
	fetches := mustRead[record.Fetch](c.path("fetch.jsonl"))
	sort.Slice(fetches, func(i, j int) bool { return fetches[i].Domain < fetches[j].Domain })

	var all []record.Endpoint
	byID := map[string]int{}
	domains := 0
	for _, f := range fetches {
		eps := ladder.Endpoints(f, byHost, opt)
		if len(eps) > 0 {
			domains++
		}
		for _, e := range eps {
			e.ResolvedBy = []string{c.vantage}
			byID[e.ID] = len(all)
			all = append(all, e)
		}
	}
	local := len(all)
	fetched := map[string]bool{}
	robotsBlocked := map[string]bool{} // request URLs robots.txt disallows here
	for _, f := range fetches {
		fetched[f.Domain] = true
		for _, h := range f.Hops {
			if h.Error == fetch.ErrRobots {
				robotsBlocked[h.URL] = true
			}
		}
	}
	noBaseline := map[string]bool{}

	// Add endpoints other vantage points resolved, so the same addresses are
	// probed from here. IDs depend only on the endpoint's fields, so they
	// match across runs.
	for _, dir := range strings.Split(union, ",") {
		if dir = strings.TrimSpace(dir); dir == "" {
			continue
		}
		label := runLabel(dir)
		for _, e := range mustRead[record.Endpoint](filepath.Join(dir, "endpoints.jsonl")) {
			if i, ok := byID[e.ID]; ok {
				if !slices.Contains(all[i].ResolvedBy, label) {
					all[i].ResolvedBy = append(all[i].ResolvedBy, label)
				}
				continue
			}
			e.ResolvedBy = []string{label}
			e.Skip = ladder.SkipReason(e, opt) // the other run may have used other options
			if robotsBlocked[e.RequestURL] {
				e.Skip = ladder.SkipRobots
			}
			if !fetched[e.Domain] {
				noBaseline[e.Domain] = true
			}
			byID[e.ID] = len(all)
			all = append(all, e)
		}
	}

	w := create(c.path("endpoints.jsonl"))
	excluded := 0
	for _, e := range all {
		if c.skip(e.Domain) || c.skip(e.AltHost) || c.skip(e.OriginHost) {
			e.Skip = "excluded"
			excluded++
		}
		w.Write(e)
	}
	if excluded > 0 {
		logf("%d endpoints skipped by the do-not-scan list", excluded)
	}
	closeW(w)
	logf("%d endpoints from %d/%d domains advertising h3; %d added from other vantage points",
		local, domains, len(fetches), len(all)-local)
	if len(noBaseline) > 0 {
		logf("warning: %d domains from -union are not in this run's targets, so they have no "+
			"HTTP/2 baseline here; build targets with -advertising-from listing every run", len(noBaseline))
	}
}

// endpointsStream is endpointsStage without -union: endpoints are written as
// each domain's fetch record is read, so a breadth scan's fetch records and
// endpoints never all sit in memory. Domains are visited in file order
// instead of sorted; endpoint IDs, and so the results, do not depend on it.
func endpointsStream(c *common, opt ladder.Options, byHost map[string]record.HostDNS) {
	w := create(c.path("endpoints.jsonl"))
	n, domains, fetched, excluded := 0, 0, 0, 0
	err := jsonl.Each(c.path("fetch.jsonl"), func(f record.Fetch) error {
		fetched++
		eps := ladder.Endpoints(f, byHost, opt)
		if len(eps) > 0 {
			domains++
		}
		for _, e := range eps {
			e.ResolvedBy = []string{c.vantage}
			if c.skip(e.Domain) || c.skip(e.AltHost) || c.skip(e.OriginHost) {
				e.Skip = "excluded"
				excluded++
			}
			n++
			if err := w.Write(e); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		fatalf("%v", err)
	}
	closeW(w)
	if excluded > 0 {
		logf("%d endpoints skipped by the do-not-scan list", excluded)
	}
	logf("%d endpoints from %d/%d domains advertising h3", n, domains, fetched)
}

// runLabel returns the vantage label recorded in a run directory, or the
// directory name if the run has none.
func runLabel(dir string) string {
	if vs := readOptional[vantage.Info](filepath.Join(dir, "vantage.jsonl")); len(vs) > 0 {
		return vs[0].Label
	}
	return filepath.Base(filepath.Clean(dir))
}

// ---- probe ----

type probeOpts struct {
	retries int
	force   bool
	aia     bool
}

func probeFlags(fs *flag.FlagSet) *probeOpts {
	p := &probeOpts{}
	fs.IntVar(&p.retries, "retries", 1, "retries after a failure before the handshake")
	fs.BoolVar(&p.force, "force", false, "continue even if the control domains fail")
	fs.BoolVar(&p.aia, "aia", true, "on an unknown_authority certificate, fetch the missing intermediate (AIA) and record whether the chain then verifies")
	return p
}

func probeStage(c *common, po *probeOpts) {
	if po.retries < 0 {
		fatalf("-retries must be 0 or more")
	}
	in := recordVantage(c, "probe")
	eps := mustRead[record.Endpoint](c.path("endpoints.jsonl"))
	v6 := 0
	for i, e := range eps {
		// Re-check the do-not-scan list: endpoints.jsonl may predate an opt-out.
		if c.skip(e.Domain) || c.skip(e.AltHost) || c.skip(e.OriginHost) {
			eps[i].Skip = "excluded"
		}
		if eps[i].Skip == "" && e.Family == "ipv6" {
			v6++
		}
	}
	if v6 > 0 && !in.IPv6 && !po.force {
		fatalf("%d IPv6 endpoints to probe but this vantage has no working IPv6; "+
			"they would all look unreachable. Rebuild endpoints without -ipv6, or use -force.", v6)
	}
	roots, err := c.roots()
	if err != nil {
		fatalf("%v", err)
	}
	pr := &probe.Prober{Timeout: c.timeout, Retries: po.retries, RetryDelay: time.Second, RequestTimeout: c.fetchTO, Roots: roots, UserAgent: c.userAgent()}
	if po.aia {
		pr.AIA = probe.NewAIAFetcher(c.userAgent())
	}
	lim := c.limiter()

	w := output(c, "probes.jsonl") // first, as in fetchStage
	defer closeW(w)
	done := map[string]bool{}
	if c.resume {
		eachOptional(c.path("probes.jsonl"), func(p record.Probe) { done[p.ID] = true })
		logf("resume: %d endpoints already probed", len(done))
	}

	// One group per domain, probed sequentially, so a domain never sees
	// parallel probes from us. Groups hold indices into eps, not copies.
	groups := map[string][]int{}
	var control, rest []string
	controlsDone := true
	for i, e := range eps {
		if done[e.ID] {
			continue
		}
		if _, ok := groups[e.Domain]; !ok {
			if e.Tier == record.TierControl {
				control = append(control, e.Domain)
			} else {
				rest = append(rest, e.Domain)
			}
		}
		if e.Tier == record.TierControl {
			controlsDone = false
		}
		groups[e.Domain] = append(groups[e.Domain], i)
	}

	// Probe domains in a fixed shuffled order, so one operator's domains
	// (google.co.uk, google.de, ...) are not probed back to back.
	rng := rand.New(rand.NewPCG(1, 2))
	rng.Shuffle(len(control), func(i, j int) { control[i], control[j] = control[j], control[i] })
	rng.Shuffle(len(rest), func(i, j int) { rest[i], rest[j] = rest[j], rest[i] })

	// The same (URL, ALPN, address, port) comes from both signals and from
	// many domains that redirect to one site (132 Google domains end at
	// www.google.com). Probe it once per scan and copy the result. A result
	// is kept only until its last copy is written, so memory stays small.
	type flight struct {
		once sync.Once
		p    record.Probe
		left int // copies still to write
	}
	probeKey := func(e record.Endpoint) string {
		return strings.Join([]string{e.RequestURL, e.ALPN, e.Address, strconv.Itoa(e.Port), e.Skip}, "|")
	}
	var flightsMu sync.Mutex
	flights := map[string]*flight{}
	for _, idx := range groups {
		for _, i := range idx {
			k := probeKey(eps[i])
			if flights[k] == nil {
				flights[k] = &flight{}
			}
			flights[k].left++
		}
	}
	distinct := len(flights)
	var local atomic.Int64
	probeOnce := func(e record.Endpoint) record.Probe {
		key := probeKey(e)
		flightsMu.Lock()
		f := flights[key]
		flightsMu.Unlock()
		f.once.Do(func() {
			if e.Skip == "" {
				release, _ := lim.Wait(context.Background(), e.Address)
				defer release()
			}
			f.p = pr.Probe(context.Background(), e)
		})
		p := f.p
		p.Endpoint = e
		flightsMu.Lock()
		if f.left--; f.left == 0 {
			delete(flights, key)
		}
		flightsMu.Unlock()
		return p
	}

	run := func(domains []string) (reached int) {
		var n atomic.Int64
		forEach(domains, c.workers, func(d string) {
			good := false
			for _, i := range groups[d] {
				p := probeOnce(eps[i])
				w.Write(p)
				good = good || p.Result.Stage == record.StageDone
				if p.Result.Stage == record.StageLocal {
					local.Add(1)
				}
			}
			if good {
				n.Add(1)
			}
		})
		return int(n.Load())
	}

	if c.resume && len(done) > 0 && controlsDone {
		logf("resume: controls were probed before the interruption; not checked again")
	} else if len(control) > 0 {
		got := run(control)
		logf("controls: %d/%d domains got an HTTP/3 response", got, len(control))
		if got*2 < len(control) && !po.force {
			fatalf("fewer than half of the control domains work over HTTP/3; " +
				"the local network may be blocking UDP 443. Use -force to continue anyway.")
		}
	}
	got := run(rest)
	logf("targets: %d/%d domains got an HTTP/3 response", got, len(rest))
	logf("%d endpoints, %d distinct probes", len(eps), distinct)
	if n := local.Load(); n > 0 {
		logf("warning: %d probes failed on our side (stage local: sockets, routes, file "+
			"descriptors); they are not measurements. Check ulimit -n and the network.", n)
	}
}

// ---- classify ----

func classifyStage(c *common) {
	fetches := map[string]*record.Fetch{}
	for _, f := range mustRead[record.Fetch](c.path("fetch.jsonl")) {
		fetches[f.Domain] = &f
	}
	w := create(c.path("classified.jsonl"))
	levels := map[int]int{}
	// Probes are streamed: a breadth scan has millions of them.
	err := jsonl.Each(c.path("probes.jsonl"), func(p record.Probe) error {
		cl := ladder.Classify(p, fetches[p.Domain])
		levels[cl.Level]++
		return w.Write(cl)
	})
	if err != nil {
		fatalf("%v", err)
	}
	closeW(w)
	logf("levels (endpoints): %v", levels)
}

// ---- helpers ----

// forEach runs fn over items with n workers.
func forEach[T any](items []T, n int, fn func(T)) {
	ch := make(chan T)
	var wg sync.WaitGroup
	var done atomic.Int64
	// About 200 progress lines per stage, but at least every 50 items.
	every := max(int64(len(items))/200, 50)
	start := time.Now()
	for range max(n, 1) {
		wg.Go(func() {
			for it := range ch {
				fn(it)
				if d := done.Add(1); d%every == 0 {
					left := time.Duration(float64(time.Since(start)) / float64(d) * float64(int64(len(items))-d))
					logf("  %d/%d (about %s left)", d, len(items), left.Round(time.Minute))
				}
			}
		})
	}
	for _, it := range items {
		ch <- it
	}
	close(ch)
	wg.Wait()
}

func mustRead[T any](path string) []T {
	v, err := jsonl.Read[T](path)
	if err != nil {
		fatalf("%v", err)
	}
	return v
}

func readOptional[T any](path string) []T {
	v, err := jsonl.Read[T](path)
	if err != nil && !os.IsNotExist(err) {
		fatalf("%v", err)
	}
	return v
}

// eachOptional streams the records of path into fn; a missing file has none.
func eachOptional[T any](path string, fn func(T)) {
	err := jsonl.Each(path, func(v T) error { fn(v); return nil })
	if err != nil && !os.IsNotExist(err) {
		fatalf("%v", err)
	}
}

// output opens a stage's output file: truncated, or appended to with -resume.
func output(c *common, name string) *jsonl.Writer {
	if !c.resume {
		return create(c.path(name))
	}
	w, err := jsonl.Append(c.path(name))
	if err != nil {
		fatalf("%v", err)
	}
	return w
}

func create(path string) *jsonl.Writer {
	w, err := jsonl.Create(path)
	if err != nil {
		fatalf("%v", err)
	}
	return w
}

func closeW(w *jsonl.Writer) {
	if err := w.Close(); err != nil {
		fatalf("%v", err)
	}
}

func writeMeta(c *common, stage string, m map[string]any) {
	m["time"] = time.Now().UTC()
	m["user_agent"] = c.userAgent()
	b, _ := json.MarshalIndent(m, "", "  ")
	if err := os.WriteFile(c.path("meta-"+stage+".json"), b, 0o644); err != nil {
		fatalf("%v", err)
	}
}
