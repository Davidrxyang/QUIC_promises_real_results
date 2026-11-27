package fetch

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
)

// RobotsToken is the product token matched against robots.txt user-agent
// lines; it is the name in our User-Agent.
const RobotsToken = "http3-scan"

// MaxRobots is how much of a robots.txt is parsed (RFC 9309 asks for at
// least 500 KiB).
const MaxRobots = 500 << 10

// Robots verdicts, recorded in Hop.Robots.
const (
	RobotsAllow       = "allow"
	RobotsDisallow    = "disallow"
	RobotsUnreachable = "unreachable" // network error; the request itself goes ahead and fails or not on its own
)

// robotsRule is one allow or disallow line.
type robotsRule struct {
	allow   bool
	pattern string
}

// robotsEntry is the cached robots.txt of one origin.
type robotsEntry struct {
	once        sync.Once
	unreachable bool
	disallowAll bool // 5xx: RFC 9309 says assume complete disallow
	rules       []robotsRule
}

// robots returns the verdict for rawURL, fetching the origin's robots.txt
// on first use. Each origin's file is fetched once per Fetcher.
func (f *Fetcher) robots(ctx context.Context, rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return RobotsAllow // the request fails on its own
	}
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	if u.RawQuery != "" {
		path += "?" + u.RawQuery
	}
	v, _ := f.robotsCache.LoadOrStore(Origin(u), &robotsEntry{})
	e := v.(*robotsEntry)
	e.once.Do(func() { f.loadRobots(ctx, u, e) })
	switch {
	case e.unreachable:
		return RobotsUnreachable
	case e.disallowAll || !robotsAllowed(e.rules, path):
		return RobotsDisallow
	}
	return RobotsAllow
}

// loadRobots fetches <origin>/robots.txt, following up to five redirects
// (RFC 9309, Section 2.3.1.2). 4xx means no restrictions; 5xx means
// complete disallow. A network error is recorded as unreachable: RFC 9309
// treats it like 5xx, but the homepage request that follows sends nothing a
// server that cannot be reached would see, and it records why it failed.
func (f *Fetcher) loadRobots(ctx context.Context, u *url.URL, e *robotsEntry) {
	next := (&url.URL{Scheme: u.Scheme, Host: u.Host, Path: "/robots.txt"}).String()
	for i := 0; i <= 5; i++ {
		release := f.wait(ctx, next)
		status, loc, body, err := f.getRobots(ctx, next)
		release()
		switch {
		case err != nil:
			e.unreachable = true
			return
		case status >= 200 && status < 300:
			e.rules = parseRobots(body, RobotsToken)
			return
		case isRedirect(status) && loc != "":
			lu, err := url.Parse(next)
			if err != nil {
				return
			}
			if lu, err = lu.Parse(loc); err != nil || (lu.Scheme != "https" && lu.Scheme != "http") {
				return
			}
			next = lu.String()
			continue
		case status >= 500:
			e.disallowAll = true
			return
		}
		return // 4xx or other: no restrictions
	}
	// Too many redirects: treated as unavailable (4xx), i.e. no restrictions.
}

func (f *Fetcher) getRobots(ctx context.Context, rawURL string) (int, string, []byte, error) {
	ctx, cancel := context.WithTimeout(ctx, f.Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return 0, "", nil, err
	}
	SetHeaders(req, f.UserAgent)
	req.Header.Set("Accept", "text/plain,*/*;q=0.8")
	resp, err := f.client.Do(req)
	if err != nil {
		return 0, "", nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, MaxRobots))
	return resp.StatusCode, resp.Header.Get("Location"), body, nil
}

// parseRobots returns the rules that apply to token (RFC 9309): those of
// every group naming token (case-insensitive), or else those of every "*"
// group. Other lines (sitemap, crawl-delay) are ignored.
func parseRobots(body []byte, token string) []robotsRule {
	token = strings.ToLower(token)
	var mine, star []robotsRule
	var agents []string // user-agents of the current group
	inRules := false    // a rule line was seen since the last user-agent line
	named := false      // some group names token, so the "*" groups do not apply
	sc := bufio.NewScanner(bytes.NewReader(body))
	sc.Buffer(make([]byte, 64<<10), MaxRobots)
	for sc.Scan() {
		line := sc.Text()
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		key, val, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		key = strings.ToLower(strings.TrimSpace(key))
		val = strings.TrimSpace(val)
		switch key {
		case "user-agent":
			if inRules {
				agents, inRules = nil, false
			}
			agents = append(agents, strings.ToLower(val))
			named = named || strings.EqualFold(val, token)
		case "allow", "disallow":
			inRules = true
			if val == "" {
				continue // "Disallow:" with no path allows everything
			}
			r := robotsRule{allow: key == "allow", pattern: val}
			for _, a := range agents {
				switch a {
				case token:
					mine = append(mine, r)
				case "*":
					star = append(star, r)
				}
			}
		}
	}
	if named {
		return mine
	}
	return star
}

// robotsAllowed applies the most specific (longest) matching rule; allow
// wins a tie. /robots.txt itself is always allowed.
func robotsAllowed(rules []robotsRule, path string) bool {
	if path == "/robots.txt" {
		return true
	}
	best, allow := -1, true
	for _, r := range rules {
		if !robotsMatch(r.pattern, path) {
			continue
		}
		if n := len(r.pattern); n > best || (n == best && r.allow) {
			best, allow = n, r.allow
		}
	}
	return allow
}

// robotsMatch matches a path against a pattern with * (any run of
// characters) and a trailing $ (end of path); otherwise it is a prefix match.
func robotsMatch(pattern, path string) bool {
	anchored := strings.HasSuffix(pattern, "$")
	pattern = strings.TrimSuffix(pattern, "$")
	parts := strings.Split(pattern, "*")
	if !strings.HasPrefix(path, parts[0]) {
		return false
	}
	pos := len(parts[0])
	for i, p := range parts[1:] {
		if anchored && i == len(parts)-2 {
			// The last part must end the path, at or after pos.
			return len(path)-len(p) >= pos && strings.HasSuffix(path, p)
		}
		j := strings.Index(path[pos:], p)
		if j < 0 {
			return false
		}
		pos += j + len(p)
	}
	return !anchored || pos == len(path)
}
