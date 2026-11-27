package fetch

import (
	"context"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/davidrxyang/http3-scan/internal/record"
)

func TestParseRobots(t *testing.T) {
	tests := []struct {
		body string
		path string
		want bool
	}{
		{"", "/", true},
		{"User-agent: *\nDisallow: /", "/", false},
		{"User-agent: *\nDisallow:", "/", true},
		{"User-agent: *\nDisallow: /private", "/", true},
		{"User-agent: *\nDisallow: /private", "/private/x", false},
		{"User-agent: googlebot\nDisallow: /", "/", true}, // another crawler's group
		{"User-agent: HTTP3-Scan\nDisallow: /", "/", false},
		// Our own group replaces the "*" group, even with no rules.
		{"User-agent: *\nDisallow: /\n\nUser-agent: http3-scan\nAllow: /", "/", true},
		{"User-agent: *\nDisallow: /\n\nUser-agent: http3-scan\nDisallow:", "/", true},
		// Several user-agents share one group; a rule line ends the list.
		{"User-agent: a\nUser-agent: *\nDisallow: /\nUser-agent: b\nAllow: /", "/", false},
		// Longest match wins; allow wins a tie.
		{"User-agent: *\nDisallow: /\nAllow: /$", "/", true},
		{"User-agent: *\nDisallow: /\nAllow: /$", "/x", false},
		{"User-agent: *\nAllow: /a\nDisallow: /a", "/a", true},
		{"User-agent: *\nDisallow: /*.php$", "/index.php", false},
		{"User-agent: *\nDisallow: /*.php$", "/index.php?x=1", true},
		{"User-agent: *\nDisallow: /*?", "/?lang=en", false},
		{"user-agent: * # all\ndisallow: / # everything", "/", false},
		{"User-agent: *\nDisallow: /", "/robots.txt", true},
		{"<html><body>not a robots file</body></html>", "/", true},
	}
	for _, tt := range tests {
		if got := robotsAllowed(parseRobots([]byte(tt.body), RobotsToken), tt.path); got != tt.want {
			t.Errorf("%q %s: got %v, want %v", tt.body, tt.path, got, tt.want)
		}
	}
}

func TestFetchRobots(t *testing.T) {
	var robotsHits, pageHits atomic.Int64
	robots := map[string]func(http.ResponseWriter){}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/robots.txt" {
			robotsHits.Add(1)
			robots[r.Host](w)
			return
		}
		pageHits.Add(1)
		if r.URL.Path == "/" && r.URL.Query().Get("go") != "" {
			http.Redirect(w, r, "/private/", http.StatusFound)
			return
		}
		w.Write([]byte("<title>ok</title>"))
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "https://")
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())

	tests := []struct {
		name      string
		robots    func(http.ResponseWriter)
		wantPages int64
		wantErr   string
	}{
		{"404", func(w http.ResponseWriter) { http.NotFound(w, nil) }, 1, ""},
		{"disallow all", func(w http.ResponseWriter) { w.Write([]byte("User-agent: *\nDisallow: /")) }, 0, ErrRobots},
		{"503", func(w http.ResponseWriter) { w.WriteHeader(503) }, 0, ErrRobots},
		{"other path", func(w http.ResponseWriter) { w.Write([]byte("User-agent: *\nDisallow: /private")) }, 1, ""},
	}
	for _, tt := range tests {
		robotsHits.Store(0)
		pageHits.Store(0)
		robots[host] = tt.robots
		f := New("test", 5*time.Second, roots)
		f.Robots = true
		r := f.Fetch(context.Background(), record.Target{Domain: host})
		if r.Error != tt.wantErr || pageHits.Load() != tt.wantPages || robotsHits.Load() != 1 {
			t.Errorf("%s: error %q, %d page and %d robots requests", tt.name, r.Error, pageHits.Load(), robotsHits.Load())
		}
		// Second domain on the same origin: robots.txt comes from the cache.
		f.Fetch(context.Background(), record.Target{Domain: host})
		if robotsHits.Load() != 1 {
			t.Errorf("%s: robots.txt fetched %d times", tt.name, robotsHits.Load())
		}
	}

	// A redirect to a disallowed path stops before requesting it.
	robots[host] = func(w http.ResponseWriter) { w.Write([]byte("User-agent: *\nDisallow: /private")) }
	pageHits.Store(0)
	f := New("test", 5*time.Second, roots)
	f.Robots = true
	out := record.Fetch{}
	f.follow(context.Background(), srv.URL+"/?go=1", &out)
	if pageHits.Load() != 1 || len(out.Hops) != 2 || out.Hops[1].Error != ErrRobots || out.Hops[0].Robots != RobotsAllow {
		t.Errorf("redirect: %d page requests, hops %+v", pageHits.Load(), out.Hops)
	}
}
