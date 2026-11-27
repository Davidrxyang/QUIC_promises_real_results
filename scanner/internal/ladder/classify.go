package ladder

import (
	"net/url"
	"slices"
	"strings"

	"github.com/davidrxyang/http3-scan/internal/fetch"
	"github.com/davidrxyang/http3-scan/internal/record"
)

// Classify assigns the delivery-ladder level (proposal Section 2.4):
//
//	0 no UDP response
//	1 some QUIC response, no completed h3 handshake
//	2 handshake completes with ALPN h3
//	3 certificate valid for the origin hostname
//	4 HTTP/3 GET returns a response
//	5 response equivalent to the HTTP/2 baseline (status and redirect target)
//
// f may be nil if the domain had no baseline fetch.
func Classify(p record.Probe, f *record.Fetch) record.Classified {
	c := record.Classified{Probe: p}
	r := p.Result

	switch r.Stage {
	case record.StageSkipped:
		c.Level, c.Reason = -1, "skipped: "+r.Error
		return c
	case record.StageLocal:
		// Our side failed (no route, socket limits): not a measurement.
		c.Level, c.Reason = -1, "local_error"
		return c
	case record.StageUDP:
		c.Level, c.Reason = 0, r.ErrorClass
		return c
	case record.StageQUIC, record.StageALPN:
		c.Level, c.Reason = 1, r.ErrorClass
		// Handshake packets arrived but no server Initial: the large
		// (1200-byte) datagrams were lost on the way, while small ones got
		// through. Seen from the campus network; points at the path, not the site.
		if r.ErrorClass == "timeout" && slices.Contains(r.PacketTypes, "handshake") && !slices.Contains(r.PacketTypes, "initial") {
			c.Reason = "timeout_no_server_initial"
		}
		return c
	case record.StageCert:
		c.Level, c.Reason = 2, "cert_"+r.CertProblem
		if r.CertProblem == "" {
			c.Reason = r.ErrorClass
		}
		return c
	case record.StageHTTP:
		c.Level, c.Reason = 3, r.ErrorClass
		// The HTTP/3 request timed out and HTTP/2 got no answer or a server
		// error either (e.g. a CDN's 522 after its origin timed out): the
		// origin is down or slow, not HTTP/3.
		if hop := baselineHop(p.Endpoint, f); r.ErrorClass == "timeout" &&
			(hop == nil || hop.Status == 0 || hop.Status >= 500) {
			c.Reason = "origin_unresponsive"
		}
		return c
	case record.StageDone:
		// handled below
	default:
		c.Level, c.Reason = -1, "invalid_probe: stage "+r.Stage
		return c
	}

	c.Level = 4
	hop := baselineHop(p.Endpoint, f)
	switch {
	case f == nil:
		c.Reason = "no_baseline" // domain not fetched in this run
		return c
	case hop == nil:
		// The URL is not in this run's redirect chain, e.g. an endpoint
		// added with -union whose site redirects differently from here.
		c.Reason = "baseline_url_not_seen"
		return c
	case hop.Status == 0:
		c.Reason = "baseline_failed"
		return c
	}
	c.BaselineStatus = hop.Status
	c.BaselineLoc = hop.Location
	if hop.Location == "" && f.FinalURL == hop.URL {
		c.BaselineTitle, c.BaselineSize = f.Title, f.BodySize
		m := f.Title == r.Title
		c.TitleMatch = &m
	}

	h2Challenged := hop.Challenge != "" || (c.BaselineTitle != "" && fetch.ChallengeTitle(c.BaselineTitle) != "")
	h3Challenged := r.Challenge != "" || fetch.ChallengeTitle(r.Title) != "" || fetch.ChallengeLocation(r.HTTPLocation) != ""
	switch {
	case r.HTTPStatus == hop.Status && SameTarget(r.HTTPLocation, hop.Location) && h2Challenged && h3Challenged:
		// Both protocols got the same bot-filter page: HTTP/3 answered like
		// HTTP/2, but the real page was never seen.
		c.Level, c.Reason = 5, "equivalent_challenged"
	case r.HTTPStatus == hop.Status && SameTarget(r.HTTPLocation, hop.Location):
		c.Level, c.Reason = 5, "equivalent"
	case h2Challenged:
		// The TCP baseline got a bot-filter page; HTTP/3 itself answered.
		c.Reason = "bot_filter_h2"
	case h3Challenged:
		c.Reason = "bot_filter_h3"
	case r.HTTPStatus != hop.Status:
		c.Reason = "status_differs"
	default:
		c.Reason = "redirect_differs"
	}
	return c
}

// SameTarget compares redirect targets on scheme, host and path. Query
// strings and fragments often carry per-request tokens, so they are ignored.
func SameTarget(a, b string) bool {
	if a == b {
		return true
	}
	ua, err1 := url.Parse(a)
	ub, err2 := url.Parse(b)
	if err1 != nil || err2 != nil {
		return false
	}
	pa, pb := ua.EscapedPath(), ub.EscapedPath()
	if pa == "" {
		pa = "/"
	}
	if pb == "" {
		pb = "/"
	}
	return strings.EqualFold(ua.Scheme, ub.Scheme) && hostPort(ua) == hostPort(ub) && pa == pb
}

// hostPort returns host:port with the scheme's default port filled in, so
// https://x.com:443/ and https://x.com/ compare equal.
func hostPort(u *url.URL) string {
	port := u.Port()
	if port == "" {
		switch strings.ToLower(u.Scheme) {
		case "https":
			port = "443"
		case "http":
			port = "80"
		}
	}
	return strings.ToLower(u.Hostname()) + ":" + port
}

// baselineHop finds the TCP response for the URL the probe requested.
func baselineHop(ep record.Endpoint, f *record.Fetch) *record.Hop {
	if f == nil {
		return nil
	}
	for i := range f.Hops {
		if f.Hops[i].URL == ep.RequestURL {
			return &f.Hops[i]
		}
	}
	return nil
}
