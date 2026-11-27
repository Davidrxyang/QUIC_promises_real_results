// Package probe connects to one advertised HTTP/3 endpoint with quic-go and
// records how far the connection gets. It never falls back to TCP.
package probe

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/quic-go/qlogwriter"

	"github.com/davidrxyang/http3-scan/internal/fetch"
	"github.com/davidrxyang/http3-scan/internal/record"
)

// Prober holds the probe settings.
type Prober struct {
	Timeout        time.Duration  // handshake timeout, and again for the HTTP/3 request
	Retries        int            // extra attempts after a failure before the handshake
	RetryDelay     time.Duration  // pause before a retry
	RequestTimeout time.Duration  // HTTP/3 request; same as the HTTP/2 baseline's, so both get equal time
	Roots          *x509.CertPool // nil means the system roots
	UserAgent      string

	// Variants for the L3 client check (the client check in the paper's validation); all off
	// in the scans.
	MinimalHeaders  bool   // only User-Agent and "accept: */*", no gzip (as the aioquic probe sends)
	ClassicKeyShare bool   // X25519 only, no post-quantum key share (one-packet ClientHello)
	SmallPackets    bool   // 1200-byte packets, no path MTU discovery (as aioquic sends)
	QlogDir         string // write a qlog per connection here

	// AIA: on an unknown_authority certificate, fetch the missing
	// intermediate from the leaf's AIA URL and verify again, as some
	// browsers do. The result is recorded; the level does not change.
	AIA *AIAFetcher
}

// Probe runs up to 1+Retries attempts against ep.
func (p *Prober) Probe(ctx context.Context, ep record.Endpoint) record.Probe {
	out := record.Probe{Endpoint: ep}
	if ep.Skip != "" {
		out.Result = record.Attempt{Start: time.Now().UTC(), Stage: record.StageSkipped, Error: ep.Skip}
		out.Attempts = []record.Attempt{out.Result}
		return out
	}
	for i := 0; i <= p.Retries; i++ {
		if i > 0 {
			select {
			case <-ctx.Done():
				return out
			case <-time.After(p.RetryDelay):
			}
		}
		a := p.attempt(ctx, ep)
		out.Attempts = append(out.Attempts, a)
		out.Result = a
		if !retryable(a) || ctx.Err() != nil {
			break
		}
	}
	return out
}

// retryable is true for failures that may be transient: nothing came back,
// the handshake timed out, or the server aborted the handshake with a TLS
// alert (Cloudflare does this intermittently under load).
func retryable(a record.Attempt) bool {
	switch a.Stage {
	case record.StageLocal:
		return true // e.g. a momentary file-descriptor shortage
	case record.StageUDP:
		return a.ErrorClass != ClassICMP
	case record.StageQUIC:
		if a.ErrorClass == ClassTLSAlert {
			// handshake_failure (40) and internal_error (80) come and go;
			// others, like no_application_protocol (120), do not.
			return strings.Contains(a.Error, "(alert 40,") || strings.Contains(a.Error, "(alert 80,")
		}
		return a.ErrorClass == ClassTimeout
	}
	return false
}

func (p *Prober) attempt(ctx context.Context, ep record.Endpoint) (a record.Attempt) {
	a.Start = time.Now().UTC()
	defer func() { a.TotalMS = ms(time.Since(a.Start)) }()

	ip := net.ParseIP(ep.Address)
	if ip == nil {
		a.Stage, a.ErrorClass, a.Error = record.StageLocal, ClassLocal, "bad address "+ep.Address
		return a
	}
	raddr := &net.UDPAddr{IP: ip, Port: ep.Port}

	// The certificate is verified during the handshake, as a browser does.
	// (Skipping verification changes how some servers answer: Google closes
	// with "Invalid SNI provided".)
	conn, pc, tr, err := p.dial(ctx, ep, raddr, false)
	if pc != nil {
		defer pc.Close()
		a.PacketsRecv, a.PacketTypes = pc.stats()
		a.FirstReplyMS = ms(pc.firstReply())
	}
	a.ServerParams = tr.get()
	if err != nil {
		if _, ok := errors.AsType[*tls.CertificateVerificationError](err); ok {
			// The handshake got as far as the certificate. Redial without
			// verification to record ALPN and certificate details (level 2).
			p.certFailure(ctx, &a, ep, raddr, err)
			return a
		}
		icmp := pc != nil && pc.icmpSeen()
		a.ErrorClass, a.Error = classify(err, icmp)
		switch {
		case a.PacketsRecv > 0:
			a.Stage = record.StageQUIC
		case pc == nil || (a.ErrorClass == ClassLocal && !pc.icmpSeen()):
			// Socket creation or sending failed on our side (no route,
			// too many open files, ...). Not evidence about the server.
			a.Stage = record.StageLocal
		default:
			a.Stage = record.StageUDP
		}
		return a
	}
	defer conn.CloseWithError(0, "")

	a.HandshakeMS = ms(time.Since(a.Start))
	st := conn.ConnectionState()
	p.recordConn(&a, st)
	if a.ALPN != ep.ALPN {
		a.Stage, a.ErrorClass = record.StageALPN, ClassALPN
		a.Error = fmt.Sprintf("negotiated ALPN %q", a.ALPN)
		return a
	}
	if err := p.verify(&a, st.TLS, ep.OriginHost); err != nil {
		// Should not happen after a verified handshake; keep it visible.
		a.Stage, a.ErrorClass, a.CertError = record.StageCert, ClassCert, err.Error()
		a.CertProblem, a.Error = certProblem(err), a.CertError
		return a
	}
	a.CertOK = true

	p.request(ctx, &a, conn, ep)
	a.PacketsRecv, a.PacketTypes = pc.stats()
	a.ServerParams = tr.get()
	return a
}

// dial makes one QUIC connection on a fresh connected UDP socket.
func (p *Prober) dial(ctx context.Context, ep record.Endpoint, raddr *net.UDPAddr, insecure bool) (*quic.Conn, *countingConn, *paramsTrace, error) {
	tr := &paramsTrace{}
	udp, err := net.DialUDP("udp", nil, raddr)
	if err != nil {
		return nil, nil, tr, err
	}
	pc := newCountingConn(udp, raddr)
	tlsConf := &tls.Config{
		ServerName:         ep.OriginHost,
		NextProtos:         []string{ep.ALPN},
		MinVersion:         tls.VersionTLS13,
		RootCAs:            p.Roots,
		InsecureSkipVerify: insecure,
		// No ClientSessionCache: every probe is a full handshake, no 0-RTT.
	}
	qconf := &quic.Config{
		HandshakeIdleTimeout: p.Timeout,
		MaxIdleTimeout:       2 * p.Timeout,
	}
	if p.ClassicKeyShare {
		tlsConf.CurvePreferences = []tls.CurveID{tls.X25519}
	}
	if p.SmallPackets {
		qconf.InitialPacketSize, qconf.DisablePathMTUDiscovery = 1200, true
	}
	dir := p.QlogDir
	qconf.Tracer = func(ctx context.Context, isClient bool, id quic.ConnectionID) qlogwriter.Trace {
		if dir != "" {
			if inner := qlogTrace(dir, ep, id); inner != nil {
				tr.inner = inner
			}
		}
		return tr
	}
	hctx, cancel := context.WithTimeout(ctx, p.Timeout)
	defer cancel()
	conn, err := quic.Dial(hctx, pc, raddr, tlsConf, qconf)
	return conn, pc, tr, err
}

func (p *Prober) certFailure(ctx context.Context, a *record.Attempt, ep record.Endpoint, raddr *net.UDPAddr, verr error) {
	a.Stage, a.ErrorClass = record.StageCert, ClassCert
	a.CertError, a.Error = verr.Error(), verr.Error()
	a.CertProblem = certProblem(verr)
	conn, pc, tr, err := p.dial(ctx, ep, raddr, true)
	if pc != nil {
		defer pc.Close()
	}
	if err != nil {
		return // keep the verification error; details unavailable
	}
	defer conn.CloseWithError(0, "")
	a.ServerParams = tr.get()
	st := conn.ConnectionState()
	p.recordConn(a, st)
	if a.ALPN != ep.ALPN {
		a.Stage, a.ErrorClass = record.StageALPN, ClassALPN
		a.Error = fmt.Sprintf("negotiated ALPN %q (certificate also invalid: %s)", a.ALPN, a.CertError)
		return
	}
	if err := p.verify(a, st.TLS, ep.OriginHost); err != nil {
		a.CertError, a.Error = err.Error(), err.Error()
		a.CertProblem = certProblem(err)
	}
	if a.CertProblem == "unknown_authority" && p.AIA != nil {
		a.CertAIA = p.AIA.Check(ctx, st.TLS.PeerCertificates, ep.OriginHost, p.Roots)
	}
}

// certProblem names the kind of certificate failure. unknown_authority
// includes servers that omit an intermediate: Go does not fetch missing
// intermediates (AIA), while some browsers do, so those sites may still
// work in a browser.
func certProblem(err error) string {
	if _, ok := errors.AsType[x509.HostnameError](err); ok {
		return "hostname"
	}
	if _, ok := errors.AsType[x509.UnknownAuthorityError](err); ok {
		return "unknown_authority"
	}
	if e, ok := errors.AsType[x509.CertificateInvalidError](err); ok && e.Reason == x509.Expired {
		return "expired"
	}
	return "other"
}

func (p *Prober) recordConn(a *record.Attempt, st quic.ConnectionState) {
	a.QUICVersion = st.Version.String()
	a.ALPN = st.TLS.NegotiatedProtocol
	a.TLSVersion = tls.VersionName(st.TLS.Version)
}

func (p *Prober) verify(a *record.Attempt, cs tls.ConnectionState, host string) error {
	if len(cs.PeerCertificates) == 0 {
		return errors.New("no certificate")
	}
	leaf := cs.PeerCertificates[0]
	a.CertSubject = leaf.Subject.String()
	a.CertIssuer = leaf.Issuer.String()
	a.CertNotAfter = leaf.NotAfter
	inter := x509.NewCertPool()
	for _, c := range cs.PeerCertificates[1:] {
		inter.AddCert(c)
	}
	_, err := leaf.Verify(x509.VerifyOptions{
		DNSName:       host,
		Roots:         p.Roots,
		Intermediates: inter,
	})
	return err
}

func (p *Prober) request(ctx context.Context, a *record.Attempt, conn *quic.Conn, ep record.Endpoint) {
	tr := &http3.Transport{DisableCompression: p.MinimalHeaders}
	cc := tr.NewClientConn(conn)

	rt := p.RequestTimeout
	if rt == 0 {
		rt = p.Timeout
	}
	rctx, cancel := context.WithTimeout(ctx, rt)
	defer cancel()
	req, err := http.NewRequestWithContext(rctx, http.MethodGet, ep.RequestURL, nil)
	if err != nil {
		a.Stage, a.ErrorClass, a.Error = record.StageHTTP, ClassLocal, err.Error()
		return
	}
	if p.MinimalHeaders {
		req.Header.Set("User-Agent", p.UserAgent)
		req.Header.Set("Accept", "*/*")
	} else {
		fetch.SetHeaders(req, p.UserAgent)
	}

	resp, err := cc.RoundTrip(req)
	if err != nil {
		a.Stage = record.StageHTTP
		a.ErrorClass, a.Error = classify(err, false)
		return
	}
	defer resp.Body.Close()

	a.Stage = record.StageDone
	a.HTTPStatus = resp.StatusCode
	a.Server = resp.Header.Get("Server")
	// Like the baseline, keep Location only for redirects; some servers send
	// it on 200 responses too.
	if loc := resp.Header.Get("Location"); loc != "" && resp.StatusCode >= 300 && resp.StatusCode < 400 {
		a.HTTPLocation = loc
		if base, err := url.Parse(ep.RequestURL); err == nil {
			if lu, err := base.Parse(loc); err == nil {
				a.HTTPLocation = lu.String()
			}
		}
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, fetch.MaxBody))
	a.BodySize = int64(len(body))
	a.Title = fetch.Title(body)
	a.Challenge = fetch.Challenge(resp.StatusCode, resp.Header, body)
	if a.Challenge == "" {
		a.Challenge = fetch.ChallengeLocation(a.HTTPLocation)
	}
	if err != nil {
		// Headers arrived, so this is still a response; note the body error.
		a.ErrorClass, a.Error = classify(err, false)
	}
}

func ms(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }
