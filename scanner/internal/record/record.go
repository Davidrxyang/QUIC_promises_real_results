// Package record defines the JSON-lines records each pipeline stage writes.
package record

import (
	"time"

	"github.com/davidrxyang/http3-scan/internal/altsvc"
)

// Tiers used by the sample stage.
const (
	TierControl = "control"
	TierTop     = "top10k"
	TierMid     = "10k-100k"
	TierTail    = "100k-1m"
	TierTest    = "test" // local test server
)

// Target is one domain to measure (targets.jsonl).
type Target struct {
	Domain string `json:"domain"`
	Rank   int    `json:"rank,omitempty"` // Tranco rank; 0 for controls
	Tier   string `json:"tier"`
}

// Hop is one HTTP response in a redirect chain.
type Hop struct {
	URL       string        `json:"url"`
	Origin    string        `json:"origin"` // scheme://host[:port]
	Proto     string        `json:"proto,omitempty"`
	Status    int           `json:"status,omitempty"`
	Location  string        `json:"location,omitempty"` // resolved against URL
	AltSvcRaw []string      `json:"alt_svc_raw,omitempty"`
	AltSvc    altsvc.Result `json:"alt_svc"`
	Challenge string        `json:"challenge,omitempty"` // bot-filter page, if detected
	Robots    string        `json:"robots,omitempty"`    // robots.txt verdict (allow, disallow, unreachable); empty if not checked
	Tries     int           `json:"tries,omitempty"`
	MS        float64       `json:"ms,omitempty"`         // request time of the last try, including the body
	Error     string        `json:"error,omitempty"`      // no response
	BodyError string        `json:"body_error,omitempty"` // response, but the body read failed
}

// Fetch is the HTTP/2-over-TCP baseline for one domain (fetch.jsonl).
type Fetch struct {
	Target
	Time        time.Time         `json:"time"`
	Hops        []Hop             `json:"hops"`
	FinalURL    string            `json:"final_url,omitempty"`
	FinalStatus int               `json:"final_status,omitempty"`
	Title       string            `json:"title,omitempty"`
	BodySize    int64             `json:"body_size,omitempty"`
	Server      map[string]string `json:"server_headers,omitempty"`
	WWWFallback bool              `json:"www_fallback,omitempty"` // apex unreachable, used www.
	Error       string            `json:"error,omitempty"`        // set if no response at all
}

// HTTPSRecord is one HTTPS (type 65) resource record.
type HTTPSRecord struct {
	Priority      uint16   `json:"priority"` // 0 = AliasMode
	Target        string   `json:"target"`   // "." = the owner name
	ALPN          []string `json:"alpn,omitempty"`
	NoDefaultALPN bool     `json:"no_default_alpn,omitempty"`
	Port          int      `json:"port,omitempty"`
	IPv4Hint      []string `json:"ipv4hint,omitempty"`
	IPv6Hint      []string `json:"ipv6hint,omitempty"`
	ECH           bool     `json:"ech,omitempty"`
	Raw           string   `json:"raw"`
}

// Lookup is the result of one DNS query type for a host.
type Lookup struct {
	Rcode string `json:"rcode,omitempty"` // NOERROR, NXDOMAIN, SERVFAIL, ...
	Error string `json:"error,omitempty"` // timeout or transport error
}

// HostDNS holds the DNS data for one hostname (dns.jsonl).
type HostDNS struct {
	Host    string            `json:"host"`
	Time    time.Time         `json:"time"`
	CNAMEs  []string          `json:"cnames,omitempty"` // chain seen in the A answer
	A       []string          `json:"a,omitempty"`
	AAAA    []string          `json:"aaaa,omitempty"`
	HTTPS   []HTTPSRecord     `json:"https,omitempty"`
	Lookups map[string]Lookup `json:"lookups"` // keyed by query type
}

// Endpoint sources.
const (
	SourceAltSvc  = "altsvc"
	SourceHTTPSRR = "https_rr"
)

// Endpoint is one advertised (origin, ALPN, host, port, address) to probe
// (endpoints.jsonl).
type Endpoint struct {
	ID string `json:"id"`
	Target
	Origin     string   `json:"origin"`
	OriginHost string   `json:"origin_host"`
	RequestURL string   `json:"request_url"` // URL to GET over HTTP/3
	Source     string   `json:"source"`
	ALPN       string   `json:"alpn"`
	AltHost    string   `json:"alt_host"` // host the client connects to
	Port       int      `json:"port"`
	Address    string   `json:"address,omitempty"`     // IP literal
	Family     string   `json:"family"`                // ipv4 or ipv6
	Skip       string   `json:"skip,omitempty"`        // reason not probed, if any
	Signals    string   `json:"signals"`               // for the origin: altsvc_only, https_rr_only, both
	Flags      []string `json:"flags,omitempty"`       // advertisement findings
	ResolvedBy []string `json:"resolved_by,omitempty"` // vantage labels whose DNS/Alt-Svc produced this endpoint
}

// Probe failure stages, in the order a connection passes through them.
const (
	StageUDP     = "udp"  // nothing came back
	StageQUIC    = "quic" // QUIC packets came back, no handshake
	StageALPN    = "alpn" // handshake done but ALPN was not h3
	StageCert    = "cert" // certificate did not verify
	StageHTTP    = "http" // HTTP/3 request failed
	StageDone    = "done" // got an HTTP/3 response
	StageSkipped = "skipped"
	StageLocal   = "local" // error on our side (socket, route, file descriptors): not a measurement
)

// Attempt is one connection attempt.
type Attempt struct {
	Start        time.Time `json:"start"`
	Stage        string    `json:"stage"`
	ErrorClass   string    `json:"error_class,omitempty"`
	Error        string    `json:"error,omitempty"`
	PacketsRecv  int       `json:"packets_recv"`
	PacketTypes  []string  `json:"packet_types,omitempty"` // distinct types received, in order
	HandshakeMS  float64   `json:"handshake_ms,omitempty"`
	QUICVersion  string    `json:"quic_version,omitempty"`
	ALPN         string    `json:"alpn,omitempty"` // negotiated
	TLSVersion   string    `json:"tls_version,omitempty"`
	CertOK       bool      `json:"cert_ok"`
	CertError    string    `json:"cert_error,omitempty"`
	CertProblem  string    `json:"cert_problem,omitempty"` // hostname, expired, unknown_authority, other
	CertSubject  string    `json:"cert_subject,omitempty"`
	CertIssuer   string    `json:"cert_issuer,omitempty"`
	CertNotAfter time.Time `json:"cert_not_after,omitzero"`
	HTTPStatus   int       `json:"http_status,omitempty"`
	HTTPLocation string    `json:"http_location,omitempty"`
	Title        string    `json:"title,omitempty"`
	BodySize     int64     `json:"body_size,omitempty"`
	Server       string    `json:"server,omitempty"`
	Challenge    string    `json:"challenge,omitempty"`
	TotalMS      float64   `json:"total_ms"`

	// Added in tool version 0.4 (1M rescans).
	FirstReplyMS float64          `json:"first_reply_ms,omitempty"` // first datagram back from the server
	ServerParams *TransportParams `json:"server_params,omitempty"`  // server transport parameters, if received
	CertAIA      string           `json:"cert_aia,omitempty"`       // unknown_authority only: "ok" if fetching the missing intermediate (AIA) makes the chain verify, else why not
}

// TransportParams are the QUIC transport parameters a server sent (RFC 9000
// 18.2), for fingerprinting its QUIC library. Booleans say whether an
// optional parameter was present.
type TransportParams struct {
	MaxIdleTimeoutMS               int64 `json:"max_idle_timeout_ms"`
	MaxUDPPayloadSize              int64 `json:"max_udp_payload_size"`
	InitialMaxData                 int64 `json:"initial_max_data"`
	InitialMaxStreamDataBidiLocal  int64 `json:"initial_max_stream_data_bidi_local"`
	InitialMaxStreamDataBidiRemote int64 `json:"initial_max_stream_data_bidi_remote"`
	InitialMaxStreamDataUni        int64 `json:"initial_max_stream_data_uni"`
	InitialMaxStreamsBidi          int64 `json:"initial_max_streams_bidi"`
	InitialMaxStreamsUni           int64 `json:"initial_max_streams_uni"`
	AckDelayExponent               int   `json:"ack_delay_exponent"`
	MaxAckDelayMS                  int64 `json:"max_ack_delay_ms"`
	ActiveConnectionIDLimit        int64 `json:"active_connection_id_limit"`
	DisableActiveMigration         bool  `json:"disable_active_migration,omitempty"`
	MaxDatagramFrameSize           int64 `json:"max_datagram_frame_size,omitempty"`
	PreferredAddress               bool  `json:"preferred_address,omitempty"`
	StatelessResetToken            bool  `json:"stateless_reset_token,omitempty"`
	RetrySourceConnectionID        bool  `json:"retry_source_connection_id,omitempty"`
	EnableResetStreamAt            bool  `json:"enable_reset_stream_at,omitempty"`
}

// Probe is the outcome for one endpoint (probes.jsonl). Result is the last
// attempt; Attempts holds all of them.
type Probe struct {
	Endpoint
	Result   Attempt   `json:"result"`
	Attempts []Attempt `json:"attempts"`
}

// Classified is a probe with its ladder level and flags (classified.jsonl).
type Classified struct {
	Probe
	Level          int    `json:"level"` // -1 if not probed
	Reason         string `json:"reason"`
	BaselineStatus int    `json:"baseline_status,omitempty"`
	BaselineLoc    string `json:"baseline_location,omitempty"`
	BaselineTitle  string `json:"baseline_title,omitempty"`
	BaselineSize   int64  `json:"baseline_body_size,omitempty"`
	TitleMatch     *bool  `json:"title_match,omitempty"`
}
