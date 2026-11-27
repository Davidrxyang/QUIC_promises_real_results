package probe

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"os"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// Error classes. The aim is to keep ClassUnknown near zero.
const (
	ClassTimeout      = "timeout"
	ClassICMP         = "icmp_unreachable"
	ClassVersionNeg   = "version_negotiation"
	ClassStatelessRst = "stateless_reset"
	ClassTransport    = "transport_error"
	ClassTLSAlert     = "tls_alert"
	ClassApplication  = "application_error"
	ClassHTTP         = "http_error"
	ClassStreamReset  = "stream_reset"
	ClassALPN         = "alpn_mismatch"
	ClassCert         = "cert_error"
	ClassLocal        = "local_error"
	ClassUnknown      = "unknown"
)

// classify maps an error to a class and a readable message.
func classify(err error, icmp bool) (string, string) {
	msg := err.Error()
	if icmp {
		return ClassICMP, msg
	}

	if e, ok := errors.AsType[*http3.Error](err); ok {
		return ClassHTTP, fmt.Sprintf("%s (remote=%t)", e.Error(), e.Remote)
	}
	if e, ok := errors.AsType[*quic.VersionNegotiationError](err); ok {
		return ClassVersionNeg, fmt.Sprintf("server versions %v", e.Theirs)
	}
	if _, ok := errors.AsType[*quic.StatelessResetError](err); ok {
		return ClassStatelessRst, msg
	}
	if _, ok := errors.AsType[*quic.HandshakeTimeoutError](err); ok {
		return ClassTimeout, msg
	}
	if _, ok := errors.AsType[*quic.IdleTimeoutError](err); ok {
		return ClassTimeout, msg
	}
	if e, ok := errors.AsType[*quic.TransportError](err); ok {
		// 0x0100-0x01ff carry a TLS alert (RFC 9001 4.8).
		if c := uint64(e.ErrorCode); c >= 0x100 && c <= 0x1ff {
			return ClassTLSAlert, fmt.Sprintf("%s (alert %d, remote=%t)", msg, c-0x100, e.Remote)
		}
		return ClassTransport, fmt.Sprintf("%s (remote=%t)", msg, e.Remote)
	}
	if e, ok := errors.AsType[*quic.ApplicationError](err); ok {
		return ClassApplication, fmt.Sprintf("%s (remote=%t)", msg, e.Remote)
	}
	if _, ok := errors.AsType[*quic.StreamError](err); ok {
		return ClassStreamReset, msg
	}
	if _, ok := errors.AsType[*tls.AlertError](err); ok {
		return ClassTLSAlert, msg
	}
	if _, ok := errors.AsType[x509.UnknownAuthorityError](err); ok {
		return ClassCert, msg
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded) {
		return ClassTimeout, msg
	}
	if e, ok := errors.AsType[net.Error](err); ok && e.Timeout() {
		return ClassTimeout, msg
	}
	if _, ok := errors.AsType[*net.OpError](err); ok {
		return ClassLocal, msg
	}
	return ClassUnknown, msg
}
