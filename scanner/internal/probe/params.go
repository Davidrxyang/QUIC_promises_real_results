package probe

import (
	"sync"

	"github.com/quic-go/quic-go/qlog"
	"github.com/quic-go/quic-go/qlogwriter"

	"github.com/davidrxyang/http3-scan/internal/record"
)

// paramsTrace is a qlog trace that keeps only the server's transport
// parameters (for fingerprinting the QUIC library, as QScanner records
// them) and forwards every event to an optional inner trace (the qlog file
// of the L3 client check). Nothing is written to disk unless inner is set.
type paramsTrace struct {
	inner qlogwriter.Trace

	mu     sync.Mutex
	params *record.TransportParams
}

func (t *paramsTrace) AddProducer() qlogwriter.Recorder {
	r := &paramsRecorder{t: t}
	if t.inner != nil {
		r.inner = t.inner.AddProducer()
	}
	return r
}

// SupportsSchemas reports only the inner trace's schemas, so the HTTP/3
// layer does not produce events just for us.
func (t *paramsTrace) SupportsSchemas(schema string) bool {
	return t.inner != nil && t.inner.SupportsSchemas(schema)
}

func (t *paramsTrace) get() *record.TransportParams {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.params
}

type paramsRecorder struct {
	t     *paramsTrace
	inner qlogwriter.Recorder
}

func (r *paramsRecorder) RecordEvent(ev qlogwriter.Event) {
	if p, ok := ev.(qlog.ParametersSet); ok && !p.Restore && p.Initiator == qlog.InitiatorRemote {
		tp := &record.TransportParams{
			MaxIdleTimeoutMS:               p.MaxIdleTimeout.Milliseconds(),
			MaxUDPPayloadSize:              int64(p.MaxUDPPayloadSize),
			InitialMaxData:                 int64(p.InitialMaxData),
			InitialMaxStreamDataBidiLocal:  int64(p.InitialMaxStreamDataBidiLocal),
			InitialMaxStreamDataBidiRemote: int64(p.InitialMaxStreamDataBidiRemote),
			InitialMaxStreamDataUni:        int64(p.InitialMaxStreamDataUni),
			InitialMaxStreamsBidi:          p.InitialMaxStreamsBidi,
			InitialMaxStreamsUni:           p.InitialMaxStreamsUni,
			AckDelayExponent:               int(p.AckDelayExponent),
			MaxAckDelayMS:                  p.MaxAckDelay.Milliseconds(),
			ActiveConnectionIDLimit:        int64(p.ActiveConnectionIDLimit),
			DisableActiveMigration:         p.DisableActiveMigration,
			MaxDatagramFrameSize:           int64(p.MaxDatagramFrameSize),
			PreferredAddress:               p.PreferredAddress != nil,
			StatelessResetToken:            p.StatelessResetToken != nil,
			RetrySourceConnectionID:        p.RetrySourceConnectionID != nil,
			EnableResetStreamAt:            p.EnableResetStreamAt,
		}
		r.t.mu.Lock()
		r.t.params = tp
		r.t.mu.Unlock()
	}
	if r.inner != nil {
		r.inner.RecordEvent(ev)
	}
}

func (r *paramsRecorder) Close() error {
	if r.inner != nil {
		return r.inner.Close()
	}
	return nil
}
