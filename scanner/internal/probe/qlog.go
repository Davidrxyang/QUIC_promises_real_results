package probe

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"

	"github.com/quic-go/quic-go"
	h3qlog "github.com/quic-go/quic-go/http3/qlog"
	"github.com/quic-go/quic-go/qlog"
	"github.com/quic-go/quic-go/qlogwriter"

	"github.com/davidrxyang/http3-scan/internal/record"
)

// qlogTrace writes one qlog file per connection, named after the endpoint,
// with QUIC and HTTP/3 events. Used only by the L3 client check.
func qlogTrace(dir string, ep record.Endpoint, id quic.ConnectionID) qlogwriter.Trace {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil
	}
	f, err := os.Create(filepath.Join(dir, fmt.Sprintf("%s_%s.sqlog", ep.ID, id)))
	if err != nil {
		return nil
	}
	seq := qlogwriter.NewConnectionFileSeq(&bufferedFile{bufio.NewWriter(f), f}, true, id,
		[]string{qlog.EventSchema, h3qlog.EventSchema})
	go seq.Run()
	return seq
}

type bufferedFile struct {
	*bufio.Writer
	f *os.File
}

func (b *bufferedFile) Close() error {
	if err := b.Flush(); err != nil {
		b.f.Close()
		return err
	}
	return b.f.Close()
}
