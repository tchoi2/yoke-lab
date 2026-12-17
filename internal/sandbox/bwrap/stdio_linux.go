//go:build linux

package bwrap

import (
	"io"
	"sync"
)

// sinkWriter is the io.Writer handed to exec.Cmd for any caller-supplied stream
// that exec.Cmd has to pump through an internal pipe (a non-*os.File sink, or a
// stderr that is also teed into the bounded diagnostics buffer).
//
// exec.Cmd copies the jail's pipe into its Stdout/Stderr writer from a goroutine
// and, when that writer returns an error, the goroutine stops and closes the read
// end of the pipe. The next write by the jailed process then raises SIGPIPE and
// kills it with status 141 before it produced any output. A caller sink that is
// closed or failing (for example an os.File the caller closed after Launch
// returned, or a full or broken downstream pipe) must therefore never be able to
// kill the jail: Write always reports success, the first sink error is recorded
// (sinkErr) and later bytes are still drained and kept in the diagnostics buffer.
type sinkWriter struct {
	name string
	diag *cappedDiagBuffer

	mu   sync.Mutex
	dst  io.Writer
	fail error
}

func newSinkWriter(name string, dst io.Writer, diag *cappedDiagBuffer) *sinkWriter {
	return &sinkWriter{name: name, dst: dst, diag: diag}
}

func (s *sinkWriter) Write(p []byte) (int, error) {
	if s.diag != nil {
		_, _ = s.diag.Write(p)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dst != nil && s.fail == nil {
		if _, err := s.dst.Write(p); err != nil {
			s.fail = err
		}
	}
	return len(p), nil
}

// sinkErr returns the first error the caller's sink returned, or nil.
func (s *sinkWriter) sinkErr() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.fail
}
