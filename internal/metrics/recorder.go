package metrics

import (
	"fmt"
	"net/http"
	"sync/atomic"
)

// Recorder tracks proxy metrics for optional exposure.
type Recorder struct {
	httpAllowed    atomic.Uint64
	httpDenied     atomic.Uint64
	connectAllowed atomic.Uint64
	connectDenied  atomic.Uint64
}

// NewRecorder constructs a Recorder instance.
func NewRecorder() *Recorder {
	return &Recorder{}
}

// RecordHTTPAllowed increments the HTTP allow counter.
func (r *Recorder) RecordHTTPAllowed() {
	r.httpAllowed.Add(1)
}

// RecordHTTPDenied increments the HTTP deny counter.
func (r *Recorder) RecordHTTPDenied() {
	r.httpDenied.Add(1)
}

// RecordCONNECTAllowed increments the CONNECT allow counter.
func (r *Recorder) RecordCONNECTAllowed() {
	r.connectAllowed.Add(1)
}

// RecordCONNECTDenied increments the CONNECT deny counter.
func (r *Recorder) RecordCONNECTDenied() {
	r.connectDenied.Add(1)
}

// Handler returns an http.Handler exposing Prometheus-style metrics.
func (r *Recorder) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		fmt.Fprintf(w, "# HELP xipholeptos_http_requests_allowed Total HTTP requests permitted by allowlist\n")
		fmt.Fprintf(w, "# TYPE xipholeptos_http_requests_allowed counter\n")
		fmt.Fprintf(w, "xipholeptos_http_requests_allowed %d\n", r.httpAllowed.Load())

		fmt.Fprintf(w, "# HELP xipholeptos_http_requests_denied Total HTTP requests denied by allowlist\n")
		fmt.Fprintf(w, "# TYPE xipholeptos_http_requests_denied counter\n")
		fmt.Fprintf(w, "xipholeptos_http_requests_denied %d\n", r.httpDenied.Load())

		fmt.Fprintf(w, "# HELP xipholeptos_connect_requests_allowed Total CONNECT requests permitted by allowlist\n")
		fmt.Fprintf(w, "# TYPE xipholeptos_connect_requests_allowed counter\n")
		fmt.Fprintf(w, "xipholeptos_connect_requests_allowed %d\n", r.connectAllowed.Load())

		fmt.Fprintf(w, "# HELP xipholeptos_connect_requests_denied Total CONNECT requests denied by allowlist\n")
		fmt.Fprintf(w, "# TYPE xipholeptos_connect_requests_denied counter\n")
		fmt.Fprintf(w, "xipholeptos_connect_requests_denied %d\n", r.connectDenied.Load())
	})
}
