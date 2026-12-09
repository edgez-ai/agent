package accesscontrol

import (
	"fmt"
	"net/http"
	"time"
)

type HTTPAudit struct {
	Transport  string   `json:"transport"`
	Signature  string   `json:"signature,omitempty"`
	Method     string   `json:"method,omitempty"`
	Domain     string   `json:"domain,omitempty"`
	DurationMS *float64 `json:"durationMs,omitempty"`
}

const (
	cloudHTTP = "cloud"
	lanHTTP   = "lan"
)

func httpAudit(transport, method string) *HTTPAudit {
	// Keep the method metadata bounded even for requests rejected by policy.
	if len(method) > 24 {
		method = ""
	}
	return &HTTPAudit{Transport: transport, Method: method}
}

func (a *HTTPAudit) finish(started time.Time) {
	if a != nil {
		elapsed := float64(time.Since(started)) / float64(time.Millisecond)
		a.DurationMS = &elapsed
	}
}

func (e *Engine) rejectLANHTTP(w http.ResponseWriter, a Audit, started time.Time, message string, status int) {
	a.Status = status
	a.HTTP.finish(started)
	if err := e.record(a); err != nil {
		http.Error(w, "audit unavailable", http.StatusServiceUnavailable)
		return
	}
	http.Error(w, message, status)
}

func lanAuditID(started time.Time, sequence uint64) string {
	return fmt.Sprintf("lan-%d-%d", started.UnixNano(), sequence)
}
