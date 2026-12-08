package apxtrace

import (
	"context"
	"net/http"
	"sync/atomic"
	"time"
)

type ctxKey struct{}

// TraceContext travels on the request context for the duration of a traced
// request. Only present when a valid trace token was verified by HMAC.
//
// Not safe for concurrent mutation across goroutines: the trace pipeline
// assumes a single-threaded handler chain per request.
type TraceContext struct {
	Token          string
	DebugRequestID string
	VhostID        int64
	RequestID      string
	StartTime      time.Time
	App            AppRef
	LastSnapshot   RequestSnapshot

	// UpstreamResponseHeaders is a snapshot of response headers captured inside
	// the reverse_proxy transport at the moment the upstream returned, BEFORE
	// any Caddy-side response mutations are applied. Nil when no upstream
	// round-trip occurred (e.g. handler short-circuit, upstream error).
	UpstreamResponseHeaders http.Header

	// revoked is set when the vhost route that served the request is not the
	// vhost the token was signed for. From then on nothing is emitted.
	revoked atomic.Bool
}

// Revoke stops the trace for the rest of the request.
func (tc *TraceContext) Revoke() { tc.revoked.Store(true) }

// Revoked reports whether Revoke was called.
func (tc *TraceContext) Revoked() bool { return tc.revoked.Load() }

func withTrace(ctx context.Context, tc *TraceContext) context.Context {
	return context.WithValue(ctx, ctxKey{}, tc)
}

// FromContext returns the active TraceContext if present and not revoked,
// else nil.
func FromContext(ctx context.Context) *TraceContext {
	tc, _ := ctx.Value(ctxKey{}).(*TraceContext)
	if tc == nil || tc.Revoked() {
		return nil
	}
	return tc
}
