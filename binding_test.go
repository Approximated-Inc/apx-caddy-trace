package apxtrace

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/stretchr/testify/require"
)

func bindingHandler(app AppRef) *TraceHandler {
	return &TraceHandler{headerName: "X-APX-Debug-Trace", app: app, redactor: DefaultRedactor()}
}

// headerSeenBy runs one request through h and returns the trace header the
// next handler saw ("" when deleted) and the events emitted.
func headerSeenBy(t *testing.T, h *TraceHandler, app *fakeTraceApp, tok string) (string, []Event) {
	t.Helper()
	var seen string
	next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		seen = r.Header.Get("X-APX-Debug-Trace")
		w.WriteHeader(200)
		return nil
	})
	r := httptest.NewRequest("GET", "/foo", nil)
	r.Header.Set("X-APX-Debug-Trace", tok)
	require.NoError(t, h.ServeHTTP(httptest.NewRecorder(), r, next))
	return seen, app.eventsCopy()
}

func TestTraceHandler_DeletesHeaderOnceValidated(t *testing.T) {
	app := newFakeTraceApp("s")
	tok := validTokenFor(t, "s", TokenPayload{DebugRequestID: "dr-1"})
	seen, events := headerSeenBy(t, bindingHandler(app), app, tok)
	require.Empty(t, seen, "no handler after apx_trace may see the token")
	require.NotEmpty(t, events, "the trace still runs")
	received := findEvent(t, events, EventClusterReceived)
	headers, ok := received.Payload["headers"].(http.Header)
	require.True(t, ok)
	require.Empty(t, headers.Values("X-Apx-Debug-Trace"), "the token is not reported back in the headers")
}

func TestTraceHandler_DeletesHeaderWhenRefused(t *testing.T) {
	app := newFakeTraceApp("s")
	seen, events := headerSeenBy(t, bindingHandler(app), app, "bogus")
	require.Empty(t, seen)
	require.Empty(t, events)
}

func TestTraceHandler_OtherClustersTokenIsRefused(t *testing.T) {
	app := newFakeTraceApp("s")
	tok := validTokenFor(t, "s", TokenPayload{DebugRequestID: "dr-1", ClusterID: testClusterID + 1})
	seen, events := headerSeenBy(t, bindingHandler(app), app, tok)
	require.Empty(t, seen)
	require.Empty(t, events, "a token signed for another cluster turns nothing on")
}

func TestTraceHandler_ConfigWithoutClusterRefusesEveryToken(t *testing.T) {
	app := newFakeTraceApp("s")
	app.cluster = 0
	tok := validTokenFor(t, "s", TokenPayload{DebugRequestID: "dr-1"})
	_, events := headerSeenBy(t, bindingHandler(app), app, tok)
	require.Empty(t, events, "fail closed: no configured cluster, no trace")
}

// The handler's own guard: a config without a cluster refuses even a token
// whose claim matches it, independent of ValidateToken's claim checks.
func TestTraceHandler_ZeroClusterNeverMatches(t *testing.T) {
	app := newFakeTraceApp("s")
	app.cluster = 0
	h := bindingHandler(app)
	payload := &TokenPayload{DebugRequestID: "dr-1", ClusterID: 0, VhostID: 42}
	require.False(t, h.clusterMatches(payload))
	payload.ClusterID = testClusterID
	require.False(t, h.clusterMatches(payload))
	app.cluster = testClusterID
	require.True(t, h.clusterMatches(payload))
}

func TestTraceHandler_DeletesEveryValueEvenAfterAnEmptyOne(t *testing.T) {
	app := newFakeTraceApp("s")
	tok := validTokenFor(t, "s", TokenPayload{DebugRequestID: "dr-1"})
	var seen []string
	next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		seen = r.Header.Values("X-APX-Debug-Trace")
		return nil
	})
	r := httptest.NewRequest("GET", "/foo", nil)
	r.Header.Add("X-APX-Debug-Trace", "")
	r.Header.Add("X-APX-Debug-Trace", tok)
	require.NoError(t, bindingHandler(app).ServeHTTP(httptest.NewRecorder(), r, next))
	require.Empty(t, seen)
	require.Empty(t, app.eventsCopy(), "only the first value is read")
}

// A bind-only mark (VhostID, no phase) emits nothing itself and revokes a
// token for another vhost.
func TestMarkHandler_BindOnlyMark(t *testing.T) {
	for _, tc := range []struct {
		vhost   int64
		revoked bool
	}{{42, false}, {43, true}} {
		app := newFakeTraceApp("s")
		ctx := newTraceContextFor(t, "tok", app)
		ctx.VhostID = tc.vhost
		h := &MarkHandler{VhostID: 42, app: app}
		r := httptest.NewRequest("GET", "/foo", nil)
		r = r.WithContext(withTrace(r.Context(), ctx))
		require.NoError(t, h.ServeHTTP(httptest.NewRecorder(), r, nextHandlerOK()))
		require.Equal(t, tc.revoked, ctx.Revoked())
		require.Empty(t, app.eventsCopy())
	}
}

// The vhost route's enter mark revokes a trace signed for another vhost:
// nothing after it is emitted, not even the outer cluster_response, and the
// handlers behind it (here the stand-in for the upstream) see no trace.
func TestMarkHandler_OtherVhostsTokenIsRevoked(t *testing.T) {
	app := newFakeTraceApp("s")
	tok := validTokenFor(t, "s", TokenPayload{DebugRequestID: "dr-1", VhostID: 43})
	mark := &MarkHandler{Phase: "enter", Label: "vhost_route", VhostID: 42, app: app}
	var tracedDownstream bool
	upstream := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		tracedDownstream = FromContext(r.Context()) != nil
		w.WriteHeader(200)
		return nil
	})
	chain := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		return mark.ServeHTTP(w, r, upstream)
	})
	r := httptest.NewRequest("GET", "/foo", nil)
	r.Header.Set("X-APX-Debug-Trace", tok)
	require.NoError(t, bindingHandler(app).ServeHTTP(httptest.NewRecorder(), r, chain))

	require.False(t, tracedDownstream)
	types := []string{}
	for _, e := range app.eventsCopy() {
		types = append(types, e.Type)
	}
	require.Equal(t, []string{EventClusterReceived}, types)
}

func TestMarkHandler_OwnVhostsTokenKeepsTracing(t *testing.T) {
	app := newFakeTraceApp("s")
	tok := validTokenFor(t, "s", TokenPayload{DebugRequestID: "dr-1", VhostID: 42})
	mark := &MarkHandler{Phase: "enter", Label: "vhost_route", VhostID: 42, app: app}
	chain := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		return mark.ServeHTTP(w, r, nextHandlerOK())
	})
	r := httptest.NewRequest("GET", "/foo", nil)
	r.Header.Set("X-APX-Debug-Trace", tok)
	require.NoError(t, bindingHandler(app).ServeHTTP(httptest.NewRecorder(), r, chain))
	findEvent(t, app.eventsCopy(), EventRouteMatched)
	findEvent(t, app.eventsCopy(), EventClusterResponse)
}

// TestCaddyServerBindsTokens loads the plugin into a real Caddy server, as
// the app configures it: the cluster id on the apx_trace app, the vhost id
// on the vhost route's enter mark, and the apx_trace transport on its proxy.
func TestCaddyServerBindsTokens(t *testing.T) {
	const secret = "e2e-binding-secret"
	t.Setenv("APX_TRACE_BINDING_KEY", secret)
	sink, sunk := traceEventSink(t)

	var mu sync.Mutex
	originSaw := map[string]string{}
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		originSaw[r.URL.Query().Get("case")] = r.Header.Get("X-APX-Debug-Trace")
		mu.Unlock()
		w.WriteHeader(200)
	}))
	t.Cleanup(origin.Close)

	addr := freeLoopbackAddr(t)
	raw, err := json.Marshal(map[string]any{
		"admin":   map[string]any{"disabled": true, "config": map[string]any{"persist": false}},
		"storage": map[string]any{"module": "file_system", "root": t.TempDir()},
		"logging": map[string]any{"logs": map[string]any{"default": map[string]any{"level": "ERROR"}}},
		"apps": map[string]any{
			"apx_trace": map[string]any{"cluster_id": testClusterID, "event_sink": map[string]any{"url": sink.URL, "auth_env_var": "APX_TRACE_BINDING_KEY"}},
			"http": map[string]any{
				"grace_period": "1s",
				"servers": map[string]any{"edge": map[string]any{
					"listen":          []string{addr},
					"automatic_https": map[string]any{"disable": true},
					"routes": []any{map[string]any{"handle": []any{
						map[string]any{"handler": "apx_trace"},
						map[string]any{"handler": "subroute", "routes": []any{map[string]any{
							"match": []any{map[string]any{"host": []string{"vhost-a.test"}}},
							"handle": []any{
								map[string]any{"handler": "apx_trace_mark", "phase": "enter", "label": "vhost_route", "vhost_id": 42},
								map[string]any{
									"handler":   "reverse_proxy",
									"transport": map[string]any{"protocol": "apx_trace", "inner": map[string]any{"protocol": "http"}},
									"upstreams": []any{map[string]any{"dial": origin.Listener.Addr().String()}},
								},
							},
						}}},
					}}},
				}},
			},
		},
	})
	require.NoError(t, err)
	require.NoError(t, caddy.Load(raw, true))
	t.Cleanup(func() { _ = caddy.Stop() })

	send := func(name, tok string) {
		req, err := http.NewRequest("GET", "http://"+addr+"/?case="+name, nil)
		require.NoError(t, err)
		req.Host = "vhost-a.test"
		req.Header.Set("X-APX-Debug-Trace", tok)
		resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
		require.NoError(t, err)
		resp.Body.Close()
		require.Equal(t, 200, resp.StatusCode)
	}

	own := validTokenFor(t, secret, TokenPayload{DebugRequestID: "dr-own", ClusterID: testClusterID, VhostID: 42})
	otherCluster := validTokenFor(t, secret, TokenPayload{DebugRequestID: "dr-cluster", ClusterID: testClusterID + 1, VhostID: 42})
	otherVhost := validTokenFor(t, secret, TokenPayload{DebugRequestID: "dr-vhost", ClusterID: testClusterID, VhostID: 43})
	send("own", own)
	send("other_cluster", otherCluster)
	send("other_vhost", otherVhost)

	mu.Lock()
	require.Equal(t, map[string]string{"own": "", "other_cluster": "", "other_vhost": ""}, originSaw,
		"the origin never sees the trace header")
	mu.Unlock()

	byToken := func(tok string) []string {
		var types []string
		for _, e := range sunk() {
			if e.token == tok {
				types = append(types, e.event.Type)
			}
		}
		return types
	}
	require.Eventually(t, func() bool {
		return contains(byToken(own), EventClusterResponse) && contains(byToken(otherVhost), EventClusterReceived)
	}, 10*time.Second, 50*time.Millisecond)
	require.Contains(t, byToken(own), EventUpstreamRequest)
	// Give stragglers a moment: the refused traces must stay as they are.
	time.Sleep(300 * time.Millisecond)
	require.Empty(t, byToken(otherCluster), "another cluster's token turns nothing on")
	require.Equal(t, []string{EventClusterReceived}, byToken(otherVhost),
		"another vhost's token stops at the vhost route: no route, upstream or response events")
}

func contains(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}
