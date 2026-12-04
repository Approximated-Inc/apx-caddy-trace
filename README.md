# apx-caddy-trace

Header-gated request trace plugin for Approximated's Caddy cluster. Dormant on customer traffic; emits structured events to Redis streams when a valid trace token is present.

See `docs/superpowers/specs/2026-04-21-virtual-host-debug-requests-design.md` in the `approximated` repo for the full design.

## Token binding

A token carries `dr_id`, `cluster_id`, `vhost_id` and `exp`, signed with HMAC-SHA256.

- The outer `apx_trace` handler deletes the trace header as soon as it reads it, valid or not, so no later handler, edge rule or origin sees the token.
- It honours a token only when `cluster_id` equals the `cluster_id` set on the `apx_trace` app. An app block without `cluster_id` refuses every token (the config still loads).
- An `apx_trace_mark` with `vhost_id` set (the app puts it on each vhost route's enter mark) revokes a trace whose token names another vhost. Nothing more is emitted for that request, and the handlers behind the mark, its upstream included, run untraced.
- Tokens without `cluster_id` or `vhost_id` are refused.

`cluster_id` on the app and `vhost_id` on the mark are new fields. Caddy decodes module config strictly, so an image without this change rejects a config that sets them: the app must emit them only for images that carry this commit.
