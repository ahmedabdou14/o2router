# O2 Router conformance tests

Use the [embedded gateway](harness.go) when behavior depends on hook order, a transport or several plugins. Capture what the caller received and what reached the local upstream. For a refusal, check that the upstream call count stayed unchanged.

Keep the quota clock fixed across turns, then advance it explicitly to test rollover. Real socket deadlines still bound stalled reads. Exercise the native WebSocket and HTTP bridge separately because they can serialize requests at different stages. See the [turn tests](conformance/responses_ws_test.go).

MCP discovery can finish after bootstrap. Before testing automatic execution, [wait for the named tool](conformance/agent_turn_test.go) in the healthy client's catalog. Retrying inference changes the quota and usage totals.

For interrupted streams, wait for the client to receive output before disconnecting. Check settlement and lease release after the disconnect. For a retention or tenant isolation review, use `security-audit` and synthetic markers unique to each caller.

From the root, repeat the affected case under the race detector, for example `go test -race -shuffle=on -count=5 -run '^TestResponsesWebSocketTurns$' ./testkit/conformance`. Verify timing fixes under the original load as well. After a correction, keep the smallest failing case as a regression test and revise any misleading guidance here.
