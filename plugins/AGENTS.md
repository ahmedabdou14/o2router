# O2 Router plugins

Trace the request through the pinned Bifrost hooks first. Identify the behavior that still needs a plugin and the point where it takes effect. Document non-trivial plugin contracts in an ADR and review identity, secrets, and outbound requests carefully.

For stateful hooks, follow [ADR-0003](../docs/adr/0003-hook-symmetry-and-settlement.md). Pick a failure that could leave a lease open or settle a charge twice. Prove the next admission and the resulting balance. A failed reply can mean the write succeeded.

For retry tests, give one worker control of the queue. When driving retries by hand, stop and join the background worker before advancing the injected clock. Keep a separate test for the real worker. See the [Valkey lost reply tests](limits/partial_outage_test.go).

If parallel miniredis tests return `503 limiter_unavailable` on first admission, check whether script loading consumed the call deadline. Preload scripts on each server during setup as production does. Run `go test -race -run '^TestValkeyStore_FirstAdmissionUsesPreloadedScript$' ./plugins/limits` to verify admission with script loading disabled after startup.

Run `task plugins:test PLUGIN=limits` from the root, substituting the affected plugin. Check that the regression test fails with the fix removed in a disposable copy. After a correction, keep the regression in that plugin and update this file only when the lesson applies across plugins.

`plugins/limits` Postgres tests skip unless `O2ROUTER_TEST_POSTGRES_DSN` or `TEST_POSTGRES_DSN` is set, same as `plugins/apikeys`. Rolling windows, priority floors, and AIMD are covered in process with an injected clock, so a missing server does not weaken those checks.
