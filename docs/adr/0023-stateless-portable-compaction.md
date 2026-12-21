# ADR-0023: Explicit portable context compaction

Status: Accepted

## Context

A provider checkpoint can work on its issuing deployment and still be unreadable by the next route. A smaller fallback can also reject complete, readable history. Repeatedly shortening the same client-owned transcript wastes a model call and makes retries change what the model remembers.

## Alternatives

- Keep native compaction for provider-owned checkpoints. It preserves native state but does not restore state for another provider.
- Reuse the native Responses item's `encrypted_content` as a carrier, as OGX does. This does not round-trip on every client or wire and does not make native checkpoints portable.
- Make an explicit Inland call returning ordinary replacement messages. The client can retain them separately from the visible transcript. This has no storage or extension point in a vendor SDK.

## Decision

Use the third path for readable Chat Completions history. Reuse the existing Bifrost HTTP chat handler and its ingress, routing grants, PII handling, limits, and usage settlement. A transport hook builds a single non-streaming, tool-free chat request for the configured summarizer. Its response is converted into the replacement after settlement. No nested model call, new provider adapter, dependency, server checkpoint, or native Responses wire changes are needed. Go's standard JSON decoder and retained raw JSON items suffice for this text-only contract.

The planner cuts only completed old turns before an instruction barrier and never cuts a pending tool exchange. It budgets the destination and summarizer separately. Byte budgets are operator estimates of a suitable wire bound, not a provider tokenizer. Reject an oversized protected tail or incomplete summary rather than returning an unusable replacement.

On buffered HTTP chat or Responses requests, an opt-in budget on a fallback target skips that target when the model input exceeds the budget or carries provider state. The guard checks promoted primary candidates too. Size the chat input the same way when compacting and when replaying. If another provider was tried, keep the normal routing error instead of replacing it with a stale compact diagnostic. Leave explicit native primaries and unconfigured targets alone. The gateway does not reinterpret or decrypt native state. Raw passthrough and WebSocket routing are outside this policy.

## Proof

Run `go test -race ./testkit/conformance -run '^TestPortableCompaction' -count=1`. The loopback mocks use both the OpenAI and vLLM adapters: an oversized fallback is skipped, a single metered summary supplies a shorter replacement, and it can be replayed repeatedly. The test also covers rejecting opaque-only compaction input without a summarizer call.
