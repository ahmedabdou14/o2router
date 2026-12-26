# ADR-0034: Inspect model output and release only what was verified

Status: Accepted

## Context

`plugins/pii` masks what a caller sends and restores it in the answer. It never looked at what the model wrote itself, such as a memorized address, a generated key, or a value a tool returned.

Three properties of Bifrost shape the design:

- **A failed hook releases the response.** When a `PostLLMHook` panics, Bifrost logs the panic and keeps the response as it was before the hook. The same happens to the output of a request an earlier plugin answered in `PreLLMHook`, which later plugins never see. A guard that only edits responses therefore fails open.
- **Streams arrive in pieces.** A hook sees one event at a time and returns one event. A value can span any number of them.
- **The response takes another shape after the hooks.** The integration routes (Anthropic, Gemini, Bedrock, Cohere) convert the typed response to their own JSON, and can forward the provider's captured body in its place.

## Decision

Add opt-in `output` settings to `plugins/pii`. It uses the configured `Analyzer`, so the in-process detectors need no extra service. The mode is `redact`, `block` or `detect`. With no mode set, no output code path runs.

### Order: inspect, redact, restore, attest

`PostLLMHook` inspects the text while the caller's values are still placeholders, redacts, restores the placeholders, then attests the result. Inspecting after restoration would report and redact the caller's own data, and send it to a remote analyzer that input masking had kept it from. A value equal to one the caller sent in this request is left alone. The marker, `[REDACTED_EMAIL_ADDRESS]`, does not have the form of a placeholder, so restoration can never put a caller's value in its place.

### What is inspected

Inspection reads the response as it serializes, not a list of Go fields. A field that Bifrost adds later is inspected by default. The exceptions are named: enumerations, identifiers, signatures and encrypted reasoning as long as they look like one, large base64 content outside text fields, and the request settings a Responses object echoes. Numbers count only where a model or tool chose them, such as tool arguments and results, because timestamps and token counts look like phone numbers. JSON inside strings, such as tool arguments, is decoded first, so an escaped value is seen as a client would decode it. After a rewrite the response is serialized again. If a redacted value is still there, as with items Bifrost keeps as raw bytes, the response is blocked.

Redaction and blocking drop log probabilities and the captured provider bodies. The probabilities and the response body repeat the text where a detector cannot match it. The request body can hold the text of an earlier turn, because Bifrost's injected tools send it back to the provider before any hook has seen it.

### Streaming

Each text field has a window. The newest 256 bytes always wait, and release happens only at a space or at a letter that no pattern matches across. A value without spaces is held to its end, whatever its length. A private key is held from its first line to its last. A field that is a JSON document, or that contains `\u` escapes, is held whole, because a client decodes it whole. Another 256 bytes of released text stay as left context for detectors that read a key name before a value. One field holds at most 1 MiB, and more counts as an inspection failure.

In a chat answer, reasoning is sent before the text that follows it, and text before tool calls. The window keeps its left context, so a value that continues in a later block is still found, but its first part has already gone out.

In the Responses API the held text must arrive before the event that closes its field. The plugin keeps the last delta of each open field in Bifrost's stream gate (`PauseStream` and `TransformPausedStreamBuffer`) and adds the rest of the text to it. The gate only ever holds clean text, because Bifrost flushes it when a stream breaks off. Once engaged it stays engaged to the last event. After a resume, the gate can send an event ahead of a delta that its flusher has taken but not sent yet. From the first text on, each event therefore leaves when the next one arrives, and nothing leaves while an earlier field is still open.

What left when a field closed cannot be recalled, and it can be the first part of a value. So a stream that sends more text for a field it has closed ends with an error while the gate is on. One known case is the Responses API over a provider that only speaks chat and sends an empty finish reason with every chunk: Bifrost then closes a tool call at each of them. With `fail_closed` off, the new text is judged together with what came before.

A chunk whose text is held is marked as started output, or Bifrost would take it for a startup event and count it against the first-token deadline.

### Release gate

With `fail_closed` on, which is the default, `PostLLMHook` records a SHA-256 digest of what it cleared. A later hook compares it with what is about to be sent:

- **Streams:** `HTTPTransportStreamChunkHook` runs after every plugin's `PostLLMHook`. It releases a chunk only if its digest was attested, and each attestation releases one chunk.
- **Unary responses:** `HTTPTransportPostHook` sees the final body. The routes reshape the JSON, so every text has its own digest. A model text that was not attested is refused. Other added strings, such as a timestamp or tool name of the route's format, are inspected on the spot. So is the message Bifrost's MCP agent composes from tool output after the hooks.

`PreRequestHook` records that an attestation is due. No other plugin can skip it by answering the request itself.

| Outcome | Status | `type` |
|---|---|---|
| Entity found in `block` mode | 422 | `pii_output_blocked` |
| Analyzer error, timeout, invalid result or panic | 503 | `pii_output_unavailable` |
| Output changed after inspection, or never inspected | 502 | `pii_output_unverified` |
| Request type whose output cannot be inspected | 400 | `pii_output_unsupported` |

A stream ends with the error as its last event. The chunk hook ends it, not an error from `PostLLMHook`. On an error chunk, Bifrost's integration routes return while the provider goroutine still uses the request's trace, which can crash the process. When the chunk hook refuses a chunk, every route cancels the provider and waits for it.

Errors name entity types only. A recovered panic is logged by type, because its value can quote the output.

With `fail_closed` off, there is no gate and output passes when the analyzer fails. Findings are still redacted or blocked.

### Settlement

[ADR-0003](0003-hook-symmetry-and-settlement.md) is unchanged. `limits` and `usage` run their `PostLLMHook` before this one, so a withheld response was already settled once, at its real cost. Refusals never retry or fall back, because the provider answered and was billed. Their codes start with `pii_`, which the circuit breaker ignores.

## Alternatives

- **Hold the raw stream in Bifrost's gate and rewrite it at the end.** This is the smallest change, but a broken stream flushes uninspected text.
- **Buffer every response whole.** Correct, and simpler, but it removes streaming.
- **Sign the attestation (HMAC, DSSE, in-toto).** The evidence never leaves the process, so a key would protect nothing. `crypto/sha256` is enough.
- **Canonical JSON ([gowebpki/jcs](https://github.com/gowebpki/jcs), Apache-2.0).** Both digests come from the same serializer in the same process, so canonicalization adds nothing.
- **Streaming matchers (`regexp` readers, [x/text/transform](https://pkg.go.dev/golang.org/x/text/transform)).** They stream one pattern or transform. The analyzer validates checksums and context, resolves overlaps, and may be remote, so it needs text windows.
- **Python guardrail services ([LLM Guard](https://github.com/protectai/llm-guard), [NeMo Guardrails](https://github.com/NVIDIA/NeMo-Guardrails), [Guardrails](https://github.com/guardrails-ai/guardrails)).** Each needs a service next to the gateway. One can still be attached through the `Analyzer` interface.

## Limits

- Bifrost's request log and semantic cache run before this plugin. They store the model's output before redaction, with the caller's values still masked. A cache hit is inspected again under the current policy. Use the [zero data retention](../../site/src/content/docs/docs/operations/zero-data-retention.mdx) settings to keep output out of storage.
- Speech, transcription, image, video, realtime and passthrough requests, chat requests for spoken answers, streamed text completions from Bedrock, and the native Responses WebSocket relay, are refused while the gate is on. Bifrost forwards that Bedrock stream without parsing it. Gemini Interactions requests with fields that only Google serves are refused in `redact` and `block` whatever `fail_closed` says, because Bifrost can only send them as raw bytes. The relay writes the provider's bytes whatever a hook returns.
- The gate checks HTTP responses. Go callers of the embedded client and the WebSocket to HTTP bridge get the fail-closed inspection without the second check.
- `redact` and `block` turn off raw forwarding, which Bifrost uses for Claude Code and the Gemini Interactions API. Those callers then get Bifrost's own conversion, as other callers always do, and it leaves out stream events it has no form for, such as results of Anthropic's MCP connector or Google Maps.
- An image in an answer passes, and text inside it is not seen.
- Bifrost sends a citation, annotation or search result whole, so each is inspected on its own and not joined with the next.
- Bifrost's injected tools (`injected_tools`, or its own tool search) run several provider turns in one stream and close the stream gate after each. A Responses stream that held text in one turn ends there, incomplete. The same happens to a fallback when the first-token deadline fires just as the first text is held. Nothing leaks. A fix belongs in Bifrost, which would have to reset the gate between turns and attempts. Chat streams do not use the gate.
- A Responses stream that ends without closing a field or sending a final event loses the text still held. The caller sees an incomplete stream, as without the guard.
- Upstream errors are cleaned during inspection. The gate does not check error responses.
- A portable compaction response puts the caller's own history around the summary. The gate checks that the summary was inspected, not each string of that body.
- The gate proves each text was inspected. It does not prove its position, and it does not cover identifiers or signatures.
- A plugin placed before `pii` runs its transport hook after the gate and is trusted. So is a plugin whose `HTTPTransportPostHook` returns an error, because Bifrost then skips the remaining hooks. No built-in plugin does.
- A value encoded another way (base64, spelled out, split across fields) is not detected.
