# ADR-0022: A verified claim looks up a budget subject

- **Status:** Accepted
- **Date:** 2026-11-29

## Context

`plugins/jwtauth` can copy a virtual key onto the request from `vk_claim`, `static_vk`, or `claim_to_vk`. The map stores a second secret in config. It also cannot name an application that did not exist when the file was written.

The caller credential stays the identity provider's token. Inland does not replace that provider. Limits already budgets a customer id. What was missing is a way to turn a verified claim into that id without handing the application a virtual key.

## Decision

`subject_claim` is off until an issuer sets it. An opted-in issuer must supply a verified, nonempty string claim that resolves to a budget subject ID. Lookups match exactly. The issuer's `subjects` map is built in; `jwtauth.WithSubjectStore` replaces those maps and looks up the pair of verified issuer and claim value.

A missing, invalid or unmapped claim, an invalid returned ID, or a store error refuses the request with a generic `401`. The opted-in verifier decodes the original verified claim bytes as strict JSON, refusing invalid Unicode and duplicate names. The plugin does not log the claim value or store error details. IDs are non-secret, at most 256 bytes of valid UTF-8, and cannot have leading or trailing whitespace or control characters. They are never trimmed or truncated.

Only Inland limits reads the mapped ID from a private request context key. The resolved caller customer takes precedence. With no caller customer, the ID selects the customer rule or its per-ID override for USD budgets and budget alerts only. A window that combines a budget and quotas contributes only its USD fields. Request and token quotas, per-minute limits, and concurrency still use caller identity. Limits keeps the selected scopes from admission through settlement.

The mapped ID is not a caller ID. It does not change grants, virtual keys, MCP policy, cache partitioning, routing, or exported caller labels. Issuers that omit `subject_claim` retain existing JWT and virtual-key behavior.

The existing OIDC verifier and Go's `encoding/json/v2` cover verification and strict decoding without a new dependency. Reusing the shared caller identity as the budget key would also change authorization and cache scopes. Issuing a virtual key would add a second credential.

## Consequences

- A budget can follow an id from a verified token without a second secret in `inland.yaml`.
- Issuers that should use separate budgets must resolve to distinct IDs.
- The issuer that signed the token remains the source of the caller credential. Inland does not replace it.
