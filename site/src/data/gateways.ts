// Single source of truth for /compare/ and /pricing/.
// Competitor figures carry the public page they were read from and the date checked.

export const CHECKED = '2026-11-25';
// Rows re-read against the vendor's own page carry this date; untouched rows keep CHECKED.
export const RECHECKED = '2026-12-05';

export const longDate = (iso: string) =>
  new Date(`${iso}T00:00:00Z`).toLocaleDateString('en-US', { year: 'numeric', month: 'long', day: 'numeric', timeZone: 'UTC' });

export interface Sourced {
  source: string;
  checked: string;
}

export interface SourcedNumber extends Sourced {
  value: number;
}

const PRISMA_AIRS_SOURCE = 'https://www.paloaltonetworks.com/blog/2026/07/announcing-general-availability-of-prisma-airs-ai-gateway/';

const at = (value: number, source: string, checked = CHECKED): SourcedNumber => ({ value, source, checked });

export type Segment = 'A' | 'B' | 'C' | 'D';

export const SEGMENTS: Record<Segment, string> = {
  A: 'Self-hostable, publicly licensed',
  B: 'Commercial self-hosted and hybrid',
  C: 'Hosted routers and SaaS',
  D: 'Adjacent inference clouds and hyperscalers',
};

interface GatewayFields {
  slug: string;
  name: string;
  status: string;
  deploy: string;
  pricing: string;
  strengths: string;
  limits: string;
}

export interface O2RouterRow extends GatewayFields {
  license: 'Source-available';
}

export interface VendorRow extends GatewayFields, Sourced {
  segment: Segment;
  license: string;
}

export const O2ROUTER_ROW: O2RouterRow = {
  slug: 'o2router',
  name: 'O2 Router',
  status: 'Pinned reference',
  deploy: 'Self-hosted Go gateway plus separate dashboard server',
  license: 'Source-available',
  pricing:
    '$0 for one production node in total. A second replica or a second production cluster requires a paid plan. No token markup. You pay for providers, infrastructure and operations.',
  strengths:
    'Nine controls you turn on in configuration: dashboard sign-in with roles, an admin change log, reversible PII masking, an SSRF-guarded MCP relay, per-tenant cache salt, routing with fallbacks, usage events, and limits, quotas and USD budgets that replicas share through a store you run. Compile-time Go plugins.',
  limits:
    'The engine can include unreleased upstream changes. USD budgets stop after settled spend reaches the limit, so concurrent requests can overshoot. Buffers request bodies in RAM (bounded), no self-serve developer portal, no SAML or SCIM, no native KMS or vault backends, narrower provider catalog.',
};

export const VENDORS: VendorRow[] = [
  // Segment A
  {
    slug: 'bifrost-oss', segment: 'A', name: 'Bifrost OSS', status: 'Active',
    deploy: 'Self-hosted Go binary, Docker or Kubernetes', license: 'Apache-2.0', pricing: '$0 software, 0% markup',
    strengths: 'Virtual keys, budgets, routing rules, automatic fallbacks, caching, an MCP gateway, a prompt repository, custom plugins, and public versioned releases.',
    limits: 'The vendor lists guardrails, clustering, SSO, roles, audit logs, vault support and log exports as Enterprise only.',
    source: 'https://www.getmaxim.ai/bifrost/pricing.md', checked: RECHECKED,
  },
  {
    slug: 'litellm-oss', segment: 'A', name: 'LiteLLM OSS', status: 'Active',
    deploy: 'Self-hosted, scaling on your Postgres and Redis', license: 'MIT outside litellm/enterprise/', pricing: '$0 software, 0% markup',
    strengths: '140+ providers, virtual keys, budgets, teams, load balancing, RPM and TPM limits, guardrails, and SSO for up to 5 users.',
    limits: 'Postgres and Redis to operate at scale; SSO beyond 5 users, SCIM and audit logs need an Enterprise license key.',
    source: 'https://www.litellm.ai/', checked: RECHECKED,
  },
  {
    slug: 'portkey-oss', segment: 'A', name: 'Portkey OSS', status: 'Active (Palo Alto Networks)',
    deploy: 'Self-hosted Node/TypeScript proxy', license: 'MIT', pricing: '$0 proxy, 0% markup',
    strengths: '1,600+ models, 50+ guardrail types, fallbacks, semantic cache hooks.',
    limits: 'Proxy only; the control plane, SSO, RBAC, audit and DLP are sold as Prisma AIRS AI Gateway.',
    source: 'https://github.com/Portkey-AI/gateway', checked: CHECKED,
  },
  {
    slug: 'agentgateway', segment: 'A', name: 'Agentgateway', status: 'Active (AAIF, Jun 2026)',
    deploy: 'Self-hosted Rust data plane', license: 'Apache-2.0', pricing: '$0 engine, Solo.io enterprise via sales',
    strengths: 'Rust streaming data plane for LLM, MCP and stateful A2A; rich distributed tracing.',
    limits: 'No turnkey multi-tenant LLM console, PII masking suite or usage metering.',
    source: 'https://github.com/agentgateway/agentgateway', checked: CHECKED,
  },
  {
    slug: 'kgateway', segment: 'A', name: 'kgateway', status: 'Active (CNCF)',
    deploy: 'Kubernetes Gateway API', license: 'Apache-2.0', pricing: '$0, Solo.io enterprise via sales',
    strengths: 'CNCF Gateway API control plane integrating agentgateway for AI and MCP traffic.',
    limits: 'Requires Kubernetes and Gateway API CRDs; not a standalone binary.',
    source: 'https://github.com/kgateway-dev/kgateway', checked: CHECKED,
  },
  {
    slug: 'envoy-ai-gateway', segment: 'A', name: 'Envoy AI Gateway / Agent Router', status: 'Active (AAIF, Sep 2026)',
    deploy: 'Kubernetes, Envoy and xDS', license: 'Apache-2.0', pricing: '$0, 0% markup',
    strengths: 'Envoy streaming L7 and outlier detection, Kubernetes Inference Extension, MCP data plane.',
    limits: 'High Kubernetes, xDS and ext_proc complexity; no built-in LLM dashboard, PII or metering suite.',
    source: 'https://github.com/envoyproxy/ai-gateway', checked: CHECKED,
  },
  {
    slug: 'higress', segment: 'A', name: 'Higress', status: 'Active (CNCF, Mar 2026)',
    deploy: 'Kubernetes, Envoy and WASM', license: 'Apache-2.0', pricing: '$0, 0% markup',
    strengths: 'Unifies Kubernetes ingress, microservice and LLM routing with WASM plugins.',
    limits: 'Ingress-first architecture; heavier than a single-binary gateway.',
    source: 'https://github.com/alibaba/higress', checked: CHECKED,
  },
  {
    slug: 'apisix', segment: 'A', name: 'Apache APISIX AI', status: 'Active',
    deploy: 'Self-hosted OpenResty/Lua with etcd', license: 'Apache-2.0', pricing: '$0 engine, API7 via sales',
    strengths: '100+ plugins, mature L7 proxy, multi-provider AI proxy and caching.',
    limits: 'Commercial control plane needs an API7 contract; OpenResty and etcd footprint.',
    source: 'https://github.com/apache/apisix', checked: CHECKED,
  },
  {
    slug: 'new-api', segment: 'A', name: 'New API / One API', status: 'Active',
    deploy: 'Self-hosted Go with web UI', license: 'MIT', pricing: '$0, prepaid quotas',
    strengths: 'Lightweight Go key-pooling relay, channel weighting, built-in user recharge and quota UI.',
    limits: 'No enterprise OIDC SSO, reversible PII, ZDR async blocking or MCP SSRF hardening.',
    source: 'https://github.com/QuantumNous/new-api', checked: CHECKED,
  },
  {
    slug: 'tensorzero', segment: 'A', name: 'TensorZero', status: 'Archived Jun 12, 2026',
    deploy: 'Was self-hosted Rust', license: 'Apache-2.0', pricing: 'Not applicable (unmaintained)',
    strengths: 'Rust gateway combined with evaluations, A/B variants and prompt optimization.',
    limits: 'Repository archived June 12, 2026 (read-only); not suitable for new deployments.',
    source: 'https://github.com/tensorzero/tensorzero', checked: CHECKED,
  },
  // Segment B
  {
    slug: 'bifrost-enterprise', segment: 'B', name: 'Bifrost Enterprise', status: 'Active',
    deploy: 'Self-hosted in a VPC, on premises or air-gapped; managed options', license: 'Commercial', pricing: 'Custom quote (14-day trial)',
    strengths: 'Clustering with gossip state sync, SSO with directory sync, custom roles, audit logs, guardrail vendor integrations, vault support, log exports, and vendor support from the engine maker.',
    limits: 'Price and license text are unpublished.',
    source: 'https://docs.getbifrost.ai/enterprise/overview', checked: RECHECKED,
  },
  {
    slug: 'prisma-airs', segment: 'B', name: 'Portkey / Prisma AIRS', status: 'Active (Palo Alto Networks)',
    deploy: 'SaaS, or hybrid with the data plane in your Kubernetes', license: 'Proprietary', pricing: 'Quote required (Palo Alto Networks)',
    strengths: 'Palo Alto Networks security suite, agent identity, DLP, prompt management, 50+ guardrails.',
    limits: 'No longer an independent gateway; sold within Palo Alto Networks agreements.',
    source: PRISMA_AIRS_SOURCE, checked: RECHECKED,
  },
  {
    slug: 'kong', segment: 'B', name: 'Kong AI Gateway', status: 'Active',
    deploy: 'Konnect hybrid or self-managed', license: 'Commercial',
    pricing: '$200 hybrid or $500 dedicated control plane + $100/model + $200 per 1M requests over 1M; Enterprise quote',
    strengths: 'Enterprise API estate integration, Kong Metering, AI plugins, Kubernetes and Terraform.',
    limits: 'Per-model and per-million-request charges grow with use; advanced AI plugins need Enterprise.',
    source: 'https://konghq.com/pricing', checked: CHECKED,
  },
  {
    slug: 'litellm-enterprise', segment: 'B', name: 'LiteLLM Enterprise', status: 'Active',
    deploy: 'Self-hosted; a license key on the same gateway image', license: 'Commercial license key', pricing: 'Usage-based quote (30-day trial)',
    strengths: 'SSO and SCIM, audit logs, org and team admins, secret managers, IP allowlists, multi-region, and support SLAs.',
    limits: 'Unpublished quote; Postgres and Redis to operate.',
    source: 'https://docs.litellm.ai/docs/enterprise', checked: RECHECKED,
  },
  {
    slug: 'truefoundry', segment: 'B', name: 'TrueFoundry AI Gateway', status: 'Active',
    deploy: 'SaaS Pro or Kubernetes VPC Enterprise', license: 'Commercial',
    pricing: '$25/user/month + $20 per started 100k requests over allowance; Enterprise quote',
    strengths: 'Full Kubernetes ML control plane, MCP gateway included, SSO and custom roles on Pro.',
    limits: 'Seat plus request overage pricing; VPC, on-premises and air-gap need an Enterprise quote.',
    source: 'https://www.truefoundry.com/pricing', checked: CHECKED,
  },
  {
    slug: 'tyk', segment: 'B', name: 'Tyk AI Gateway', status: 'Active',
    deploy: 'Self-hosted Go with commercial dashboard', license: 'Open-core + Commercial', pricing: 'Quote required',
    strengths: 'Air-gap capable Go gateway with MCP and agent governance.',
    limits: 'Unpublished enterprise pricing; management dashboard is commercial.',
    source: 'https://tyk.io/', checked: CHECKED,
  },
  {
    slug: 'gravitee-traefik', segment: 'B', name: 'Gravitee / Traefik Hub', status: 'Active (two products)',
    deploy: 'Self-hosted or hybrid', license: 'Commercial', pricing: 'Quote required (each vendor)',
    strengths: 'REST, event and Kafka API management, or Kubernetes ingress, extended to AI agents.',
    limits: 'Two general API platforms with custom pricing; not focused on LLM traffic.',
    source: 'https://www.gravitee.io/', checked: CHECKED,
  },
  {
    slug: 'f5', segment: 'B', name: 'F5 AI Gateway', status: 'Active (Aug 2026)',
    deploy: 'Enterprise security appliance', license: 'Proprietary', pricing: 'Quote required',
    strengths: 'Inline DLP and PII, MCP registry, GPU-aware load balancing.',
    limits: 'Heavy enterprise security procurement; unpublished contract pricing.',
    source: 'https://www.f5.com/', checked: CHECKED,
  },
  {
    slug: 'cisco', segment: 'B', name: 'Cisco AI Defense', status: 'Active',
    deploy: 'Enterprise security platform', license: 'Proprietary', pricing: 'Quote required',
    strengths: 'AI BOM, shadow-AI discovery, automated red-teaming, agent and MCP threat intelligence.',
    limits: 'A security platform rather than a drop-in gateway; custom contract.',
    source: 'https://www.cisco.com/', checked: CHECKED,
  },
  // Segment C
  {
    slug: 'openrouter', segment: 'C', name: 'OpenRouter', status: 'Active',
    deploy: 'Hosted SaaS only', license: 'Proprietary SaaS',
    pricing: 'Credits: 5.5% Standard or 8% Business fee on credit purchases, inference at provider list price. BYOK: no fee on the first $25,000 of list-price inference a month, then 5%. Enterprise by contract.',
    strengths: '700+ models on one bill, nothing to operate, zero data retention routing on every plan, SSO and SCIM on Enterprise.',
    limits: 'Hosted only: no self-hosted, VPC or air-gapped deployment.',
    source: 'https://openrouter.ai/pricing', checked: RECHECKED,
  },
  {
    slug: 'cloudflare', segment: 'C', name: 'Cloudflare AI Gateway', status: 'Active',
    deploy: 'Hosted SaaS on a global edge', license: 'Proprietary SaaS',
    pricing: 'Core analytics, caching, rate limiting and limited DLP are not charged. Workers Logs and Logpush, guardrail inference and expanded DLP plans are billed; an opt-in 5% fee applies to Unified Billing credits.',
    strengths: 'One-line URL change, global edge, caching, rate limiting, DLP scanning, analytics, nothing to operate.',
    limits: 'Edge SaaS only; cannot run in a customer VPC or air-gapped enclave.',
    source: 'https://developers.cloudflare.com/ai-gateway/reference/pricing/', checked: RECHECKED,
  },
  {
    slug: 'vercel', segment: 'C', name: 'Vercel AI Gateway', status: 'Active',
    deploy: 'Hosted SaaS', license: 'Proprietary SaaS',
    pricing: 'No base token markup; inference at provider list price from purchased credits. BYOK: no fee while fallback to Vercel keys is on (fallback requests bill credits), $0.20 per 1,000 requests with it off. Team-wide controls $0.10 per 1,000 requests each; optional regional endpoints 5%.',
    strengths: 'No token markup, BYOK, spend budgets, per-request zero data retention and provider filters, AI SDK integration.',
    limits: 'Hosted only. BYOK needs purchased credits and a positive balance, and budgets exclude BYOK token spend.',
    source: 'https://vercel.com/docs/ai-gateway/pricing', checked: RECHECKED,
  },
  {
    slug: 'requesty', segment: 'C', name: 'Requesty', status: 'Active',
    deploy: 'Hosted SaaS only', license: 'Proprietary SaaS', pricing: 'Flat 5% markup; Enterprise quote',
    strengths: 'Simple pay-as-you-go multi-provider routing and caching without seat fees.',
    limits: '5% markup scales linearly with spend; SaaS only.',
    source: 'https://requesty.ai/pricing', checked: CHECKED,
  },
  {
    slug: 'helicone', segment: 'C', name: 'Helicone', status: 'Maintenance mode',
    deploy: 'Hosted SaaS or self-hosted proxy', license: 'Commercial + Apache-2.0', pricing: 'Free tier, then paid Pro and Team plans',
    strengths: 'Strong LLM request logging and cost observability UI.',
    limits: 'Now part of Mintlify; security and bug fixes only.',
    source: 'https://github.com/Helicone/helicone', checked: CHECKED,
  },
  {
    slug: 'zuplo-orq-martian', segment: 'C', name: 'Zuplo / Orq.ai / Martian', status: 'Active (three products)',
    deploy: 'Hosted edge or SaaS', license: 'Proprietary', pricing: 'Tiered SaaS or quote (each vendor)',
    strengths: 'Zuplo: TypeScript edge and MCP; Orq.ai: LLMOps and evals; Martian: automated model routing.',
    limits: 'Three separate SaaS-first platforms with unpublished enterprise pricing.',
    source: 'https://zuplo.com/', checked: CHECKED,
  },
  // Segment D
  {
    slug: 'together', segment: 'D', name: 'Together AI', status: 'Complementary upstream',
    deploy: 'Hosted GPU inference cloud', license: 'Proprietary cloud', pricing: 'Per token or GPU minute (not a gateway fee)',
    strengths: 'Fast open-weight inference, SFT, DPO and GRPO fine-tuning, provisioned throughput, dedicated clusters.',
    limits: 'An inference cloud, not a multi-provider governance gateway; prompts stored unless org ZDR is on.',
    source: 'https://www.together.ai/pricing', checked: CHECKED,
  },
  {
    slug: 'databricks', segment: 'D', name: 'Databricks Mosaic AI Gateway', status: 'Active (GA Aug 2026)',
    deploy: 'Databricks workspace', license: 'Proprietary cloud', pricing: 'Databricks DBUs',
    strengths: 'Unity Catalog governance across endpoints, agents, tools and MCP.',
    limits: 'Locked to Databricks workspaces and DBU billing.',
    source: 'https://docs.databricks.com/aws/en/ai-gateway/', checked: CHECKED,
  },
  {
    slug: 'hyperscalers', segment: 'D', name: 'AWS Bedrock + API Gateway / Azure APIM / Google Apigee', status: 'Active (three clouds)',
    deploy: 'Single-cloud managed', license: 'Proprietary cloud', pricing: 'Cloud API tiers plus model usage',
    strengths: 'Native cloud IAM, private networking, vendor-held compliance attestations.',
    limits: 'Single-cloud lock-in and cloud-specific configuration sprawl.',
    source: 'https://aws.amazon.com/bedrock/pricing/', checked: CHECKED,
  },
];

export type Verdict = 'pass' | 'partial' | 'fail';

export const VERDICT_LABEL: Record<Verdict, string> = { pass: 'Pass', partial: 'Partial', fail: 'Fail' };

export interface Claim {
  verdict: Verdict;
  claim: string;
  o2router: string;
  competitors: string;
}

// Fails are listed as plainly as passes. The competitors column names who advertises the
// capability; it is not a test of their product.
export const CLAIMS: Claim[] = [
  { verdict: 'pass', claim: 'Single Go gateway process with no external database, queue or Kubernetes to operate', o2router: 'One gateway process starts with no configuration file and no external service, keeping local state in embedded SQLite files. Real traffic needs a model endpoint and credentials. Dashboard sign-in is a second process, and more than one replica needs Postgres and Valkey that you run.', competitors: 'Bifrost OSS, New API' },
  { verdict: 'pass', claim: '0% token markup and 0% BYOK fee', o2router: 'Callers use their own provider accounts; O2 Router takes no share of inference spend. The software fee is per production cluster.', competitors: 'Bifrost OSS, LiteLLM OSS, other self-hosted proxies; Vercel AI Gateway charges no token markup' },
  { verdict: 'pass', claim: 'Dashboard that makes no outbound browser requests by default', o2router: 'Air-gap mode defaults to on, editor assets are bundled locally and external feeds are blocked. This covers the dashboard only: gateway egress follows the providers, analyzers and sinks you configure.', competitors: 'Bifrost Enterprise, Tyk, Envoy and Kubernetes gateways (no UI)' },
  { verdict: 'pass', claim: 'Runs in a customer VPC, data center or enclave', o2router: 'The gateway and dashboard run on infrastructure you choose. Where prompts go next depends on the model providers, analyzers and usage sinks you configure; a provider allowlist is not a retention agreement.', competitors: 'All self-hosted gateways' },
  { verdict: 'pass', claim: 'OpenAI Chat and Responses, Anthropic Messages, Embeddings, Rerank and MCP wire APIs', o2router: 'Served from the embedded engine at its pinned commit, so provider and model support follows that commit. Edge route groups decide which routes the public listener exposes.', competitors: 'Bifrost, LiteLLM, OpenRouter, Portkey' },
  { verdict: 'pass', claim: 'Request-level routing: models[], @preset/*, ZDR filtering, TTFT cutoffs, canary, shadow and circuit breakers', o2router: 'The routing plugin covers this subset of OpenRouter-style preferences, with a circuit breaker that replicas can share. It does not route by price or pick models automatically (see the Fail rows).', competitors: 'OpenRouter, Portkey, Kong AI, Bifrost Enterprise' },
  { verdict: 'pass', claim: 'Reversible streaming PII masking, secret scanning and prompt-injection checks', o2router: 'The PII plugin runs before logging and caching with mask_restore or block, regex, a secret scanner, injection heuristics, a classifier URL and an optional external PII analyzer. Detection covers the entities you configure and supported content types; it does not promise to catch everything.', competitors: 'Bifrost Enterprise, Portkey, Kong Enterprise, F5' },
  { verdict: 'pass', claim: 'RPM, TPM and concurrency limits shared across replicas', o2router: 'With a shared Valkey store, atomic counters admit each request once and settle it once across fallbacks, abandoned streams and shutdown. If the store is unreachable, the fail mode you set decides: refuse traffic, count per node, or admit without counting.', competitors: 'Kong AI, LiteLLM (Redis), Bifrost Enterprise' },
  { verdict: 'pass', claim: 'Per-tenant cache_salt isolation and strict ZDR /v1/async/* blocking', o2router: 'Stamps an HMAC-SHA256 cache_salt per tenant, guards ExtraParams and blocks /v1/async/* with 403.', competitors: 'Not found in other general gateways' },
  { verdict: 'pass', claim: 'DNS-pinned SSRF-guarded MCP relay and per-scope tool allowlists', o2router: 'The MCP relay blocks stdio, openapi, private and metadata targets by default and pins resolved IPs at dial time.', competitors: 'TrueFoundry, Kong MCP, Agentgateway, Bifrost Enterprise' },
  { verdict: 'pass', claim: 'Multi-issuer OIDC JWT auth, BYO-OIDC dashboard SSO and CIDR allowlists', o2router: 'Multi-issuer JWT verification on the gateway; dashboard sign-in with OIDC and PKCE, verified Cloudflare Access tokens, or trusted proxy headers bound to proxy CIDRs; edge trusted_proxies and allowed_cidrs.', competitors: 'Kong, Envoy, Bifrost Enterprise, LiteLLM Enterprise' },
  { verdict: 'pass', claim: 'Multi-replica clustering with shared configuration', o2router: 'Opt-in cluster mode syncs config, key revocations, MCP caches and sealed KV state over an event stream, fans dashboard updates out to every replica and serves a cluster-wide audit feed. It needs Postgres and Valkey that you run, has no leader election or consensus, and readiness checks flag settings that only work on one node.', competitors: 'Bifrost Enterprise, Kong Konnect' },
  { verdict: 'pass', claim: 'Dynamic, database-backed API key management', o2router: 'Hashed sk-inl- keys load from static config or a Postgres table, synced incrementally on NOTIFY and by row version, and are served from a local replica that keeps answering while the database is unreachable.', competitors: 'LiteLLM, Portkey, OpenRouter, New API' },
  { verdict: 'pass', claim: 'Multi-role dashboard RBAC with secret redaction', o2router: 'Built-in admin, operator, auditor and viewer roles plus custom_roles, enforced per route; roles without virtual_keys:read_secrets see <redacted> and unredactable responses fail closed with 502.', competitors: 'Bifrost Enterprise, LiteLLM Enterprise, Portkey / Prisma AIRS, TrueFoundry' },
  { verdict: 'pass', claim: 'Runtime dashboard whitelabeling and per-host brand presets', o2router: 'The dashboard server rewrites title, marks, CSS and per-host presets at runtime with no UI fork.', competitors: 'Bifrost Enterprise, LiteLLM Enterprise, Portkey Enterprise' },
  { verdict: 'pass', claim: 'One usage event per metered request, with cancelled-stream handling and a local spool', o2router: 'Emits CloudEvents 1.0, webhook or JSONL records through a local disk spool, with an optional /tokenize hook for cancelled streams. Receivers deduplicate by event id; cancelled-stream counts can be estimates, and the events are not invoices.', competitors: 'Kong Metering, OpenRouter, Bifrost Enterprise' },
  { verdict: 'pass', claim: 'Compile-time Go plugin SDK with no .so ABI fragility', o2router: 'A Go plugin SDK composes your plugins and the built-in ones into one static binary.', competitors: 'Kong Go PDK, Envoy and Higress WASM, LiteLLM Python' },
  { verdict: 'pass', claim: 'Official Helm chart for air-gapped Kubernetes', o2router: 'A chart with no subcharts runs the gateway and optional dashboard as hardened non-root pods, with a strict values schema, disruption budgets, autoscaling and network policies, validated against the Kubernetes schemas in CI.', competitors: 'Kong, Portkey, TrueFoundry, Bifrost, LiteLLM' },

  { verdict: 'partial', claim: 'Per-key, team and customer USD budgets and quotas that stop spend at the limit', o2router: 'Budgets and request or token quotas over 1h, 24h, 7d, 30d or calendar-month windows are counted across replicas, priced from the model catalog, and return 402 or 429 once settled usage reaches the limit. Cost is charged after each response and nothing is reserved up front, so concurrent requests can overshoot: a conformance test admits $0.062 against a $0.05 budget before the 402. Cap concurrency and max_tokens on budgeted scopes.', competitors: 'LiteLLM (documents budgets per key, team, org and model), OpenRouter, Portkey, Bifrost, New API' },
  { verdict: 'partial', claim: 'Provider and model catalog breadth', o2router: 'The providers of the pinned engine commit plus custom OpenAI-compatible endpoints; a narrower long tail than the largest catalogs.', competitors: 'Portkey OSS (1,600+ models), OpenRouter (700+ models), LiteLLM (140+ providers)' },
  { verdict: 'partial', claim: 'Exact and semantic response caching', o2router: 'Opt-in cache from the embedded engine, off by default for ZDR, needs a vector store.', competitors: 'Portkey, Kong AI, Cloudflare, LiteLLM' },
  { verdict: 'partial', claim: 'Request log, trace and cost analytics UI', o2router: 'Admin-only logs UI from the embedded engine (keep content logging off for ZDR); no developer analytics portal.', competitors: 'Helicone, Portkey, LiteLLM, OpenRouter Activity' },
  { verdict: 'partial', claim: 'Realtime WebSocket, Batch and Files APIs', o2router: 'Registered routes are public in passthrough mode. In allowlist mode, enable the realtime or stateful group as needed. The async guard can refuse async storage routes.', competitors: 'Bifrost, LiteLLM, OpenRouter (partial)' },
  { verdict: 'partial', claim: 'Agent-to-Agent (A2A) and Kubernetes Gateway API Inference Extension', o2router: 'A2A proxy from the embedded engine plus the guarded MCP relay; no Gateway API CRDs or stateful A2A task orchestration.', competitors: 'Agentgateway, kgateway, Higress, Envoy AI Gateway' },
  { verdict: 'partial', claim: 'Published gateway overhead and latency benchmarks', o2router: 'In-process Go micro-benchmarks of the edge, limits, circuit breaker and privacy checks are published with CPU, Go version and date; no end-to-end load test yet.', competitors: 'Bifrost and LiteLLM each publish vendor benchmarks, which disagree with each other' },
  { verdict: 'partial', claim: 'Prompt repository, versioning and evals', o2router: 'Prompt and skills repository from the embedded engine; no visual A/B prompt rollouts or built-in LLM-as-judge evals.', competitors: 'Portkey, Bifrost Enterprise, Orq.ai, OpenRouter, TensorZero (archived)' },

  { verdict: 'fail', claim: 'Streaming large request bodies and uploads without RAM buffering', o2router: 'The embedded engine and edge buffer full bodies in memory, bounded by max_body_bytes and body_budget_bytes.', competitors: 'Agentgateway, Envoy, Bifrost Enterprise' },
  { verdict: 'fail', claim: 'Self-serve team or developer portal', o2router: 'No self-serve portal; teams get keys from admins in the dashboard or through the admin API.', competitors: 'LiteLLM, Portkey / Prisma AIRS, OpenRouter, TrueFoundry' },
  { verdict: 'fail', claim: 'Native SAML 2.0 and SCIM 2.0 provisioning', o2router: 'OIDC and JWKS only; federate SAML through your identity provider.', competitors: 'LiteLLM Enterprise, Portkey / Prisma AIRS, Kong Enterprise, OpenRouter Enterprise, Bifrost Enterprise' },
  { verdict: 'fail', claim: 'Native KMS and secrets vault backends (Vault, AWS SM, GCP SM, Azure KV)', o2router: 'Secrets arrive as env.* references fed from a Kubernetes Secret (External Secrets Operator or the Secrets Store CSI driver) or an OpenBao or Vault Agent; rotating one needs a restart.', competitors: 'Bifrost Enterprise, Kong Enterprise, LiteLLM Enterprise, Portkey' },
  { verdict: 'fail', claim: 'Price-based routing, auto model selection and prompt compression', o2router: 'Routing sorts by order, latency or error rate only; the inherited complexity router must stay off for strict ZDR.', competitors: 'OpenRouter (Auto, :floor, max_price), Requesty, Martian, LiteLLM' },
  { verdict: 'fail', claim: 'MCP OAuth 2.1 token exchange (RFC 8693) and delegated agent identity', o2router: 'Not implemented; rejected in the embedded engine.', competitors: 'Bifrost Enterprise, TrueFoundry, Agentgateway' },
  { verdict: 'fail', claim: 'Turnkey catalog of third-party guardrail vendors and LLM-judge moderation', o2router: 'Local regex, secrets and injection checks, an optional external PII analyzer, a custom classifier URL and the Go SDK; no vendor connector catalog.', competitors: 'Portkey OSS (50+ types), Bifrost Enterprise (13+ vendors), F5, Kong Enterprise' },
  { verdict: 'fail', claim: 'Turnkey SIEM and warehouse connectors with signed audit archives', o2router: 'Emits CloudEvents, JSONL and webhooks, Prometheus /metrics, structured audit JSON and OTel through the engine plugin.', competitors: 'Bifrost Enterprise, OpenRouter Broadcast, Kong, Cloudflare Logpush' },
  { verdict: 'fail', claim: 'Vendor-held SOC 2 Type II, ISO 27001, HIPAA BAA and FedRAMP attestations', o2router: 'O2 Router is software you run; operators certify their own deployment.', competitors: 'OpenRouter, Portkey / Prisma AIRS, Cloudflare, Together AI, Kong Konnect' },

  { verdict: 'fail', claim: 'Official Terraform provider or Kubernetes operator', o2router: 'Neither ships; Kubernetes installs use the official Helm chart.', competitors: 'Kong (Terraform and operator), OpenRouter (Terraform)' },
  { verdict: 'fail', claim: 'Hosted web search, web fetch and PDF parsing', o2router: 'Not built in; use provider features or self-hosted MCP tool servers.', competitors: 'OpenRouter' },
  { verdict: 'fail', claim: 'Zero-ops hosted SaaS, global edge and single-vendor inference billing', o2router: 'Self-hosted only; operators run their own nodes and pay providers directly.', competitors: 'OpenRouter, Cloudflare AI Gateway, Vercel AI Gateway, Requesty' },
  { verdict: 'fail', claim: 'GPU inference hosting, fine-tuning, provisioned throughput and code sandboxes', o2router: 'Gateway only; it sits in front of inference providers and your own engines.', competitors: 'Together AI, Databricks Mosaic' },
  { verdict: 'fail', claim: 'AI BOM, shadow-AI discovery, automated red-teaming and NGFW suite', o2router: 'A runtime gateway, not a network discovery or red-teaming product.', competitors: 'Cisco AI Defense, Palo Alto Prisma AIRS, F5 AI Gateway' },
];

// One production node is $0 with every capability. Paid tiers start at two production replicas and
// are priced per production cluster by replica ceiling. Annual prepay is 10x monthly.
// maxReplicas is per cluster; Enterprise has no ceiling.
export const O2ROUTER_TIERS = {
  node: { name: 'Single node', monthly: 0, annual: 0, maxReplicas: 1 },
  starter: { name: 'Starter HA', monthly: 99, annual: 990, maxReplicas: 2 },
  scale: { name: 'Scale', monthly: 399, annual: 3990, maxReplicas: 8 },
  enterprise: { name: 'Enterprise', monthly: 999, annual: 9990, extraClusterMonthly: 499, extraClusterAnnual: 4990, maxReplicas: Infinity },
} as const;

export type O2RouterTier = keyof typeof O2ROUTER_TIERS;

export const EVALUATION_DAYS = 30;

export const REPLICA_DEFINITION =
  'Two or more gateway processes serving the same production environment count as replicas, whether or not cluster mode is on.';

// The $0 tier covers exactly one production node; a second production cluster is always paid.
export function o2routerTier(replicasPerCluster: number, clusters: number): O2RouterTier {
  if (clusters === 1 && replicasPerCluster <= O2ROUTER_TIERS.node.maxReplicas) return 'node';
  if (replicasPerCluster <= O2ROUTER_TIERS.starter.maxReplicas) return 'starter';
  if (replicasPerCluster <= O2ROUTER_TIERS.scale.maxReplicas) return 'scale';
  return 'enterprise';
}

export function o2routerAnnual(tier: O2RouterTier, clusters: number): number {
  if (tier === 'enterprise') return O2ROUTER_TIERS.enterprise.annual + (clusters - 1) * O2ROUTER_TIERS.enterprise.extraClusterAnnual;
  return clusters * O2ROUTER_TIERS[tier].annual;
}

// Illustrative self-hosting assumptions used when the infra and ops toggle is on. sharedMonthly is
// the database, cache, load balancer, backup and on-call cost, which has no honest default.
export interface OpsAssumptions {
  replicaMonthly: number;
  hoursMonthly: number;
  hourlyRate: number;
  sharedMonthly: number;
}

export const OPS: OpsAssumptions = { replicaMonthly: 70, hoursMonthly: 4, hourlyRate: 100, sharedMonthly: 0 };

export const OPS_NOT_COUNTED =
  'Not counted unless you enter them: the Postgres and cache a multi-replica cluster needs, load balancers, backups and on-call. Model provider bills are excluded for every gateway and can differ with routing, caching and volume agreements.';

export const RATES = {
  openrouterByokFreeMonthly: at(25000, 'https://openrouter.ai/pricing', RECHECKED),
  openrouterByokFee: at(0.05, 'https://openrouter.ai/pricing', RECHECKED),
  openrouterStandardFee: at(0.055, 'https://openrouter.ai/pricing', RECHECKED),
  openrouterBusinessFee: at(0.08, 'https://openrouter.ai/pricing', RECHECKED),
  requestyFee: at(0.05, 'https://requesty.ai/pricing'),
  cloudflareUnifiedFee: at(0.05, 'https://developers.cloudflare.com/ai-gateway/pricing/', RECHECKED),
  vercelByokNoFallbackPer1k: at(0.2, 'https://vercel.com/docs/ai-gateway/pricing', RECHECKED),
  vercelTeamControlPer1k: at(0.1, 'https://vercel.com/docs/ai-gateway/pricing', RECHECKED),
  vercelRegionalFee: at(0.05, 'https://vercel.com/docs/ai-gateway/pricing', RECHECKED),
  truefoundrySeatMonthly: at(25, 'https://www.truefoundry.com/pricing'),
  truefoundryIncludedPerSeat: at(20000, 'https://www.truefoundry.com/pricing'),
  truefoundryBlockSize: at(100000, 'https://www.truefoundry.com/pricing'),
  truefoundryBlockPrice: at(20, 'https://www.truefoundry.com/pricing'),
  kongHybridControlPlane: at(200, 'https://konghq.com/pricing'),
  kongPerModel: at(100, 'https://konghq.com/pricing'),
  kongPerMillion: at(200, 'https://konghq.com/pricing'),
} as const;

// The public pricing pages behind every published fee in the calculator.
export const PRICING_SOURCES: { name: string; url: string }[] = [
  { name: 'OpenRouter', url: 'https://openrouter.ai/pricing' },
  { name: 'Requesty', url: 'https://requesty.ai/pricing' },
  { name: 'TrueFoundry', url: 'https://www.truefoundry.com/pricing' },
  { name: 'Kong', url: 'https://konghq.com/pricing' },
  { name: 'Cloudflare', url: 'https://developers.cloudflare.com/ai-gateway/pricing/' },
  { name: 'Vercel', url: 'https://vercel.com/docs/ai-gateway/pricing' },
];

export const SALES_ONLY: { name: string; source: string; checked: string; engine?: boolean }[] = [
  { name: 'Bifrost Enterprise', source: 'https://docs.getbifrost.ai/enterprise/overview', checked: RECHECKED, engine: true },
  { name: 'LiteLLM Enterprise', source: 'https://docs.litellm.ai/docs/enterprise', checked: RECHECKED },
  { name: 'Portkey / Prisma AIRS', source: PRISMA_AIRS_SOURCE, checked: RECHECKED },
  { name: 'Kong Enterprise', source: 'https://konghq.com/pricing', checked: CHECKED },
  { name: 'F5', source: 'https://www.f5.com/', checked: CHECKED },
  { name: 'Cisco', source: 'https://www.cisco.com/', checked: CHECKED },
  { name: 'Tyk', source: 'https://tyk.io/', checked: CHECKED },
  { name: 'Gravitee', source: 'https://www.gravitee.io/', checked: CHECKED },
];

export type OpenRouterCredits = 'standard' | 'business';

export interface TcoInputs {
  spend: number;
  requestsM: number;
  models: number;
  users: number;
  clusters: number;
  replicasPerCluster: number;
  openrouter: OpenRouterCredits;
  includeOps: boolean;
  ops?: Partial<OpsAssumptions>;
}

export type PresetKey = 'node' | 'ha' | 'scaleup' | 'enterprise';

export const PRESETS: Record<PresetKey, { label: string; short: string; inputs: Omit<TcoInputs, 'openrouter' | 'includeOps'> }> = {
  node: { label: 'Single node', short: '1 node · $5k/mo', inputs: { spend: 5000, requestsM: 0.5, models: 4, users: 3, clusters: 1, replicasPerCluster: 1 } },
  ha: { label: 'HA pair', short: '2 replicas · $15k/mo', inputs: { spend: 15000, requestsM: 2, models: 8, users: 5, clusters: 1, replicasPerCluster: 2 } },
  scaleup: { label: 'Scale-up', short: '3 replicas · $50k/mo', inputs: { spend: 50000, requestsM: 10, models: 12, users: 10, clusters: 1, replicasPerCluster: 3 } },
  enterprise: { label: 'Two clusters', short: '2 clusters · $250k/mo', inputs: { spend: 250000, requestsM: 50, models: 25, users: 25, clusters: 2, replicasPerCluster: 10 } },
};

export const DEFAULT_PRESET: PresetKey = 'scaleup';

export const presetInputs = (key: PresetKey, includeOps = false): TcoInputs => ({
  ...PRESETS[key].inputs,
  openrouter: 'standard',
  includeOps,
});

// A private deployment with team controls is a different purchase from a hosted gateway's base
// transport fee, so the two never share a table, a scale or a difference column. Rows keep a fixed
// order and are never sorted by price.
export type GovernedStatus = 'priced' | 'quote' | 'hosted';

export interface GovernedRow {
  id: string;
  name: string;
  status: GovernedStatus;
  annual: number | null;
  label: string;
  note: string;
  o2router?: boolean;
  source?: string;
  checked?: string;
}

export interface FeeRow {
  id: string;
  name: string;
  mechanism: string;
  arithmetic: string;
  annual: number | null;
  label: string;
  source: string;
  checked: string;
}

export interface TcoResult {
  o2router: { plan: string; software: number; ops: number; total: number; replicas: number; assumptions: OpsAssumptions };
  governed: GovernedRow[];
  fees: FeeRow[];
}

export const usd = (n: number) => '$' + Math.round(n).toLocaleString('en-US');
const count = (n: number) => Math.round(n).toLocaleString('en-US');
const pct = (n: SourcedNumber) => `${+(n.value * 100).toFixed(1)}%`;

export const HOSTED_DEPLOYMENT = 'Hosted service / different deployment';

const CREDITS_LABEL: Record<OpenRouterCredits, string> = {
  standard: 'Standard: 5.5% fee on credit purchases',
  business: 'Business: 8% fee on credit purchases',
};

const sourced = (n: SourcedNumber) => ({ source: n.source, checked: n.checked });

export function opsAssumptions(o: Partial<OpsAssumptions> = {}): OpsAssumptions {
  const pick = (key: keyof OpsAssumptions) => {
    const value = Number(o[key]);
    return Number.isFinite(value) && value >= 0 ? value : OPS[key];
  };
  return { replicaMonthly: pick('replicaMonthly'), hoursMonthly: pick('hoursMonthly'), hourlyRate: pick('hourlyRate'), sharedMonthly: pick('sharedMonthly') };
}

const fee = (row: Omit<FeeRow, 'label'>): FeeRow => ({
  ...row,
  label: row.annual === null ? 'Quote required' : row.annual === 0 ? 'No fee from this mechanism' : usd(row.annual),
});

export function computeTco(i: TcoInputs): TcoResult {
  const S = Math.max(0, i.spend || 0);
  const R = Math.max(0, i.requestsM || 0);
  const M = Math.max(1, Math.round(i.models || 1));
  const users = Math.max(1, Math.round(i.users || 1));
  const clusters = Math.max(1, Math.round(i.clusters || 1));
  const perCluster = Math.max(1, Math.round(i.replicasPerCluster || 1));

  const tier = o2routerTier(perCluster, clusters);
  const replicas = clusters * perCluster;
  const software = o2routerAnnual(tier, clusters);
  const assumptions = opsAssumptions(i.ops);
  const ops = i.includeOps
    ? 12 * (replicas * assumptions.replicaMonthly + assumptions.hoursMonthly * assumptions.hourlyRate + assumptions.sharedMonthly)
    : 0;
  const total = software + ops;
  const plan = tier === 'node' ? O2ROUTER_TIERS.node.name : `${O2ROUTER_TIERS[tier].name}, ${clusters} cluster${clusters > 1 ? 's' : ''}`;

  const governed: GovernedRow[] = [
    {
      id: 'o2router', o2router: true, status: 'priced', name: `O2 Router (${plan})`, annual: total, label: usd(total),
      note: i.includeOps
        ? `${usd(software)}/yr software fee + ${usd(ops)}/yr illustrative infra and ops (${replicas} replica${replicas > 1 ? 's' : ''}). Every control in one build.`
        : `${usd(software)}/yr software fee, no per-token gateway fee. Every control in one build; your infra and ops are extra.`,
    },
    { id: 'litellm-enterprise', status: 'quote', name: 'LiteLLM Enterprise', annual: null, label: 'Quote required', note: 'Usage-based quote. The free edition includes SSO for up to five users.', source: 'https://docs.litellm.ai/docs/enterprise', checked: RECHECKED },
    { id: 'truefoundry-enterprise', status: 'quote', name: 'TrueFoundry Enterprise', annual: null, label: 'Quote required', note: 'VPC, on-premises and air-gapped installs need Enterprise.', ...sourced(RATES.truefoundrySeatMonthly) },
    { id: 'kong-enterprise', status: 'quote', name: 'Kong Konnect Enterprise', annual: null, label: 'Quote required', note: 'Advanced AI plugins need Enterprise.', ...sourced(RATES.kongHybridControlPlane) },
    { id: 'sales', status: 'quote', name: 'Other sales-only vendors', annual: null, label: 'Quote required', note: 'Custom annual agreements.' },
    { id: 'hosted', status: 'hosted', name: 'OpenRouter, Vercel, Cloudflare, Requesty', annual: null, label: HOSTED_DEPLOYMENT, note: 'Run in the vendor cloud, not as a private plane in your network. Their published fees are listed separately.' },
  ];

  const orByok = 12 * Math.max(0, S - RATES.openrouterByokFreeMonthly.value) * RATES.openrouterByokFee.value;
  const orRate = i.openrouter === 'business' ? RATES.openrouterBusinessFee : RATES.openrouterStandardFee;
  const requests = `${count(R * 1_000_000)} requests/mo`;
  const included = users * RATES.truefoundryIncludedPerSeat.value;
  const blocks = Math.ceil(Math.max(0, R * 1_000_000 - included) / RATES.truefoundryBlockSize.value);
  const small = clusters === 1 && R <= 20 && S < 150000;

  const fees: FeeRow[] = [
    fee({
      id: 'openrouter-byok', name: 'OpenRouter BYOK', mechanism: '5% of list-price inference above $25,000 a month',
      arithmetic: S <= RATES.openrouterByokFreeMonthly.value ? `${usd(S)}/mo is inside the $25,000 allowance` : `5% x (${usd(S)} - $25,000) x 12`,
      annual: orByok, ...sourced(RATES.openrouterByokFee),
    }),
    fee({ id: 'openrouter-credits', name: 'OpenRouter credits', mechanism: CREDITS_LABEL[i.openrouter], arithmetic: `${pct(orRate)} x ${usd(S)} x 12`, annual: 12 * S * orRate.value, ...sourced(orRate) }),
    fee({
      id: 'vercel-byok-strict', name: 'Vercel AI Gateway BYOK, fallback off', mechanism: '$0.20 per 1,000 BYOK requests',
      arithmetic: `${requests} x $0.20 / 1,000 x 12`, annual: 12 * R * 1000 * RATES.vercelByokNoFallbackPer1k.value, ...sourced(RATES.vercelByokNoFallbackPer1k),
    }),
    fee({
      id: 'vercel-team-control', name: 'Vercel AI Gateway team-wide control', mechanism: '$0.10 per 1,000 requests for each team-wide allowlist or zero data retention control',
      arithmetic: `${requests} x $0.10 / 1,000 x 12, per control`, annual: 12 * R * 1000 * RATES.vercelTeamControlPer1k.value, ...sourced(RATES.vercelTeamControlPer1k),
    }),
    fee({
      id: 'vercel-regional', name: 'Vercel AI Gateway regional endpoints', mechanism: '5% of inference cost, optional',
      arithmetic: `5% x ${usd(S)} x 12, if every request uses a regional endpoint`, annual: 12 * S * RATES.vercelRegionalFee.value, ...sourced(RATES.vercelRegionalFee),
    }),
    fee({
      id: 'cloudflare-unified', name: 'Cloudflare AI Gateway Unified Billing', mechanism: '5% fee on credits bought through Cloudflare, opt-in',
      arithmetic: `5% x ${usd(S)} x 12, if all spend is bought as credits`, annual: 12 * S * RATES.cloudflareUnifiedFee.value, ...sourced(RATES.cloudflareUnifiedFee),
    }),
    fee({ id: 'requesty', name: 'Requesty', mechanism: 'Flat 5% of model spend', arithmetic: `5% x ${usd(S)} x 12`, annual: 12 * S * RATES.requestyFee.value, ...sourced(RATES.requestyFee) }),
    fee(small
      ? {
          id: 'truefoundry', name: 'TrueFoundry Pro (SaaS)', mechanism: '$25 per user per month + $20 per started 100k requests over the allowance',
          arithmetic: `(${users} x $25 + ${blocks} x $20) x 12`,
          annual: 12 * (users * RATES.truefoundrySeatMonthly.value + blocks * RATES.truefoundryBlockPrice.value), ...sourced(RATES.truefoundrySeatMonthly),
        }
      : { id: 'truefoundry', name: 'TrueFoundry', mechanism: 'Enterprise quote at this scale', arithmetic: 'Not published', annual: null, ...sourced(RATES.truefoundrySeatMonthly) }),
    fee(small
      ? {
          id: 'kong', name: 'Kong Konnect Plus (hybrid)', mechanism: '$200 hybrid control plane + $100 per model + $200 per 1M requests over 1M',
          arithmetic: `($200 + ${M} x $100 + ${+Math.max(0, R - 1).toFixed(2)} x $200) x 12`,
          annual: 12 * (RATES.kongHybridControlPlane.value + RATES.kongPerModel.value * M + RATES.kongPerMillion.value * Math.max(0, R - 1)), ...sourced(RATES.kongHybridControlPlane),
        }
      : { id: 'kong', name: 'Kong Konnect', mechanism: 'Enterprise quote at this scale', arithmetic: 'Not published', annual: null, ...sourced(RATES.kongHybridControlPlane) }),
  ];

  return { o2router: { plan, software, ops, total, replicas, assumptions }, governed, fees };
}

// O2 Router's own annual cost drawn to scale: the software fee and, when counted, your infra and ops.
// Both states share one scale so the ops toggle never rescales the figure. No other gateway is drawn.
export const TRACK_UNITS = 560;
export const MIN_BAR_UNITS = 2;

export function barUnits(value: number, max: number): number {
  if (!(value > 0) || !(max > 0)) return 0;
  return (Math.min(value, max) / max) * TRACK_UNITS;
}

export function drawnBarUnits(value: number, max: number): number | null {
  const units = barUnits(value, max);
  return units < MIN_BAR_UNITS ? null : Math.round(units * 10) / 10;
}

export interface CostBar {
  id: 'software' | 'ops';
  name: string;
  units: number | null;
  value: string;
}

export interface CostChart {
  bars: CostBar[];
  noteFee: string;
  noteOps: string;
  inputs: Omit<TcoInputs, 'includeOps'>;
}

export function costChart(inputs: Omit<TcoInputs, 'includeOps'>): CostChart {
  const { o2router } = computeTco({ ...inputs, includeOps: true });
  const max = o2router.total;
  return {
    bars: [
      { id: 'software', name: 'O2 Router software fee', units: drawnBarUnits(o2router.software, max), value: usd(o2router.software) },
      { id: 'ops', name: 'Your infra and ops (illustrative)', units: drawnBarUnits(o2router.ops, max), value: usd(o2router.ops) },
    ],
    noteFee: `O2 Router ${o2router.plan}: ${usd(o2router.software)}/yr software fee, no per-token gateway fee.`,
    noteOps: `O2 Router ${o2router.plan}: ${usd(o2router.software)}/yr software fee plus ${usd(o2router.ops)}/yr illustrative infra and ops, ${usd(o2router.total)}/yr in all.`,
    inputs,
  };
}

export function workloadCaption(i: Omit<TcoInputs, 'includeOps' | 'openrouter'>): string {
  const replicas = i.clusters * i.replicasPerCluster;
  const shape = i.clusters > 1
    ? `${i.clusters} production clusters of ${i.replicasPerCluster} replicas`
    : `${replicas} production replica${replicas > 1 ? 's' : ''}`;
  return `${shape}, ${usd(i.spend)}/mo model spend, ${i.requestsM}M requests/mo, ${i.models} models, ${i.users} users`;
}

// Peer comparison for /compare/. Every peer statement is the vendor's own published wording on the
// date checked, not an independent test.

export interface Link {
  label: string;
  url: string;
}

export const UPSTREAM = {
  name: 'Bifrost OSS',
  license: 'Apache-2.0',
  releases: 'https://github.com/maximhq/bifrost/releases',
} as const;

const O2ROUTER_PRICE = `${usd(O2ROUTER_TIERS.node.annual)} software fee for one production node, then ${usd(O2ROUTER_TIERS.starter.annual)} to ${usd(O2ROUTER_TIERS.enterprise.annual)} per production cluster per year.`;

export interface Decision {
  need: string;
  pick: string;
  href: string;
  note: string;
}

export const DECISIONS: Decision[] = [
  { need: 'A gateway inside your own network with sign-in, roles, masking and shared limits, one build, a $0 single-node tier and no per-token fee', pick: 'O2 Router', href: '#weaker', note: 'You operate it. Read the tradeoffs before you decide.' },
  { need: 'Provider compatibility, keys, budgets and routing, with public downloads and the newest engine release', pick: 'Bifrost OSS', href: '#vs-bifrost', note: 'It is the engine O2 Router embeds.' },
  { need: 'Directory sync, a guardrail vendor catalog, vault-backed secrets, or support from the engine maker', pick: 'Bifrost Enterprise', href: '#vs-bifrost', note: 'By quote. O2 Router does not include it.' },
  { need: 'Sign-in for a small team, a long-tail provider, or Python hooks', pick: 'LiteLLM', href: '#vs-litellm', note: 'SSO is free for up to five users.' },
  { need: 'Nothing to operate, one bill, or price-based model routing', pick: 'OpenRouter', href: '#vs-openrouter', note: 'Hosted only. Published BYOK allowances are based on list-price inference.' },
  { need: 'An edge or platform gateway with no private network requirement', pick: 'Vercel or Cloudflare', href: '#hosted-terms', note: 'Hosted only. Add-ons, logs and fallback are billed separately.' },
  { need: 'A gateway inside an API platform or security suite you already buy', pick: 'Kong or Portkey / Prisma AIRS', href: '#vs-kong', note: 'Procurement and policy stay in one place.' },
  { need: 'GPU hosting, fine-tuning or provisioned throughput', pick: 'Together AI', href: '#vs-together', note: 'An inference cloud. O2 Router can sit in front of it.' },
];

export interface PeerRow {
  label: string;
  o2router: string;
  peer: string;
}

export interface Peer {
  id: string;
  name: string;
  title: string;
  summary: string;
  rows: PeerRow[];
  pickPeer: string[];
  pickO2Router: string[];
  caveat: string;
  sources: Link[];
  checked: string;
}

export const PEERS: Peer[] = [
  {
    id: 'vs-bifrost',
    name: 'Bifrost',
    title: 'O2 Router and Bifrost, the engine it embeds',
    summary:
      'O2 Router embeds unforked Bifrost OSS and adds controls around it. Bifrost Enterprise is a separate commercial product from the engine maker; O2 Router does not include or enable it.',
    rows: [
      { label: 'Engine version', o2router: 'Pinned to the commit in dashboard/web/upstream.json.', peer: 'Public, versioned downloads.' },
      { label: 'Terms and access', o2router: `${O2ROUTER_ROW.license}. See LICENSE in the repository.`, peer: 'OSS has a public license and public downloads. Enterprise license text is unpublished.' },
      { label: 'Sign-in, roles, audit', o2router: 'Dashboard sign-in over OIDC, four roles plus custom roles, and an admin change log on every tier.', peer: 'Not in OSS. Enterprise adds SAML and OIDC sign-in with directory sync, custom roles and audit logs.' },
      { label: 'Guardrails', o2router: 'PII masking with restore, secret scanning and injection checks. No vendor catalog.', peer: 'Not in OSS. Enterprise includes guardrails with third-party integrations.' },
      { label: 'More than one replica', o2router: 'Opt-in cluster mode on Postgres and Valkey that you run. Paid from two production replicas.', peer: 'Clustering is Enterprise only.' },
      { label: 'Secrets', o2router: 'Environment references; rotating one needs a restart.', peer: 'Vault support is Enterprise only.' },
      { label: 'Price', o2router: O2ROUTER_PRICE, peer: 'OSS $0. Enterprise by custom quote, with a 14-day trial.' },
    ],
    pickPeer: [
      'Plain Bifrost OSS, if provider compatibility, virtual keys, budgets and routing are all you need. It has a public license, public downloads and the newest release.',
      'Bifrost Enterprise, if you need directory sync, signed audit archives, a guardrail vendor catalog, vault-backed secrets, or support from the engine maker.',
      'Either, if you need an engine built only from released, versioned upstream code.',
    ],
    pickO2Router: [
      'You want sign-in, roles, an admin change log, PII masking and shared limits around the OSS engine at a published price.',
      'You want to declare your replica ceiling without running a license server.',
    ],
    caveat: 'Bifrost edition lines are the vendor pricing table. O2 Router has not tested Bifrost Enterprise.',
    sources: [
      { label: 'Bifrost pricing and editions', url: 'https://www.getmaxim.ai/bifrost/pricing.md' },
      { label: 'Bifrost Enterprise docs', url: 'https://docs.getbifrost.ai/enterprise/overview' },
      { label: 'Enterprise audit archives', url: 'https://docs.getbifrost.ai/enterprise/audit-logs' },
      { label: 'Bifrost releases', url: UPSTREAM.releases },
    ],
    checked: RECHECKED,
  },
  {
    id: 'vs-litellm',
    name: 'LiteLLM',
    title: 'O2 Router and LiteLLM',
    summary:
      'LiteLLM offers a self-hosted proxy and a Python SDK with a broad provider catalog. Its Enterprise edition uses a license key on the same image.',
    rows: [
      { label: 'Providers', o2router: 'The providers of the pinned engine plus custom OpenAI-compatible endpoints.', peer: '140+ providers and 1,800+ models, by the vendor count.' },
      { label: 'Dashboard sign-in', o2router: 'OIDC sign-in with roles on every tier and no user cap. No SAML or SCIM.', peer: 'SSO is free for up to five users. Beyond that an Enterprise license is required, which also adds SCIM.' },
      { label: 'Audit and admin roles', o2router: 'Admin change log and custom roles on every tier.', peer: 'Audit logs and org and team admins are on the Enterprise list.' },
      { label: 'Budgets', o2router: 'Stop after settled spend reaches the limit. Concurrent requests can overshoot.', peer: 'Can reserve estimated spend before sending a priced request, then reconcile the actual cost. Routes without a usable estimate can fall back to recorded spend.' },
      { label: 'Routing', o2router: 'Ordered fallbacks, presets, latency cutoffs and circuit breakers. No price-based or automatic routing.', peer: 'Load balancing, lowest-cost routing and automatic routing.' },
      { label: 'Services to run', o2router: 'None beyond the gateway on one node. Postgres and Valkey for more than one replica.', peer: 'Your own Postgres and Redis at scale.' },
      { label: 'Price', o2router: O2ROUTER_PRICE, peer: 'OSS $0. Enterprise by usage-based quote with a 30-day trial, direct or through AWS and Azure Marketplace.' },
    ],
    pickPeer: [
      'Your team is five people or fewer and wants SSO at no cost.',
      'You need a long-tail provider, Python callbacks, or lowest-cost and automatic routing.',
      'You want the publicly licensed core, or estimated budget reservation before a priced call.',
    ],
    pickO2Router: [
      'More than five people need dashboard sign-in, roles and an admin change log, and you want a published price for that.',
      'You want PII masking with restore and an SSRF-guarded MCP relay in the same process.',
      'You prefer one Go process with no external services on a single node.',
    ],
    caveat: 'Which LiteLLM features need a license changes over time. Confirm the current list with the vendor before you decide on it.',
    sources: [
      { label: 'LiteLLM plans', url: 'https://www.litellm.ai/' },
      { label: 'LiteLLM Enterprise docs', url: 'https://docs.litellm.ai/docs/enterprise' },
      { label: 'LiteLLM budget reservation', url: 'https://docs.litellm.ai/docs/proxy/users' },
      { label: 'LiteLLM license file', url: 'https://github.com/BerriAI/litellm/blob/main/LICENSE' },
    ],
    checked: RECHECKED,
  },
  {
    id: 'vs-openrouter',
    name: 'OpenRouter',
    title: 'O2 Router and OpenRouter',
    summary:
      'OpenRouter is a hosted router: one API and one bill across providers, with nothing to operate. O2 Router is software you run yourself. They solve different problems.',
    rows: [
      { label: 'Where it runs', o2router: 'In your VPC, data center or air-gapped network.', peer: 'Hosted only.' },
      { label: 'Where prompts go', o2router: 'Through your gateway, then to the providers you configure. Those providers still decide how prompts are handled.', peer: 'Through OpenRouter, then to providers. Zero data retention routing is available on every plan.' },
      { label: 'Who operates it', o2router: 'You: uptime, upgrades, keys and scaling.', peer: 'OpenRouter. Contractual SLAs on Enterprise.' },
      { label: 'Catalog and routing', o2router: 'Engine providers; ordered fallbacks, presets and latency cutoffs. No price-based or automatic routing.', peer: '700+ models, with price-based and automatic routing.' },
      { label: 'Billing unit', o2router: 'Per production cluster per year. No share of model spend.', peer: 'Credits: a 5.5% (Standard) or 8% (Business) fee on credit purchases. BYOK: no fee on the first $25,000 of list-price inference a month, then 5%. Enterprise by contract.' },
      { label: 'Identity', o2router: 'OIDC dashboard sign-in and roles on every tier. No SAML or SCIM.', peer: 'SSO (SAML) and SCIM on Enterprise.' },
      { label: 'Billing for inference', o2router: 'You pay each provider directly.', peer: 'One bill, or your own provider accounts with BYOK.' },
    ],
    pickPeer: [
      'Your BYOK volume is under $25,000 of list-price inference a month. The fee is $0 and there is nothing to run.',
      'You want one bill across providers, a model marketplace, or price-based routing.',
      'Your prompts may pass through a hosted router and you would rather not operate a gateway.',
    ],
    pickO2Router: [
      'The gateway has to run inside your own network or an air-gapped one.',
      'You want masking and limits applied before a request leaves your network.',
      'At your volume a percentage fee is larger than a flat cluster fee plus what it costs you to operate O2 Router. Check with your own numbers.',
    ],
    caveat: 'OpenRouter Enterprise fees, BYOK allowances and SLA terms are set by contract and are not published.',
    sources: [
      { label: 'OpenRouter pricing', url: 'https://openrouter.ai/pricing' },
      { label: 'OpenRouter BYOK docs', url: 'https://openrouter.ai/docs/guides/overview/auth/byok' },
    ],
    checked: RECHECKED,
  },
];

export interface EditionRow {
  label: string;
  // Order: O2 Router, Bifrost OSS, Bifrost Enterprise, LiteLLM OSS, LiteLLM Enterprise.
  cells: [string, string, string, string, string];
  // Third-party license labels render in their own marked element (D-43).
  thirdPartyLicense?: boolean;
}

export const EDITION_COLUMNS = [
  { slug: 'o2router', name: 'O2 Router' },
  { slug: 'bifrost-oss', name: 'Bifrost OSS' },
  { slug: 'bifrost-enterprise', name: 'Bifrost Enterprise' },
  { slug: 'litellm-oss', name: 'LiteLLM OSS' },
  { slug: 'litellm-enterprise', name: 'LiteLLM Enterprise' },
] as const;

export const EDITIONS: EditionRow[] = [
  { label: 'License', thirdPartyLicense: true, cells: [O2ROUTER_ROW.license, UPSTREAM.license, 'Commercial, text unpublished', 'MIT outside litellm/enterprise/', 'Commercial license key'] },
  { label: 'Software price', cells: ['$0 for one production node; $990 to $9,990 per production cluster per year', '$0', 'Custom quote, 14-day trial', '$0', 'Usage-based quote, 30-day trial'] },
  { label: 'Dashboard sign-in', cells: ['OIDC, Cloudflare Access or trusted proxy headers', 'Not included', 'SAML and OIDC with directory sync', 'SSO for up to five users', 'SSO and SCIM'] },
  { label: 'Roles and audit', cells: ['Four roles plus custom roles; admin change log', 'Not included', 'Custom roles; audit logs', 'On the Enterprise list', 'Org and team admins; audit logs'] },
  { label: 'Guardrails', cells: ['PII masking, secret and injection checks', 'Not included', 'Included, with vendor integrations', 'Included', 'See the vendor list'] },
  { label: 'Budgets', cells: ['Stop after settled spend reaches the limit', 'Budget management included', 'Included', 'Budgets included', 'Included'] },
  { label: 'More than one replica', cells: ['Cluster mode on stores you run; paid tier', 'Clustering not included', 'Clustering included', 'On your Postgres and Redis', 'Adds multi-region'] },
  { label: 'Secret stores', cells: ['Environment references only', 'Not included', 'Vault support', 'On the Enterprise list', 'Secret managers'] },
];

export const EDITION_SOURCES: Link[] = [
  { label: 'Bifrost pricing and editions', url: 'https://www.getmaxim.ai/bifrost/pricing.md' },
  { label: 'LiteLLM plans', url: 'https://www.litellm.ai/' },
  { label: 'LiteLLM Enterprise docs', url: 'https://docs.litellm.ai/docs/enterprise' },
];

export interface BillingUnit {
  id: string;
  name: string;
  unit: string;
  published: string;
  notPublished: string;
  source?: string;
  checked?: string;
  o2router?: boolean;
  // Names the embedded engine, so it stays off pages bound by D-03.
  engine?: boolean;
  // Runs in the vendor cloud: a different deployment, never a private plane.
  hosted?: boolean;
}

export const BILLING_UNITS: BillingUnit[] = [
  {
    id: 'o2router', o2router: true, name: 'O2 Router', unit: 'Production cluster, by replica ceiling, per year',
    published: `${usd(O2ROUTER_TIERS.node.annual)} for one node; ${usd(O2ROUTER_TIERS.starter.annual)}, ${usd(O2ROUTER_TIERS.scale.annual)} or ${usd(O2ROUTER_TIERS.enterprise.annual)} per cluster; ${usd(O2ROUTER_TIERS.enterprise.extraClusterAnnual)} per extra Enterprise cluster`,
    notPublished: 'Your compute, the database and cache for more than one replica, load balancer, backups, on-call, and your provider bills.',
  },
  {
    id: 'bifrost-oss', engine: true, name: 'Bifrost OSS', unit: 'No software fee', published: '$0',
    notPublished: 'Your compute and operations. No vendor price for the controls its Enterprise edition holds.',
    source: 'https://www.getmaxim.ai/bifrost/pricing.md', checked: RECHECKED,
  },
  {
    id: 'bifrost-enterprise', engine: true, name: 'Bifrost Enterprise', unit: 'Custom agreement', published: 'None; 14-day trial',
    notPublished: 'The price and what it scales with.',
    source: 'https://www.getmaxim.ai/bifrost/pricing.md', checked: RECHECKED,
  },
  {
    id: 'litellm-oss', name: 'LiteLLM OSS', unit: 'No software fee', published: '$0',
    notPublished: 'Your compute, Postgres, Redis and operations.',
    source: 'https://www.litellm.ai/', checked: RECHECKED,
  },
  {
    id: 'litellm-enterprise', name: 'LiteLLM Enterprise', unit: 'Usage-based agreement', published: 'None; 30-day trial',
    notPublished: 'The rate, and your compute, Postgres, Redis and operations.',
    source: 'https://docs.litellm.ai/docs/enterprise', checked: RECHECKED,
  },
  {
    id: 'openrouter-credits', hosted: true, name: 'OpenRouter credits', unit: 'Percent of each credit purchase',
    published: '5.5% Standard, 8% Business; inference at provider list price',
    notPublished: 'Enterprise fee discounts and commitments.',
    source: 'https://openrouter.ai/pricing', checked: RECHECKED,
  },
  {
    id: 'openrouter-byok', hosted: true, name: 'OpenRouter BYOK', unit: 'Percent of list-price inference above a monthly allowance',
    published: '$0 on the first $25,000 a month, then 5% (Standard and Business)',
    notPublished: 'Enterprise allowances, which are custom.',
    source: 'https://openrouter.ai/docs/guides/overview/auth/byok', checked: RECHECKED,
  },
  {
    id: 'vercel', hosted: true, name: 'Vercel AI Gateway', unit: 'Per 1,000 requests, for add-ons only',
    published: 'No base token markup. BYOK with fallback off: $0.20 per 1,000 requests. Team-wide allowlist or zero data retention: $0.10 per 1,000 requests each. Optional regional endpoints: 5% of inference cost.',
    notPublished: 'Purchased credits that BYOK needs, fallback requests billed at list price, payment processing, Enterprise rates.',
    source: 'https://vercel.com/docs/ai-gateway/pricing', checked: RECHECKED,
  },
  {
    id: 'cloudflare', hosted: true, name: 'Cloudflare AI Gateway', unit: 'Logs, guardrails, DLP plan and opt-in credits',
    published: 'Core analytics, caching, rate limiting and limited DLP are not charged. Opt-in Unified Billing: 5% on credits.',
    notPublished: 'Workers Logs and Logpush at their own rates, guardrail inference, and expanded DLP plans.',
    source: 'https://developers.cloudflare.com/ai-gateway/reference/pricing/', checked: RECHECKED,
  },
];

export interface HostedTerms {
  name: string;
  source: string;
  checked: string;
  terms: string[];
}

// Read from each vendor's pricing page. These describe billing, not missing controls.
export const HOSTED_TERMS: HostedTerms[] = [
  {
    name: 'Vercel AI Gateway', source: 'https://vercel.com/docs/ai-gateway/pricing', checked: RECHECKED,
    terms: [
      'No base token markup: inference is billed at provider list price from credits you buy, and BYOK still needs a positive credit balance.',
      'BYOK with fallback to Vercel keys on: no BYOK fee, but requests that fall back are billed from credits.',
      'BYOK with fallback off: $0.20 per 1,000 requests.',
      'Team-wide model allowlists or zero data retention: $0.10 per 1,000 requests for each control applied.',
      'Regional endpoints are optional and add 5% of inference cost.',
    ],
  },
  {
    name: 'Cloudflare AI Gateway', source: 'https://developers.cloudflare.com/ai-gateway/reference/pricing/', checked: RECHECKED,
    terms: [
      'Core analytics, caching, rate limiting and limited DLP are not charged.',
      'Persisted logs follow Workers Logs pricing, and exports follow Logpush pricing.',
      'Guardrails run inference that is billed, and expanded DLP needs a separate plan.',
      'Unified Billing is opt-in and adds a 5% fee on credits bought through Cloudflare.',
    ],
  },
];
