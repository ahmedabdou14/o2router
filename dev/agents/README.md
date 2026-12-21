# Coding client smoke

Run `task dev:agents` on macOS or Linux with Node 24.10 or later, npm and the
repository's Go toolchain. This installs the pinned Claude Code, Codex and
OpenCode CLIs locally. There is no sign-in, existing gateway or Compose stack
to configure. To run just one client, use `task dev:agents -- codex`.

Each case starts a real O2 Router listener on loopback with the usage plugin and
a fresh sink. Clients run with temporary homes and workspaces, without the
caller's credentials. A read-only tool must retrieve a random marker absent
from the prompt, return it in the answer and settle exactly two successful
stream requests. A separate case sends SIGINT after the first model output
and requires a prompt exit and exactly one `partial` settlement before the
gateway stops. These are client compatibility checks, not container egress
or deployment checks.

The default mock engine uses [AIMock](https://github.com/CopilotKit/aimock)
and [agent fixtures](../mock-upstream/agent-fixtures.mjs) for tool calls,
follow-ups and paced streams. The regular Go mock stays the small echo server
used by the [Bruno collection](../bruno/README.md).

For a real local engine, specify its root URL (without `/v1`) and its exact
served model ID. For example, with a tool-capable vLLM model already loaded:

```sh
AGENT_ENGINE_URL=http://127.0.0.1:8000 AGENT_MODEL=qwen3-0.6b task dev:agents
```

O2 Router sends the engine OpenAI-compatible requests. Enable tool parsing,
streamed usage, and enough context for the clients' tool schemas. On a
memory-limited CPU engine, `--max-num-seqs 1 --max-num-batched-tokens 512`
bounds prefill memory without shrinking the context window. Responses
support is required for Codex and the
gateway's Messages translation. An extra model turn, a refused read or a
stream that finishes before interruption fails the check; a model supporting
chat alone is not evidence that a coding client works.
