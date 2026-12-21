# Running conformance

The tests in this directory boot O2 Router with a loopback provider. They check what goes over the provider connection, what the client receives and, where applicable, what the plugins settle. Run `go test -race -count=1 ./testkit/conformance`.

## Standalone SDK runner

The [target suite](../../dev/mock-upstream/conformance_test.go) needs only HTTP access. With no flags it starts the same handler as the `mock-upstream` binary on a random loopback port and exercises every supported case. It imports neither the gateway nor a database driver.

```sh
go test -buildvcs=true -race -count=1 -v ./dev/mock-upstream
```

For a deployed gateway, set `O2ROUTER_CONFORMANCE_KEY` to a key granted the models under test. Specify each model by the ID the target advertises on `/v1/models`. Omit a model flag for an unsupported capability: the report records a skip. A failed call for a selected model fails the run. `-target-url` is the API root, without a trailing `/v1`.

```sh
mkdir -p .tmp
go test -buildvcs=true -count=1 -json -run '^TestSDKConformance$' ./dev/mock-upstream -args \
  -target-url="$GATEWAY_URL" -engine=vllm \
  -chat-model="$CHAT_MODEL" -text-model="$TEXT_MODEL" -responses-model="$RESPONSES_MODEL" \
  -messages-model="$MESSAGES_MODEL" \
  -embedding-model="$EMBEDDING_MODEL" -rerank-model="$RERANK_MODEL" > .tmp/vllm.jsonl
```

Run once per deployment or engine. For a native vLLM or SGLang server with Anthropic routes at `/v1/messages`, pass `-anthropic-path=`. A gateway uses `/anthropic/v1/messages` by default. A serving engine may host only one model role: select only that role. For a text model that supports fill-in-the-middle, add `-fim-suffix=' and then stopped.'`.

`-max-output-tokens` sets the reply budget for Chat, Responses and Messages, including reasoning tokens. The default is 512. Set a larger value for a model that needs more room to produce a visible reply, within its context limit. A reasoning-only, truncated or unmetered reply fails; it is not retried or recorded as a skip. The legacy text-completion probe uses a separate 32-token cap.

The Go SDKs check typed replies. For Chat and text completions, a separate short streamed request also checks the terminal `[DONE]` on the wire. Rerank has no typed OpenAI or Anthropic method, so the suite uses the OpenAI client's generic POST. `go test -json` distinguishes executed, failed and skipped cases. The logged revision identifies the **runner**, not the deployment: keep the deployed gateway revision, engine image digest and model revision with any live report. A mock pass is not live-engine or installation evidence.

To run without the Go toolchain on the target machine, build `CGO_ENABLED=0 go test -buildvcs=true -c -o .tmp/sdk-conformance ./dev/mock-upstream` for its OS and architecture. Invoke the binary with `-test.v -test.run='^TestSDKConformance$'` and the same target flags. Supply `-revision` when building without VCS metadata.

## Real database lanes

Run these **one at a time** to keep peak resource use bounded:

```sh
docker buildx bake valkey-test
docker buildx bake api-postgres-test
```

The [gateway test stages](../../cmd/o2router/Dockerfile) run `-race` against real Valkey (standalone and three shards) and real Postgres on loopback. Valkey exercises the limits Lua scripts, the routing breaker store and two governed replicas competing for one team's RPM, TPM and in-flight capacity. Postgres cuts both replicas' `LISTEN` connections, revokes a key and checks that inserted keys propagate before the long poll interval. A plain `go test` without the server environment variables skips the live tests.

These are offline BuildKit stages using pinned database images. They do not use `testcontainers-go`, nested Docker or Ryuk, keeping the real-database lanes self-contained and decoupled from the standalone conformance runner.
