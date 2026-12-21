# O2 Router API workbench

The collection checks model listing, Chat Completions, and JSON and streaming text completions. It sends fixed prompts and no credentials. Open this directory in Bruno, or run the same assertions with the CLI.

Start the minimal profile from the repository root:

```sh
APP_HOST=127.0.0.1 profiles/run.sh minimal
```

In another terminal:

```sh
cd dev/bruno
npx --yes --package=@usebruno/cli@4.4.0 bru run --env dev --sandbox=safe
npx --yes --package=@usebruno/cli@4.4.0 bru run --env mock --sandbox=safe
```

`dev` sends requests through O2 Router. `mock` sends the same requests directly to `mock-upstream`. To check a local vLLM engine, use `--env vllm --env-var model=<served-model-name>` and override `baseUrl` if it is not listening on port 8000. The whole collection needs a model that supports both Chat Completions and text completions. The mock supports string prompts and echoes any suffix so tests can check fill-in-the-middle passthrough. Its text and token counts are fixtures, not model results.
