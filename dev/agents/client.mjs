import { fileURLToPath } from "node:url";

const [client, gateway, model, prompt] = process.argv.slice(2);
const bin = fileURLToPath(new URL(`node_modules/.bin/${client}`, import.meta.url));
const env = { ...process.env, O2ROUTER_API_KEY: "local-smoke-fixture" };
let args;
switch (client) {
  case "claude":
    Object.assign(env, {
      ANTHROPIC_BASE_URL: `${gateway}/anthropic`, ANTHROPIC_API_KEY: env.O2ROUTER_API_KEY,
      CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC: "1",
      CLAUDE_CODE_MAX_OUTPUT_TOKENS: "1024",
    });
    args = ["-p", "--bare", "--model", model, "--tools", "Read", "--allowedTools", "Read", "--", prompt];
    break;
  case "codex":
    args = ["exec", "--ephemeral", "--skip-git-repo-check", "--sandbox", "read-only", "-m", model,
      "-c", 'model_provider="o2router"', "-c", 'model_providers.o2router.name="O2 Router"',
      "-c", `model_providers.o2router.base_url="${gateway}/v1"`, "-c", 'model_providers.o2router.env_key="O2ROUTER_API_KEY"',
      "-c", 'model_providers.o2router.wire_api="responses"', "-c", 'web_search="disabled"',
      "-c", "analytics.enabled=false", "-c", "feedback.enabled=false", "-c", "features.plugins=false",
      "-c", "check_for_update_on_startup=false", "--", prompt];
    break;
  case "opencode":
    Object.assign(env, {
      OPENCODE_DISABLE_MODELS_FETCH: "1", OPENCODE_DISABLE_PROJECT_CONFIG: "1",
      OPENCODE_CONFIG_CONTENT: JSON.stringify({
        autoupdate: false, enabled_providers: ["o2router"], model: `o2router/${model}`,
        permission: { "*": "deny", read: "allow" },
        provider: { o2router: { npm: "@ai-sdk/openai-compatible", name: "O2 Router",
          options: { baseURL: `${gateway}/v1`, apiKey: "{env:O2ROUTER_API_KEY}" },
          models: { [model]: { name: model, limit: { context: 32768, output: 1024 } } } } },
      }),
    });
    args = ["run", "--format", "json", "--title", "o2router-smoke", "--", prompt];
    break;
  default: throw Error(`Unknown client: ${client}`);
}
process.execve(bin, [bin, ...args], env);
