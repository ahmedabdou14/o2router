import { spawn } from "node:child_process";
import { once } from "node:events";
import { LLMock } from "@copilotkit/aimock";
import { agentFixtures } from "../mock-upstream/agent-fixtures.mjs";

const client = process.argv[2];
if (process.argv.length > 3 || (client && !["claude", "codex", "opencode"].includes(client))) {
  throw Error("Usage: npm test -- [claude|codex|opencode]");
}
const backend = process.env.AGENT_ENGINE_URL?.replace(/\/+$/, "");
if (backend) {
  if (!process.env.AGENT_MODEL) throw Error("Set AGENT_MODEL to the engine's served model ID");
  const res = await fetch(`${backend}/v1/models`, { signal: AbortSignal.timeout(10000) });
  if (!res.ok || !(await res.json()).data?.some(m => m.id === process.env.AGENT_MODEL)) {
    throw Error("AGENT_MODEL was not listed by the selected engine");
  }
}
const mock = backend ? undefined : agentFixtures(new LLMock({ host: "127.0.0.1", port: 0 }));
await mock?.start();

try {
  const filter = client ? ["-run", `^TestClients$/${client}$`] : [];
  const child = spawn("go", ["test", "-tags=agentsmoke", "-count=1", "-v", "-timeout=3h", ...filter, "."], {
    stdio: "inherit",
    env: { ...process.env, AGENT_NODE: process.execPath, AGENT_ENGINE_URL: backend || mock.url, AGENT_MODEL: process.env.AGENT_MODEL || "gpt-4o-mini" },
  });
  const [code] = await once(child, "exit");
  process.exitCode = code ?? 1;
} finally {
  await mock?.stop();
}
