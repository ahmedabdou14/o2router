import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { defineConfig } from "@playwright/test";

const here = import.meta.dirname;
const bin = process.env.E2E_BIN ?? "/usr/local/bin";
process.env.O2ROUTER_ADMIN_PASSWORD ??= "e2e-admin-password";

// Workers load this file too; they inherit the data directory through the environment.
if (!process.env.E2E_DATA) {
	const dir = fs.mkdtempSync(path.join(os.tmpdir(), "o2router-e2e-"));
	const config = fs
		.readFileSync(path.join(here, "config.json"), "utf8")
		.replaceAll("__APP_DIR__", dir)
		.replaceAll("__MOCK_PORT__", "18090");
	fs.writeFileSync(path.join(dir, "config.json"), config);
	fs.writeFileSync(path.join(dir, "pricing.json"), "{}");
	process.env.E2E_DATA = dir;
}
const data = process.env.E2E_DATA;

export default defineConfig({
	testDir: here,
	forbidOnly: true,
	reporter: "list",
	// CI runners can be slow to boot the dashboard bundle.
	expect: { timeout: 15_000 },
	use: { baseURL: "http://127.0.0.1:18082" },
	webServer: [
		{
			command: `${bin}/mock-upstream -addr 127.0.0.1:18090`,
			url: "http://127.0.0.1:18090/health",
		},
		{
			command: `${bin}/o2router -app-dir ${data} -o2router-config ${here}/o2router.yaml -host 127.0.0.1 -port 18080 -log-level warn`,
			url: "http://127.0.0.1:18080/livez",
			stderr: "pipe",
		},
		{
			command: `${bin}/o2router-ui -config ${here}/o2router-ui.yaml -listen 127.0.0.1:18082 -log-level warn`,
			url: "http://127.0.0.1:18082/livez",
			stderr: "pipe",
		},
		{
			command: `${bin}/o2router-ui -config ${here}/viewer-ui.yaml -listen 127.0.0.1:18083 -log-level warn`,
			url: "http://127.0.0.1:18083/livez",
			stderr: "pipe",
		},
	],
});
