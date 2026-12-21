import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { expect, test } from "@playwright/test";

const dashboard = new URL("http://127.0.0.1:18082");

// Each page with the heading that proves it rendered.
const upstreamPages = [
	["/workspace/dashboard", "Dashboard"],
	["/workspace/logs", "LLM Logs"],
	["/workspace/providers", "Model Providers"],
	["/workspace/governance/virtual-keys", "Virtual Keys"],
	["/workspace/config/client-settings", "Client Settings"],
	["/workspace/mcp-registry", "MCP Server Catalog"],
	["/workspace/plugins", "Plugins"],
];
const o2routerPages = [
	["/workspace/guardrails", "PII & Guardrails"],
	["/workspace/circuit-breaker", "Smart Routing & Circuit Breaker"],
	["/workspace/audit-logs", "Admin Audit Logs"],
];

const aceSource = readFileSync(createRequire(import.meta.url).resolve("accessibility-checker-engine/ace.js"), "utf8");

let page;
let outside = [];
let violations = [];
let apiOK = 0;

test.describe.configure({ mode: "serial" });

test.beforeAll(async ({ browser }) => {
	const context = await browser.newContext({ baseURL: dashboard.origin });
	const track = (url) => {
		const u = new URL(url);
		if (u.host !== dashboard.host && u.protocol !== "data:" && u.protocol !== "blob:") outside.push(url);
	};
	context.on("request", (r) => track(r.url()));
	context.on("response", (r) => {
		if (r.ok() && new URL(r.url()).pathname.startsWith("/api/")) apiOK++;
	});
	page = await context.newPage();
	page.on("websocket", (ws) => track(ws.url()));
	page.on("console", (m) => {
		if (m.type() === "error" && m.text().includes("Content Security Policy")) violations.push(m.text());
	});
	await page.exposeFunction("reportViolation", (v) => violations.push(v));
	await page.addInitScript(() => {
		document.addEventListener("securitypolicyviolation", (e) =>
			window.reportViolation({ directive: e.violatedDirective, blocked: e.blockedURI, source: e.sourceFile }),
		);
	});
});

test.beforeEach(() => {
	outside = [];
	violations = [];
	apiOK = 0;
});

async function visit(path, heading) {
	const response = await page.goto(path);
	expect(response.headers()["content-security-policy"]).toContain("connect-src 'self'");
	await expect(page.getByRole("heading", { name: heading, exact: true })).toBeVisible();
	// Deferred calls, such as a release check or a news feed, get time to fire.
	await page.waitForTimeout(1500);
	expect(outside, "requests that left the box").toEqual([]);
	expect(violations, "CSP violations").toEqual([]);
	expect(apiOK, "successful /api calls through the dashboard proxy").toBeGreaterThan(0);
}

test("/login", async () => {
	await visit("/login", "Welcome back");
	await page.locator("#username").fill("admin");
	await page.locator("#password").fill(process.env.O2ROUTER_ADMIN_PASSWORD);
	await page.locator("form button[type=submit]").click();
	await page.waitForURL((u) => u.pathname.startsWith("/workspace"));
});

for (const [path, heading] of upstreamPages) {
	test(path, () => visit(path, heading));
}

// The upstream pages are Bifrost's, which O2 Router does not fork, so only O2 Router's own views
// are held to WCAG 2.2 AA.
for (const [path, heading] of o2routerPages) {
	test(path, async () => {
		await visit(path, heading);
		await page.evaluate(aceSource);
		const failures = await page.evaluate(async () => {
			const report = await new window.ace.Checker().check(document.querySelector("main"), ["WCAG_2_2"]);
			return report.results
				.filter((r) => r.value[0] === "VIOLATION" && r.value[1] === "FAIL")
				.map((r) => `${r.ruleId} at ${r.path.dom}: ${r.message}`);
		});
		expect(failures, "WCAG 2.2 violations").toEqual([]);
	});
}
