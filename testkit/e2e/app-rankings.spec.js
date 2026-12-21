import { expect, test } from "@playwright/test";

const viewer = "http://127.0.0.1:18083";
const admin = "http://127.0.0.1:18081";
const mappings = "/api/logs/user-agent-mappings";
const logo = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+ip1sAAAAASUVORK5CYII=";

test("App Rankings shows an uploaded logo to a report viewer", async ({ request, page }) => {
	await expect(await request.post(`${admin}/api/session/login`, {
		data: { username: "admin", password: process.env.O2ROUTER_ADMIN_PASSWORD },
	})).toBeOK();
	const app = "Example Reporter";
	const agent = "o2router-e2e-reporter";
	const mapping = { app, pattern: agent, match_type: "exact", is_active: true, logo, logo_mime: "image/png" };
	const created = await request.post(admin + mappings, { data: mapping });
	await expect(created).toBeOK();
	const { id } = await created.json();
	const row = page.getByTestId("dashboard-app-rankings-table").getByRole("row").filter({ hasText: app });
	try {
		await expect(await request.post("http://127.0.0.1:18080/v1/chat/completions", {
			headers: { "User-Agent": agent },
			data: { model: "openai/mock-gpt-4o", messages: [{ role: "user", content: "hello" }] },
		})).toBeOK();

		await page.context().setExtraHTTPHeaders({ "Remote-User": "report-reader" });
		const api = page.request;
		expect((await (await api.get(`${viewer}/api/o2router/me`)).json()).roles).toEqual(["viewer"]);

		// Inference logs reach the aggregate asynchronously. Wait for the row, not a fixed delay.
		const now = Math.floor(Date.now() / 1000);
		const range = `start_time=${now - 3600}&end_time=${now + 60}`;
		await expect.poll(async () => {
			const response = await api.get(`${viewer}/api/logs/rankings/by-dimension?dimension=app&${range}`);
			return (await response.json()).rankings?.map((row) => row.id);
		}).toContain(app);

		await page.goto(`${viewer}/workspace/dashboard?tab=app-rankings&${range}`);
		const image = row.locator("img");
		await expect(image).toBeVisible();
		await expect(image).toHaveAttribute("src", `data:image/png;base64,${logo}`);
		await expect(image).toHaveJSProperty("naturalWidth", 1);
	} finally {
		await expect(await request.delete(`${admin}${mappings}/${id}`)).toBeOK();
	}

	// Historical requests keep their app label after a mapping is removed.
	const icons = page.waitForResponse(`${viewer}/api/logs/app-icons`);
	await page.reload();
	expect((await icons).ok()).toBe(true);
	await expect(row).toBeVisible();
	await expect(row.locator("img")).toHaveCount(0);
});
