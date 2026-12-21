package testkit

import "strings"

// virtualKeys are the virtual keys tests send in x-bf-vk. Bifrost refuses a
// presented key it does not know, so each one is declared in config.json.
// Keys a test expects Bifrost to refuse stay out.
var virtualKeys = []string{
	"sk-bf-billed", "sk-bf-e2e-budget-secret", "sk-bf-test-cut", "sk-bf-test-demo", "sk-bf-test-turns", "sk-bf-v1-abc",
	"sk-bf-vk-agent", "sk-bf-vk-alpha", "sk-bf-vk-aux", "sk-bf-vk-beta", "sk-bf-vk-billing-1", "sk-bf-vk-billing-2",
	"sk-bf-vk-chaos-disconnect", "sk-bf-vk-chaos-reset", "sk-bf-vk-chaos-storm", "sk-bf-vk-chaos-ttft",
	"sk-bf-vk-direct-bob", "sk-bf-vk-fallback", "sk-bf-vk-fim", "sk-bf-vk-framing", "sk-bf-vk-idle", "sk-bf-vk-image",
	"sk-bf-vk-incomplete", "sk-bf-vk-ml-team", "sk-bf-vk-normal-stream", "sk-bf-vk-priced", "sk-bf-vk-proto-anthropic",
	"sk-bf-vk-proto-chat", "sk-bf-vk-proto-responses", "sk-bf-vk-responses", "sk-bf-vk-sovereign-canary",
}

// testVirtualKeys declares virtualKeys with access to every provider. Bifrost
// requires the sk-bf- prefix on a value; the ID is the rest, so a test that
// checks an event or log for the secret sees only the ID.
func testVirtualKeys() []map[string]any {
	out := make([]map[string]any, 0, len(virtualKeys))
	for _, v := range virtualKeys {
		id := strings.TrimPrefix(v, "sk-bf-")
		out = append(out, map[string]any{"id": id, "name": id, "value": v, "is_active": true, "allow_all_providers": true})
	}
	return out
}
