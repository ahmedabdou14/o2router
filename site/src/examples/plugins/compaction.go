package recipes

import "github.com/ahmedabdou14/o2router/plugins/compaction"

// CompactionSettings is the plugins.compaction section of o2router.yaml.
func CompactionSettings() compaction.Config {
	return compaction.Config{
		Enabled:              true,
		InputBudgets:         map[string]int{"vllm/your-chat-model": 48000},
		SummarizerModel:      "vllm/your-long-context-model",
		SummarizerInputBytes: 256000,
		MaxSummaryTokens:     512,
		KeepRecentTurns:      2,
	}
}
