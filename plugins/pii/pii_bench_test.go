package pii_test

import (
	"context"
	"testing"

	"github.com/ahmedabdou14/o2router/plugins/pii"
)

func BenchmarkRegexAnalyzer_AnalyzeCleanPrompt(b *testing.B) {
	an := pii.NewRegexAnalyzer()
	ctx := context.Background()
	texts := []string{"Summarize the quarterly architecture decisions for our Go service latency budget."}

	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if _, err := an.Analyze(ctx, "tenant-a", texts, pii.DefaultRegexEntities); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkRegexAnalyzer_AnalyzePromptWithPII(b *testing.B) {
	an := pii.NewRegexAnalyzer()
	ctx := context.Background()
	texts := []string{"Please email alice@example.com about ticket 192.168.1.42 and SSN 123-45-6789."}

	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if _, err := an.Analyze(ctx, "tenant-a", texts, pii.DefaultRegexEntities); err != nil {
			b.Fatal(err)
		}
	}
}
