package recipes

import "github.com/ahmedabdou14/o2router/plugins/limits"

// LimitsSettings is the plugins.limits section of o2router.yaml.
func LimitsSettings() limits.Config {
	return limits.Config{
		Enabled: true,
		Backend: "memory",
		Rules: []limits.ScopeRule{{
			Scope:             "vk",
			RequestsPerMinute: 120,
			TokensPerMinute:   200000,
			MaxInFlight:       16,
			Budgets: []limits.BudgetRule{{
				Window:          limits.WindowMonthly,
				LimitUSD:        500,
				AlertThresholds: []float64{0.8, 0.95},
			}},
			Quotas: []limits.QuotaRule{{
				Window:      limits.WindowDay,
				MaxRequests: 50000,
			}},
		}},
	}
}
