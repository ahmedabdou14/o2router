package recipes

import "github.com/ahmedabdou14/o2router/plugins/pii"

// PIISettings masks personal data and secrets in prompts with the in-process
// detectors and restores the original values in responses.
func PIISettings() pii.Config {
	return pii.Config{
		Enabled:       true,
		Mode:          pii.ModeMaskRestore,
		Backend:       "regex",
		SecretScanner: true,
	}
}
