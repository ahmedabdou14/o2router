package recipes

import "github.com/ahmedabdou14/o2router/plugins/scrub"

// ScrubSettings replaces internal transport errors with one fixed message and
// strips x-bifrost-* response headers except the request ID.
func ScrubSettings() scrub.Config {
	return scrub.Config{
		Enabled:         true,
		FailureMessage:  "The model provider is unavailable. Retry later.",
		PreserveHeaders: []string{"x-bifrost-request-id"},
	}
}
