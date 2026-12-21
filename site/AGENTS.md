# Public documentation

Keep marketing pages light-only with zero external scripts, fonts, or assets, accurate source-available license claims, and plain prose without em dashes or filler words (enforced by `site/scripts/verify-dist.mjs`). Trace the first request from a fresh checkout through the actual profile. Verify the command, port, credential source and response with the local mock. State when the mock only echoes input.

Link upstream behavior to the corresponding upstream guide. Explain O2 Router's differences where users make the choice. For example, identify who keeps the transcript, which messages leave the client and how to replay a compaction result.

Use the paired examples under [src/examples/plugins](src/examples/plugins) for YAML and typed Go. Exercise the public factory with the typed value itself. Converting it to a map in the test can hide missing environment expansion.

Run `go test ./site/src/examples/plugins` and `task site:check` from the repository root. If a command in the guide fails, fix its source example and add a check there before adding another instruction here.
