package pii

import (
	"math"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"
)

const (
	highEntropyMinLen       = 20
	highEntropyMinBits      = 3.8
	placeholderRepeatRun    = 8
	maxPrivateKeyBlockBytes = 16384
)

var (
	privateKeyBeginPattern = mustRegex(
		`-----BEGIN (?:(?:RSA|EC|OPENSSH|DSA|PGP|ENCRYPTED) )?PRIVATE KEY-----`,
	)
	privateKeyEndPattern = regexp.MustCompile(
		`-----END (?:(?:RSA|EC|OPENSSH|DSA|PGP|ENCRYPTED) )?PRIVATE KEY-----`,
	)
	privateKeyBodyLinePattern = regexp.MustCompile(
		`^[ \t]*\r?\n[A-Za-z0-9+/=]{16,}`,
	)
	githubTokenPattern = mustRegex(
		`\b(?:gh[pousr]_[A-Za-z0-9]{20,255}|github_pat_[A-Za-z0-9_]{20,255})\b`,
	)
	providerAPIKeyPattern = mustRegex(
		`\b(?:sk-(?:proj|svcacct)-[A-Za-z0-9_\-]{20,}` +
			`|sk-ant-api\d{2}-[A-Za-z0-9_\-]{20,}` +
			`|AIza[0-9A-Za-z_\-]{35}` +
			`|hf_[A-Za-z0-9]{30,}` +
			`|xox[baprs]-[0-9A-Za-z\-]{16,}` +
			`|(?:sk|rk)_live_[0-9A-Za-z]{20,})\b`,
	)
	databaseURLPattern = mustRegex(
		`\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?)://[^\s:/@"'` + "`" + `<>]*:[^\s/@"'` + "`" + `<>]+@[^\s"'` + "`" + `<>]*[^\s"'` + "`" + `<>.,;)\]]`,
	)
	highEntropyAssignPattern = mustRegex(
		`(?i)(?:^|[^A-Za-z0-9_])"?([A-Za-z0-9_.-]*(?:secret|token|password|passwd|api[_-]?key)[A-Za-z0-9_.-]*)"?\s*(?:=|:)\s*(?:"([^\s"\r\n]{20,256})"|'([^\s'\r\n]{20,256})'|([^\s,;'"` + "`" + `(){}\[\]<>]{20,256}))`,
	)
	uuidPattern = regexp.MustCompile(
		`(?i)^(?:urn:uuid:)?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`,
	)
)

var secretTokenPrefixes = []string{
	"sk-ant-api03-",
	"sk-svcacct-",
	"sk-proj-",
	"github_pat_",
	"sk_live_",
	"rk_live_",
	"sk_test_",
	"ghp_",
	"gho_",
	"ghu_",
	"ghs_",
	"ghr_",
	"hf_",
	"AIza",
	"xoxb-",
	"xoxa-",
	"xoxp-",
	"xoxr-",
	"xoxs-",
}

var placeholderMarkers = []string{
	"example",
	"your-api-key",
	"your_api_key",
	"yourapikey",
	"your-secret",
	"your_secret",
	"your-token",
	"your_token",
	"your-password",
	"your_password",
	"your-key",
	"your_key",
	"your-private-key",
	"your_private_key",
	"placeholder",
	"replace-me",
	"replace_me",
	"changeme",
	"change-me",
	"change_me",
	"insert-here",
	"insert_here",
	"fake-key",
	"fake_key",
	"not-a-secret",
	"not_a_secret",
	"dummy",
	"redacted",
}

var trivialPasswordLiterals = []string{
	"password",
	"passwd",
	"pass",
	"secret",
	"token",
	"changeme",
	"example",
	"sample",
	"dummy",
	"placeholder",
}

var nonSecretKeySuffixes = []string{
	"url",
	"uri",
	"path",
	"file",
	"dir",
	"regex",
	"regexp",
	"pattern",
	"header",
	"format",
	"type",
	"name",
	"count",
	"len",
	"length",
	"ttl",
	"timeout",
	"expiry",
	"expires",
	"endpoint",
	"issuer",
	"policy",
	"hint",
	"label",
	"field",
	"column",
	"desc",
	"description",
	"msg",
	"message",
	"error",
	"env",
	"var",
	"ref",
}

var filePathExtensions = []string{
	".pem", ".key", ".crt", ".cer", ".p12", ".jks",
	".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".env",
	".txt", ".md", ".log", ".sh", ".go", ".py", ".js", ".ts",
}

type secretEntityMask uint8

const (
	maskPrivateKey secretEntityMask = 1 << iota
	maskGitHubToken
	maskProviderAPIKey
	maskDatabaseURL
	maskHighEntropySecret
	maskAllSecrets = maskPrivateKey | maskGitHubToken | maskProviderAPIKey | maskDatabaseURL | maskHighEntropySecret
)

func secretMaskFor(entities []Entity) secretEntityMask {
	if len(entities) == 0 {
		return maskAllSecrets
	}
	var m secretEntityMask
	for _, e := range entities {
		switch e {
		case EntityPrivateKey:
			m |= maskPrivateKey
		case EntityGitHubToken:
			m |= maskGitHubToken
		case EntityProviderAPIKey:
			m |= maskProviderAPIKey
		case EntityDatabaseURL:
			m |= maskDatabaseURL
		case EntityHighEntropySecret:
			m |= maskHighEntropySecret
		default:
		}
	}
	return m
}

func hasSecretScannerEntity(entities []Entity) bool {
	return len(entities) > 0 && secretMaskFor(entities) != 0
}

func scanSecretSpans(text string, entities []Entity) []Span {
	mask := secretMaskFor(entities)
	if mask == 0 || text == "" {
		return nil
	}
	var spans []Span
	if mask&maskPrivateKey != 0 && strings.Contains(text, "PRIVATE KEY-----") {
		spans = appendPrivateKeySpans(spans, text)
	}
	if mask&maskGitHubToken != 0 && strings.Contains(text, "_") {
		spans = appendRegexSecretSpans(spans, text, EntityGitHubToken, 0.99, githubTokenPattern, validTokenSecret)
	}
	if mask&maskProviderAPIKey != 0 {
		spans = appendRegexSecretSpans(spans, text, EntityProviderAPIKey, 0.99, providerAPIKeyPattern, validTokenSecret)
		spans = appendTokenSpans(spans, text)
	}
	if mask&maskDatabaseURL != 0 && strings.Contains(text, "://") && strings.Contains(text, "@") {
		spans = appendRegexSecretSpans(spans, text, EntityDatabaseURL, 0.99, databaseURLPattern, validDatabaseURL)
	}
	if mask&maskHighEntropySecret != 0 && strings.ContainsAny(text, "=:") {
		spans = appendHighEntropySpans(spans, text)
	}
	return spans
}

func appendPrivateKeySpans(spans []Span, text string) []Span {
	lastEnd := 0
	for _, idx := range privateKeyBeginPattern.FindAllStringIndex(text, -1) {
		if idx[0] < lastEnd {
			continue
		}
		end := idx[1]
		windowEnd := min(len(text), idx[1]+maxPrivateKeyBlockBytes)
		if endIdx := privateKeyEndPattern.FindStringIndex(text[idx[1]:windowEnd]); endIdx != nil {
			end = idx[1] + endIdx[1]
		} else {
			for end < windowEnd {
				lineIdx := privateKeyBodyLinePattern.FindStringIndex(text[end:windowEnd])
				if lineIdx == nil {
					break
				}
				end += lineIdx[1]
			}
		}
		lastEnd = end
		if !validPrivateKeyBlock(text[idx[0]:end]) {
			continue
		}
		spans = append(spans, Span{
			Entity: EntityPrivateKey,
			Start:  idx[0],
			End:    end,
			Score:  1.0,
		})
	}
	return spans
}

// openPrivateKey returns where a private key starts whose end has not arrived
// yet, or -1. Encrypted keys carry header lines, so the lines so far do not
// match on their own.
func openPrivateKey(text string) int {
	if !strings.Contains(text, "PRIVATE KEY-----") {
		return -1
	}
	for _, idx := range privateKeyBeginPattern.FindAllStringIndex(text, -1) {
		if len(text)-idx[1] < maxPrivateKeyBlockBytes && !privateKeyEndPattern.MatchString(text[idx[1]:]) {
			return idx[0]
		}
	}
	return -1
}

func appendRegexSecretSpans(spans []Span, text string, entity Entity, score float64, pat *regex, validate func(string) bool) []Span {
	for _, idx := range pat.FindAllStringIndex(text, -1) {
		sub := text[idx[0]:idx[1]]
		if validate != nil && !validate(sub) {
			continue
		}
		spans = append(spans, Span{
			Entity: entity,
			Start:  idx[0],
			End:    idx[1],
			Score:  score,
		})
	}
	return spans
}

func appendHighEntropySpans(spans []Span, text string) []Span {
	matches := highEntropyAssignPattern.FindAllStringSubmatchIndex(text, -1)
	for _, m := range matches {
		key := text[m[2]:m[3]]
		if isNonSecretKeyName(key) {
			continue
		}
		valStart, valEnd := -1, -1
		for g := 4; g+1 < len(m); g += 2 {
			if m[g] >= 0 && m[g+1] > m[g] {
				valStart, valEnd = m[g], m[g+1]
				break
			}
		}
		if valStart < 0 {
			continue
		}
		val := text[valStart:valEnd]
		if !validHighEntropyValue(val) {
			continue
		}
		spans = append(spans, Span{
			Entity: EntityHighEntropySecret,
			Start:  valStart,
			End:    valEnd,
			Score:  0.88,
		})
	}
	return spans
}

func validPrivateKeyBlock(block string) bool {
	// Do not reject repeated 'A' runs inside PEM bodies: base64-encoded zero
	// integers in OpenSSH and ASN.1 DER private keys legitimately emit "AAAAAAAA".
	return !hasPlaceholderMarker(block) && !hasPlaceholderFillRun(block, placeholderRepeatRun)
}

func hasPlaceholderFillRun(s string, minRun int) bool {
	run := 0
	var prev byte
	for i := range len(s) {
		c := lowerASCII(s[i])
		if c == 'x' || c == '*' || c == '#' || c == '_' {
			if c == prev {
				run++
			} else {
				prev = c
				run = 1
			}
			if run >= minRun {
				return true
			}
		} else {
			run = 0
			prev = 0
		}
	}
	return false
}

func validTokenSecret(token string) bool {
	return !isPlaceholderSecret(token)
}

func validDatabaseURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.User == nil || u.Hostname() == "" {
		return false
	}
	pass, hasPass := u.User.Password()
	if !hasPass || pass == "" {
		return false
	}
	scheme := strings.ToLower(u.Scheme)
	if u.User.Username() == "" && scheme != "redis" && scheme != "rediss" {
		return false
	}
	if isTemplateValue(pass) || hasPlaceholderMarker(pass) || hasRepeatedRun(pass, placeholderRepeatRun) {
		return false
	}
	return !slices.Contains(trivialPasswordLiterals, strings.ToLower(pass))
}

func validHighEntropyValue(val string) bool {
	if len(val) < highEntropyMinLen {
		return false
	}
	if isUUID(val) || looksLikeURL(val) || looksLikeFilePath(val) || isPlaceholderSecret(val) {
		return false
	}
	if !hasMixedAlphaNumClasses(val) {
		return false
	}
	return shannonEntropy(val) >= highEntropyMinBits
}

func isNonSecretKeyName(key string) bool {
	lower := strings.ToLower(key)
	if strings.Contains(lower, "tokenize") || strings.Contains(lower, "secretar") {
		return true
	}
	for _, suf := range nonSecretKeySuffixes {
		if strings.HasSuffix(lower, "_"+suf) || strings.HasSuffix(lower, "-"+suf) || strings.HasSuffix(lower, "."+suf) {
			return true
		}
		// Match camelCase suffixes like passwordRegex or tokenEndpoint.
		if len(key) > len(suf) && strings.HasSuffix(lower, suf) {
			prev := key[len(key)-len(suf)]
			if prev >= 'A' && prev <= 'Z' {
				return true
			}
		}
	}
	return false
}

func isPlaceholderSecret(raw string) bool {
	if isTemplateValue(raw) {
		return true
	}
	payload := stripSecretPrefix(raw)
	if hasPlaceholderMarker(payload) || hasPlaceholderMarker(raw) {
		return true
	}
	if hasRepeatedRun(payload, placeholderRepeatRun) {
		return true
	}
	return len(payload) >= 16 && countUniqueBytes(payload) <= 3
}

func stripSecretPrefix(s string) string {
	for _, p := range secretTokenPrefixes {
		if rest, ok := strings.CutPrefix(s, p); ok {
			return rest
		}
	}
	return s
}

func isTemplateValue(s string) bool {
	return (strings.HasPrefix(s, "${") && strings.HasSuffix(s, "}")) ||
		(strings.HasPrefix(s, "{{") && strings.HasSuffix(s, "}}")) ||
		(strings.HasPrefix(s, "<") && strings.HasSuffix(s, ">"))
}

func hasPlaceholderMarker(s string) bool {
	lower := strings.ToLower(s)
	for _, m := range placeholderMarkers {
		if strings.Contains(lower, m) {
			return true
		}
	}
	return false
}

func hasRepeatedRun(s string, minRun int) bool {
	if len(s) < minRun {
		return false
	}
	run := 1
	for i := 1; i < len(s); i++ {
		if lowerASCII(s[i]) == lowerASCII(s[i-1]) {
			run++
			if run >= minRun {
				return true
			}
		} else {
			run = 1
		}
	}
	return false
}

func lowerASCII(b byte) byte {
	if b >= 'A' && b <= 'Z' {
		return b + ('a' - 'A')
	}
	return b
}

func countUniqueBytes(s string) int {
	var seen [256]bool
	n := 0
	for i := range len(s) {
		if !seen[s[i]] {
			seen[s[i]] = true
			n++
		}
	}
	return n
}

func isUUID(s string) bool {
	return uuidPattern.MatchString(s)
}

func looksLikeURL(s string) bool {
	return strings.Contains(s, "://")
}

func looksLikeFilePath(s string) bool {
	if strings.HasPrefix(s, "./") || strings.HasPrefix(s, "../") || strings.HasPrefix(s, "~/") || hasWindowsDrivePrefix(s) {
		return true
	}
	if strings.HasPrefix(s, "/") && strings.Count(s, "/") >= 2 {
		return true
	}
	if strings.ContainsAny(s, "/\\") {
		ext := strings.ToLower(path.Ext(strings.ReplaceAll(s, "\\", "/")))
		return slices.Contains(filePathExtensions, ext)
	}
	return false
}

func hasWindowsDrivePrefix(s string) bool {
	if len(s) < 3 || s[1] != ':' || (s[2] != '\\' && s[2] != '/') {
		return false
	}
	c := s[0]
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
}

// hasMixedAlphaNumClasses requires at least two character classes among lowercase,
// uppercase, and digits so snake_case, kebab-case, and SCREAMING_SNAKE identifiers
// do not pass as mixed-class high-entropy secrets.
func hasMixedAlphaNumClasses(s string) bool {
	var hasLower, hasUpper, hasDigit bool
	for i := range len(s) {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z':
			hasLower = true
		case c >= 'A' && c <= 'Z':
			hasUpper = true
		case c >= '0' && c <= '9':
			hasDigit = true
		}
	}
	classes := 0
	if hasLower {
		classes++
	}
	if hasUpper {
		classes++
	}
	if hasDigit {
		classes++
	}
	return classes >= 2
}

func shannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	var counts [256]int
	for i := range len(s) {
		counts[s[i]]++
	}
	n := float64(len(s))
	var entropy float64
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		entropy -= p * math.Log2(p)
	}
	return entropy
}
