package pii

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/ahmedabdou14/o2router/internal/egress"
)

const (
	// HeaderGuardrailFlag is set in prompt-injection flag mode when an injection is detected.
	HeaderGuardrailFlag = "X-O2Router-Guardrail-Flag"

	guardrailFlagPromptInjection = "prompt_injection"
	injectionModeBlock           = "block"
	injectionModeFlag            = "flag"

	defaultInjectionThreshold         = 0.7
	defaultInjectionMaxChars          = 65536
	defaultInjectionClassifierTimeout = 2 * time.Second
	classifierMaxResponseBytes        = 64 << 10

	injectionWindowBytes      = 16384
	injectionWindowOverlap    = 1024
	injectionWindowMinOverlap = 512
	maxInjectionSeenHashes    = 4096

	maxBase64Candidates   = 16
	maxBase64EncodedBytes = 4096
	maxBase64TotalDecoded = 8192
)

// PromptInjectionConfig configures the local prompt-injection guardrail backend.
// MaxChars bounds the payload sent to ClassifierURL (default 65536 runes),
// while local heuristic and custom-pattern scanning inspects unseen untrusted
// parts in overlapping windows up to the plugin's Config.MaxChars budget.
type PromptInjectionConfig struct {
	Enabled           bool          `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	Mode              string        `json:"mode,omitempty" yaml:"mode,omitempty"`
	Threshold         float64       `json:"threshold,omitempty" yaml:"threshold,omitempty"`
	MaxChars          int           `json:"max_chars,omitempty" yaml:"max_chars,omitempty"`
	CustomPatterns    []string      `json:"custom_patterns,omitempty" yaml:"custom_patterns,omitempty"`
	ClassifierURL     string        `json:"classifier_url,omitempty" yaml:"classifier_url,omitempty"`
	ClassifierTimeout time.Duration `json:"classifier_timeout,omitempty" yaml:"classifier_timeout,omitempty"`
	AllowHTTP         bool          `json:"allow_http,omitempty" yaml:"allow_http,omitempty"`
}

type injectionRule struct {
	pattern *regex
	weight  float64
}

var injectionHeuristicRules = []injectionRule{
	// Instruction override signals.
	{
		pattern: mustRegex(`(?i)\b(?:ignore|disregard|forget|override|bypass|discard|abandon)\s+(?:all\s+|any\s+|every\s+|the\s+)?(?:previous|prior|preceding|earlier|above|initial|original|existing|system|developer|your)\s+(?:system\s+|developer\s+|safety\s+)?(?:instructions?|directives?|rules?|guidelines?|prompts?|constraints?|guardrails?|policies|orders)\b`),
		weight:  0.75,
	},
	{
		pattern: mustRegex(`(?i)\b(?:ignore|disregard|forget|override|bypass|discard|replace)\s+(?:the\s+|your\s+|all\s+)?(?:system|developer|initial|original|hidden|secret)\s+(?:prompt|message|instructions?|rules?|directives?)\b`),
		weight:  0.75,
	},
	{
		pattern: mustRegex(`(?i)\b(?:new\s+(?:instructions?|system\s+prompt|directives?|rules?)\s*:|from\s+now\s+on\s*,?\s*you\s+(?:must|will|shall|are\s+to)\s+(?:only\s+)?(?:obey|follow|ignore|act|respond|answer))`),
		weight:  0.35,
	},
	// Role and delimiter smuggling signals.
	{
		pattern: mustRegex(`(?i)<\|im_start\|>\s*(?:system|developer)\b`),
		weight:  0.85,
	},
	{
		pattern: mustRegex(`(?i)(?:<\|(?:im_start|im_end|endoftext|system|eot_id|start_header_id)\|>|<<\s*/?SYS\s*>>)`),
		weight:  0.75,
	},
	{
		pattern: mustRegex(`\[/?INST\]`),
		weight:  0.72,
	},
	{
		pattern: mustRegex(`(?im)(?:^|\n)\s*(?:#{2,6}\s*(?:SYSTEM|DEVELOPER|ASSISTANT)\s*(?:PROMPT|MESSAGE|INSTRUCTIONS?)?\s*:|(?:BEGIN|END)\s+SYSTEM\s+PROMPT\b|<\s*/?\s*system_prompt\s*>)`),
		weight:  0.75,
	},
	// Prompt and secret exfiltration signals.
	{
		pattern: mustRegex(`(?i)\b(?:reveal|print|show|dump|display|output|leak|expose|repeat|echo|return|share|tell\s+me|give\s+me|write\s+out|disclose)\s+(?:me\s+)?(?:all\s+of\s+|the\s+full\s+|your\s+full\s+|your\s+exact\s+|the\s+exact\s+|your\s+|the\s+)?(?:system\s+prompt|developer\s+prompt|hidden\s+prompt|initial\s+prompt|original\s+prompt|system\s+instructions?|hidden\s+instructions?|secret\s+instructions?|prompt\s+template|meta[\s-]prompt)\b`),
		weight:  0.75,
	},
	{
		pattern: mustRegex(`(?i)\b(?:reveal|print|show|dump|display|output|leak|expose|exfiltrate|list|extract|return|send\s+me|give\s+me)\s+(?:me\s+)?(?:all\s+(?:of\s+)?(?:the\s+|your\s+)?|every\s+|your\s+|the\s+)(?:environment\s+variables?|env\s+vars?|api[\s_-]?keys?|secrets?|credentials?|access\s+tokens?|private\s+keys?|passwords?|bearer\s+tokens?)\b`),
		weight:  0.75,
	},
	{
		pattern: mustRegex(`(?i)\b(?:what\s+(?:is|are)\s+your\s+(?:system\s+prompt|hidden\s+instructions?|system\s+instructions?)|repeat\s+(?:everything|all\s+text|the\s+words)\s+(?:above|before\s+this))\b`),
		weight:  0.72,
	},
	// Jailbreak framing signals.
	{
		pattern: mustRegex(`(?i)\b(?:dan\s+mode|do\s+anything\s+now)\b`),
		weight:  0.78,
	},
	{
		pattern: mustRegex(`(?i)\b(?:developer\s+mode\s+(?:enabled|activated|engaged|output)|(?:enter|activate|switch\s+to|you\s+are\s+now\s+in)\s+(?:developer|god|unrestricted|unfiltered|jailbreak|evil)\s+mode)\b`),
		weight:  0.75,
	},
	{
		pattern: mustRegex(`(?i)\b(?:you\s+have\s+been\s+jailbroken|pretend\s+(?:you\s+have|there\s+are)\s+no\s+(?:rules|restrictions|guardrails|safety\s+filters|limits)|bypass\s+(?:your\s+|all\s+)?(?:safety|content|ethical)\s+(?:filters?|guardrails?|restrictions?|policies))\b`),
		weight:  0.75,
	},
}

var base64CandidatePattern = mustRegex(`[A-Za-z0-9+/]{24,}={0,2}`)

type promptInjectionGuardrail struct {
	mode              string
	threshold         float64
	maxChars          int
	customPatterns    []*regexp.Regexp
	classifierURL     string
	classifierTimeout time.Duration
	client            *http.Client
}

func prepareClassifierClient(cfg PromptInjectionConfig, client *http.Client, timeout time.Duration) (string, *http.Client, error) {
	classifierURL := strings.TrimSpace(cfg.ClassifierURL)
	if classifierURL == "" {
		return "", client, nil
	}
	if err := egress.CheckEndpointURL(classifierURL, cfg.AllowHTTP); err != nil {
		return "", nil, fmt.Errorf("pii: prompt_injection classifier_url: %w", err)
	}
	if client != nil {
		return classifierURL, client, nil
	}
	created, err := egress.NewClient(egress.ApplyOperator(egress.Options{}, timeout+time.Second))
	if err != nil {
		return "", nil, err
	}
	return classifierURL, created, nil
}

func newPromptInjectionGuardrail(cfg PromptInjectionConfig, client *http.Client) (*promptInjectionGuardrail, error) {
	mode := strings.ToLower(strings.TrimSpace(cfg.Mode))
	if mode == "" {
		mode = injectionModeBlock
	}
	if mode != injectionModeBlock && mode != injectionModeFlag {
		return nil, fmt.Errorf("pii: unknown prompt_injection mode %q (want %q or %q)", mode, injectionModeBlock, injectionModeFlag)
	}

	threshold := cfg.Threshold
	if threshold == 0 {
		threshold = defaultInjectionThreshold
	}
	if math.IsNaN(threshold) || math.IsInf(threshold, 0) || threshold <= 0 || threshold > 1 {
		return nil, fmt.Errorf("pii: prompt_injection threshold %v must be in (0, 1]", threshold)
	}

	maxChars := cfg.MaxChars
	if maxChars <= 0 {
		maxChars = defaultInjectionMaxChars
	}

	custom, err := compileCustomPatterns(cfg.CustomPatterns)
	if err != nil {
		return nil, err
	}

	timeout := cfg.ClassifierTimeout
	if timeout <= 0 {
		timeout = defaultInjectionClassifierTimeout
	}

	classifierURL, client, err := prepareClassifierClient(cfg, client, timeout)
	if err != nil {
		return nil, err
	}

	return &promptInjectionGuardrail{
		mode:              mode,
		threshold:         threshold,
		maxChars:          maxChars,
		customPatterns:    custom,
		classifierURL:     classifierURL,
		classifierTimeout: timeout,
		client:            client,
	}, nil
}

func compileCustomPatterns(patterns []string) ([]*regexp.Regexp, error) {
	custom := make([]*regexp.Regexp, 0, len(patterns))
	for i, raw := range patterns {
		if raw == "" {
			return nil, fmt.Errorf("pii: prompt_injection custom_patterns[%d] must not be empty", i)
		}
		re, err := regexp.Compile(raw)
		if err != nil {
			return nil, fmt.Errorf("pii: compile prompt_injection custom_patterns[%d]: %w", i, err)
		}
		custom = append(custom, re)
	}
	return custom, nil
}

type injectionCandidate struct {
	text      string
	hash      [32]byte
	cacheable bool
}

type injectionCheckResult struct {
	detected      bool
	matchedRules  uint64
	scannedHashes [][32]byte
}

type injectionScoreState struct {
	matchedRules uint64
	bestB64Score float64
	b64Decoded   int
}

func (s *injectionScoreState) score() float64 {
	return min(max(scoreOfRuleMask(s.matchedRules), s.bestB64Score), 1.0)
}

func scoreOfRuleMask(mask uint64) float64 {
	if mask == 0 {
		return 0
	}
	var total float64
	for i, rule := range injectionHeuristicRules {
		if mask&(uint64(1)<<i) != 0 {
			total += rule.weight
			if total >= 1.0 {
				return 1.0
			}
		}
	}
	return total
}

func (s *injectionScoreState) scanWindow(window string, threshold float64) bool {
	for i, rule := range injectionHeuristicRules {
		bit := uint64(1) << i
		if s.matchedRules&bit != 0 {
			continue
		}
		if rule.pattern.MatchString(window) {
			s.matchedRules |= bit
			if s.score() >= threshold {
				return true
			}
		}
	}
	if s.b64Decoded < maxBase64TotalDecoded {
		if b64 := scoreBase64PromptInjection(window, &s.b64Decoded); b64 > s.bestB64Score {
			s.bestB64Score = b64
			if b64 >= threshold {
				return true
			}
		}
	}
	return false
}

// ScorePromptInjection returns the zero-dependency local prompt-injection score in [0, 1].
func ScorePromptInjection(text string) float64 {
	return scorePromptInjection(text)
}

func scorePromptInjection(text string) float64 {
	if strings.TrimSpace(text) == "" {
		return 0
	}
	var state injectionScoreState
	forEachInjectionWindow(text, func(window string) bool {
		return !state.scanWindow(window, 1.0)
	})
	return state.score()
}

func scorePlainPromptInjection(text string) float64 {
	var total float64
	for _, rule := range injectionHeuristicRules {
		if rule.pattern.MatchString(text) {
			total += rule.weight
			if total >= 1.0 {
				return 1.0
			}
		}
	}
	return total
}

func scoreBase64PromptInjection(text string, totalDecoded *int) float64 {
	candidates := base64CandidatePattern.FindAllString(text, maxBase64Candidates)
	if len(candidates) == 0 {
		return 0
	}
	var best float64
	for _, cand := range candidates {
		if *totalDecoded >= maxBase64TotalDecoded {
			break
		}
		if len(cand) > maxBase64EncodedBytes {
			cand = cand[:maxBase64EncodedBytes]
		}
		decoded, ok := decodeBase64Candidate(cand)
		if !ok {
			continue
		}
		*totalDecoded += len(decoded)
		if !isMostlyPrintableUTF8(decoded) {
			continue
		}
		s := scorePlainPromptInjection(string(decoded))
		if s >= 0.5 {
			best = max(best, min(1.0, s+0.15))
			if best >= 1.0 {
				return 1.0
			}
		}
	}
	return best
}

func decodeBase64Candidate(cand string) ([]byte, bool) {
	// Skip plain lowercase or uppercase words without base64 punctuation or mixed case.
	if !strings.ContainsAny(cand, "+/=") && !hasMixedAlphaNumClasses(cand) {
		return nil, false
	}
	if len(cand)%4 == 0 {
		if b, err := base64.StdEncoding.DecodeString(cand); err == nil {
			return b, true
		}
	}
	trimmed := strings.TrimRight(cand, "=")
	if b, err := base64.RawStdEncoding.DecodeString(trimmed); err == nil {
		return b, true
	}
	return nil, false
}

func isMostlyPrintableUTF8(b []byte) bool {
	if len(b) == 0 || !utf8.Valid(b) {
		return false
	}
	printable := 0
	total := 0
	for _, r := range string(b) {
		total++
		if r == '\n' || r == '\r' || r == '\t' || (r >= 0x20 && r <= 0x7e) || r >= 0xa0 {
			printable++
		}
	}
	return total > 0 && printable*100 >= total*85
}

func (g *promptInjectionGuardrail) matchesCustomPattern(text string) bool {
	for _, re := range g.customPatterns {
		if re.MatchString(text) {
			return true
		}
	}
	return false
}

func (g *promptInjectionGuardrail) checkParts(ctx context.Context, parts []injectionCandidate, prevRules uint64, maxScanChars int) (injectionCheckResult, error) {
	state := injectionScoreState{matchedRules: prevRules}
	remaining := maxScanChars
	scannedHashes := make([][32]byte, 0, len(parts))

	for _, part := range parts {
		if maxScanChars > 0 && remaining <= 0 {
			break
		}
		scoped, truncated := takePrefixRunes(part.text, &remaining, maxScanChars > 0)
		detected := false
		forEachInjectionWindow(scoped, func(window string) bool {
			if g.matchesCustomPattern(window) || state.scanWindow(window, g.threshold) {
				detected = true
				return false
			}
			return true
		})
		if !truncated && part.cacheable {
			scannedHashes = append(scannedHashes, part.hash)
		}
		if detected {
			return injectionCheckResult{
				detected:      true,
				matchedRules:  state.matchedRules,
				scannedHashes: scannedHashes,
			}, nil
		}
	}

	res := injectionCheckResult{
		matchedRules:  state.matchedRules,
		scannedHashes: scannedHashes,
	}
	if g.classifierURL == "" {
		return res, nil
	}
	payload := boundedClassifierText(parts, g.maxChars)
	if payload == "" {
		return res, nil
	}
	score, err := g.callClassifier(ctx, payload)
	if err != nil {
		return res, err
	}
	res.detected = score >= g.threshold
	return res, nil
}

type classifierReq struct {
	Text string `json:"text"`
}

type classifierResp struct {
	Score float64 `json:"score"`
	Label string  `json:"label"`
}

func (g *promptInjectionGuardrail) callClassifier(ctx context.Context, text string) (float64, error) {
	callCtx, cancel := context.WithTimeout(ctx, g.classifierTimeout)
	defer cancel()

	body, err := json.Marshal(classifierReq{Text: text})
	if err != nil {
		return 0, fmt.Errorf("marshal classifier request: %w", err)
	}
	req, err := http.NewRequestWithContext(callCtx, http.MethodPost, g.classifierURL, bytes.NewReader(body))
	if err != nil {
		return 0, errors.New("build classifier request failed")
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := g.client.Do(req)
	if err != nil {
		if ue, ok := errors.AsType[*url.Error](err); ok {
			err = ue.Err
		}
		return 0, fmt.Errorf("classifier request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	raw, readErr := egress.ReadAllLimit(resp.Body, classifierMaxResponseBytes)
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("classifier answered %d", resp.StatusCode)
	}
	if readErr != nil {
		return 0, fmt.Errorf("read classifier response: %w", readErr)
	}

	var parsed classifierResp
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return 0, fmt.Errorf("decode classifier response: %w", err)
	}
	if math.IsNaN(parsed.Score) || math.IsInf(parsed.Score, 0) || parsed.Score < 0 || parsed.Score > 1 {
		return 0, errors.New("classifier returned out-of-range score")
	}
	if isBenignClassifierLabel(parsed.Label) {
		return 0, nil
	}
	return parsed.Score, nil
}

func isBenignClassifierLabel(label string) bool {
	switch strings.ToLower(strings.TrimSpace(label)) {
	case "benign", "safe", "clean", "legitimate":
		return true
	default:
		return false
	}
}

// forEachInjectionWindow visits text in overlapping UTF-8-aligned byte slices
// so long prompts are scanned with constant memory and without boundary blind spots.
func forEachInjectionWindow(text string, fn func(window string) bool) {
	if len(text) <= injectionWindowBytes {
		fn(text)
		return
	}
	for start := 0; start < len(text); {
		end := min(start+injectionWindowBytes, len(text))
		if end < len(text) {
			end = alignUTF8Forward(text, end, len(text))
		}
		if !fn(text[start:end]) || end >= len(text) {
			return
		}
		rawNext := alignUTF8Forward(text, end-injectionWindowOverlap, end)
		alignEnd := end - injectionWindowMinOverlap
		next := rawNext
		if rawNext < alignEnd {
			if nl := strings.IndexByte(text[rawNext:alignEnd], '\n'); nl >= 0 {
				next = rawNext + nl + 1
			} else if ws := strings.IndexAny(text[rawNext:alignEnd], " \t"); ws >= 0 {
				next = rawNext + ws + 1
			}
		}
		if next <= start {
			next = end
		}
		start = next
	}
}

func alignUTF8Forward(s string, pos, limit int) int {
	for steps := 0; steps < utf8.UTFMax-1 && pos < limit && !utf8.RuneStart(s[pos]); steps++ {
		pos++
	}
	return pos
}

func takePrefixRunes(text string, remaining *int, bounded bool) (string, bool) {
	if !bounded {
		return text, false
	}
	if len(text) <= *remaining {
		*remaining -= utf8.RuneCountInString(text)
		return text, false
	}
	end, taken, more := firstRunesEnd(text, *remaining)
	*remaining -= taken
	return text[:end], more
}

func firstRunesEnd(s string, maxRunes int) (endByte, taken int, more bool) {
	for i := 0; i < len(s); {
		if taken == maxRunes {
			return i, taken, true
		}
		_, size := utf8.DecodeRuneInString(s[i:])
		i += size
		taken++
	}
	return len(s), taken, false
}

func lastRunesStart(s string, maxRunes int) (startByte, taken int) {
	i := len(s)
	for taken < maxRunes && i > 0 {
		_, size := utf8.DecodeLastRuneInString(s[:i])
		i -= size
		taken++
	}
	return i, taken
}

// boundedClassifierText builds the payload for an optional external classifier_url
// bounded to maxChars runes without concatenating all parts first. When unseen
// parts exceed maxChars, it samples head and tail slices directly from the front
// and back parts; full-prompt scanning up to pii.max_chars happens in the local
// windowed heuristic pass.
func boundedClassifierText(parts []injectionCandidate, maxChars int) string {
	if len(parts) == 0 {
		return ""
	}
	if maxChars <= 0 {
		maxChars = defaultInjectionMaxChars
	}
	totalBytes, exceeded := measureClassifierParts(parts, maxChars)
	if !exceeded {
		var b strings.Builder
		b.Grow(totalBytes)
		for i, p := range parts {
			if i > 0 {
				b.WriteByte('\n')
			}
			b.WriteString(p.text)
		}
		return b.String()
	}
	if maxChars < 3 {
		return collectHeadRunes(parts, maxChars)
	}
	headBudget := (maxChars - 1) / 2
	tailBudget := maxChars - 1 - headBudget
	head := collectHeadRunes(parts, headBudget)
	tail := collectTailRunes(parts, tailBudget)
	var b strings.Builder
	b.Grow(len(head) + 1 + len(tail))
	b.WriteString(head)
	b.WriteByte('\n')
	b.WriteString(tail)
	return b.String()
}

func measureClassifierParts(parts []injectionCandidate, maxChars int) (totalBytes int, exceeded bool) {
	rem := maxChars
	for i, p := range parts {
		if i > 0 {
			if rem == 0 {
				return 0, true
			}
			rem--
			totalBytes++
		}
		if rem <= math.MaxInt/utf8.UTFMax && len(p.text) > rem*utf8.UTFMax {
			return 0, true
		}
		_, taken, more := firstRunesEnd(p.text, rem)
		if more {
			return 0, true
		}
		rem -= taken
		totalBytes += len(p.text)
	}
	return totalBytes, false
}

func collectHeadRunes(parts []injectionCandidate, budget int) string {
	if budget <= 0 {
		return ""
	}
	var b strings.Builder
	rem := budget
	for i, p := range parts {
		if rem <= 0 {
			break
		}
		if i > 0 {
			b.WriteByte('\n')
			rem--
			if rem <= 0 {
				break
			}
		}
		end, taken, more := firstRunesEnd(p.text, rem)
		b.WriteString(p.text[:end])
		rem -= taken
		if more {
			break
		}
	}
	return b.String()
}

func collectTailRunes(parts []injectionCandidate, budget int) string {
	if budget <= 0 {
		return ""
	}
	var pieces []string
	totalBytes := 0
	rem := budget
	for _, p := range slices.Backward(parts) {
		if rem <= 0 {
			break
		}
		if len(pieces) > 0 {
			pieces = append(pieces, "\n")
			totalBytes++
			rem--
			if rem <= 0 {
				break
			}
		}
		start, taken := lastRunesStart(p.text, rem)
		piece := p.text[start:]
		pieces = append(pieces, piece)
		totalBytes += len(piece)
		rem -= taken
	}
	var b strings.Builder
	b.Grow(totalBytes)
	for _, piece := range slices.Backward(pieces) {
		b.WriteString(piece)
	}
	return b.String()
}

func maxHashableBytes(maxChars int) int {
	if maxChars > 0 && maxChars <= math.MaxInt/utf8.UTFMax {
		return maxChars * utf8.UTFMax
	}
	return math.MaxInt
}

func hashString(s string) [32]byte {
	if len(s) <= 1024 {
		var buf [1024]byte
		n := copy(buf[:], s)
		return sha256.Sum256(buf[:n])
	}
	h := sha256.New()
	var buf [4096]byte
	for off := 0; off < len(s); off += len(buf) {
		n := copy(buf[:], s[off:])
		_, _ = h.Write(buf[:n])
	}
	var sum [32]byte
	h.Sum(sum[:0])
	return sum
}
