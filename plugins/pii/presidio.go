package pii

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/sync/errgroup"
	"golang.org/x/sync/semaphore"

	"github.com/ahmedabdou14/o2router/internal/egress"
)

const (
	defaultPresidioTimeout     = 5 * time.Second
	defaultPresidioConcurrency = 4
	defaultPresidioMaxInFlight = 16
	defaultPresidioPartChars   = 8000
	presidioOverlap            = 100
	presidioMaxAnswerBytes     = 1 << 20
	presidioMaxBatchTexts      = 64
	presidioTenantShare        = 4
)

// PresidioConfig configures a Presidio HTTP Analyzer supporting arbitrary language -> URL mappings.
type PresidioConfig struct {
	Endpoints       map[string]string `json:"endpoints" yaml:"endpoints"`
	DefaultLanguage string            `json:"default_language,omitempty" yaml:"default_language,omitempty"`
	Timeout         time.Duration     `json:"timeout,omitempty" yaml:"timeout,omitempty"`
	Concurrency     int               `json:"concurrency,omitempty" yaml:"concurrency,omitempty"`
	MaxInFlight     int               `json:"max_in_flight,omitempty" yaml:"max_in_flight,omitempty"`
	PartChars       int               `json:"part_chars,omitempty" yaml:"part_chars,omitempty"`
}

type tenantSlots struct {
	slots *semaphore.Weighted
	users int
}

type presidioEndpoint struct {
	lang         string
	url          string
	supportedURL string
	client       *http.Client
	slots        *semaphore.Weighted
	perTenant    int64
	mu           sync.Mutex
	tenants      map[string]*tenantSlots

	supportedMu sync.Mutex
	supported   map[Entity]bool
}

// errPresidioUnsupported means an endpoint answered but does not support a
// requested entity. Presidio only logs a warning for unknown entity names and
// detects nothing, so this must stop the request instead.
var errPresidioUnsupported = errors.New("presidio does not support entity")

// PresidioAnalyzer calls one or more Presidio Analyzer HTTP services mapped by language code.
type PresidioAnalyzer struct {
	defaultLang string
	timeout     time.Duration
	concurrency int
	partChars   int
	endpoints   map[string]*presidioEndpoint
}

// NewPresidioAnalyzer validates cfg and creates a PresidioAnalyzer.
func NewPresidioAnalyzer(cfg PresidioConfig, client *http.Client) (*PresidioAnalyzer, error) {
	if len(cfg.Endpoints) == 0 {
		return nil, errors.New("pii: presidio requires at least one language endpoint")
	}
	if client == nil {
		var err error
		client, err = egress.NewClient(egress.ApplyOperator(egress.Options{}, defaultPresidioTimeout+time.Second))
		if err != nil {
			return nil, err
		}
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = defaultPresidioTimeout
	}
	conc := cfg.Concurrency
	if conc <= 0 {
		conc = defaultPresidioConcurrency
	}
	maxInFlight := cfg.MaxInFlight
	if maxInFlight <= 0 {
		maxInFlight = defaultPresidioMaxInFlight
	}
	partChars := cfg.PartChars
	if partChars <= 0 {
		partChars = defaultPresidioPartChars
	}

	eps := make(map[string]*presidioEndpoint, len(cfg.Endpoints))
	for rawLang, rawURL := range cfg.Endpoints {
		lang := strings.ToLower(strings.TrimSpace(rawLang))
		base := strings.TrimRight(strings.TrimSpace(rawURL), "/")
		if lang == "" || base == "" {
			return nil, errors.New("pii: presidio endpoints require non-empty language and URL")
		}
		base = strings.TrimSuffix(base, "/analyze")
		eps[lang] = &presidioEndpoint{
			lang:         lang,
			url:          base + "/analyze",
			supportedURL: base + "/supportedentities?language=" + url.QueryEscape(lang),
			client:       client,
			slots:        semaphore.NewWeighted(int64(maxInFlight)),
			perTenant:    max(int64(maxInFlight)/presidioTenantShare, 1),
			tenants:      map[string]*tenantSlots{},
		}
	}

	defLang := strings.ToLower(strings.TrimSpace(cfg.DefaultLanguage))
	if defLang == "" {
		if _, hasEN := eps["en"]; hasEN {
			defLang = "en"
		} else {
			keys := slices.Sorted(maps.Keys(eps))
			defLang = keys[0]
		}
	}
	if _, ok := eps[defLang]; !ok {
		return nil, fmt.Errorf("pii: default_language %q has no matching endpoint", defLang)
	}

	return &PresidioAnalyzer{
		defaultLang: defLang,
		timeout:     timeout,
		concurrency: conc,
		partChars:   partChars,
		endpoints:   eps,
	}, nil
}

func (a *PresidioAnalyzer) Name() string { return backendPresidio }

// checkEntities asks every endpoint whether it supports entities. The error
// wraps errPresidioUnsupported when an endpoint answered no, and is a transport
// error when one could not be asked.
func (a *PresidioAnalyzer) checkEntities(ctx context.Context, entities []Entity) error {
	ctx, cancel := context.WithTimeout(ctx, a.timeout)
	defer cancel()
	var g errgroup.Group
	for _, ep := range a.endpoints {
		g.Go(func() error { return ep.checkSupported(ctx, entities) })
	}
	return g.Wait()
}

// checkSupported loads the endpoint's supported entities once, then fails when
// one of entities is missing.
func (ep *presidioEndpoint) checkSupported(ctx context.Context, entities []Entity) error {
	ep.supportedMu.Lock()
	defer ep.supportedMu.Unlock()
	if ep.supported == nil {
		supported, err := ep.fetchSupported(ctx)
		if err != nil {
			return err
		}
		ep.supported = supported
	}
	var missing []string
	for _, e := range entities {
		if !ep.supported[e] {
			missing = append(missing, string(e))
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("%w for language %q: %s", errPresidioUnsupported, ep.lang, strings.Join(missing, ", "))
	}
	return nil
}

func (ep *presidioEndpoint) fetchSupported(ctx context.Context) (map[Entity]bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ep.supportedURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := ep.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("list presidio %s entities: %w", ep.lang, err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := egress.ReadAllLimit(resp.Body, presidioMaxAnswerBytes)
	if err != nil {
		return nil, fmt.Errorf("read presidio %s entities: %w", ep.lang, err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("list presidio %s entities: status %d", ep.lang, resp.StatusCode)
	}
	var names []Entity
	if err := json.Unmarshal(body, &names); err != nil {
		return nil, fmt.Errorf("decode presidio %s entities: %w", ep.lang, err)
	}
	supported := make(map[Entity]bool, len(names))
	for _, n := range names {
		supported[n] = true
	}
	return supported, nil
}

type textChunk struct {
	text  string
	start int
}

type chunkPiece struct {
	textIdx int
	chunk   textChunk
}

type analyzeBatch struct {
	lang   string
	pieces []chunkPiece
}

func (a *PresidioAnalyzer) Analyze(ctx context.Context, tenant string, texts []string, entities []Entity) ([][]Span, error) {
	if len(texts) == 0 {
		return nil, nil
	}
	callCtx, cancel := context.WithTimeout(ctx, a.timeout)
	defer cancel()

	batches := a.buildBatches(texts)
	results := make([][][]Span, len(batches))
	g, gctx := errgroup.WithContext(callCtx)
	g.SetLimit(a.concurrency)
	for i, b := range batches {
		g.Go(func() error {
			spans, err := a.runBatch(gctx, tenant, b, entities)
			results[i] = spans
			return err
		})
	}
	if err := g.Wait(); err != nil {
		return nil, err
	}

	out := make([][]Span, len(texts))
	for i, b := range batches {
		for j, piece := range b.pieces {
			out[piece.textIdx] = append(out[piece.textIdx], results[i][j]...)
		}
	}
	for i := range out {
		out[i] = resolveSpans(out[i])
	}
	return out, nil
}

type detectedScripts struct {
	latin    bool
	arabic   bool
	cyrillic bool
	han      bool
}

func scanScripts(text string) detectedScripts {
	var s detectedScripts
	for _, r := range text {
		switch {
		case r < utf8.RuneSelf:
			if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') {
				s.latin = true
			}
		case unicode.Is(unicode.Arabic, r) && unicode.IsLetter(r):
			s.arabic = true
		case unicode.Is(unicode.Cyrillic, r):
			s.cyrillic = true
		case unicode.Is(unicode.Han, r):
			s.han = true
		case unicode.Is(unicode.Latin, r):
			s.latin = true
		}
	}
	return s
}

func (a *PresidioAnalyzer) routeLanguages(text string) []string {
	if len(a.endpoints) == 1 {
		return []string{a.defaultLang}
	}
	s := scanScripts(text)
	var langs []string
	addIfConfigured := func(code string) {
		if _, ok := a.endpoints[code]; ok && !slices.Contains(langs, code) {
			langs = append(langs, code)
		}
	}
	if s.arabic {
		addIfConfigured("ar")
	}
	if s.cyrillic {
		addIfConfigured("ru")
	}
	if s.han {
		addIfConfigured("zh")
	}
	if s.latin {
		addIfConfigured(a.defaultLang)
		addIfConfigured("en")
	}
	if len(langs) == 0 {
		langs = append(langs, a.defaultLang)
	}
	return langs
}

func (a *PresidioAnalyzer) buildBatches(texts []string) []analyzeBatch {
	var out []analyzeBatch
	open := map[string]int{}
	size := map[string]int{}
	for i, text := range texts {
		for _, ch := range splitText(text, a.partChars) {
			n := utf8.RuneCountInString(ch.text)
			for _, lang := range a.routeLanguages(ch.text) {
				at, ok := open[lang]
				if !ok || size[lang]+n > a.partChars || len(out[at].pieces) == presidioMaxBatchTexts {
					out = append(out, analyzeBatch{lang: lang})
					at = len(out) - 1
					size[lang] = 0
					open[lang] = at
				}
				out[at].pieces = append(out[at].pieces, chunkPiece{textIdx: i, chunk: ch})
				size[lang] += n
			}
		}
	}
	return out
}

type presidioReq struct {
	Text     []string `json:"text"`
	Language string   `json:"language"`
	Entities []Entity `json:"entities,omitempty"`
}

type presidioSpan struct {
	EntityType Entity  `json:"entity_type"`
	Start      int     `json:"start"`
	End        int     `json:"end"`
	Score      float64 `json:"score"`
}

func (a *PresidioAnalyzer) runBatch(ctx context.Context, tenant string, b analyzeBatch, entities []Entity) ([][]Span, error) {
	ep := a.endpoints[b.lang]
	if ep == nil {
		return nil, fmt.Errorf("%w: no presidio endpoint for language %q", ErrUnavailable, b.lang)
	}
	if err := ep.checkSupported(ctx, entities); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	release, err := ep.acquire(ctx, tenant)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	defer release()

	texts := make([]string, len(b.pieces))
	for i, p := range b.pieces {
		texts[i] = p.chunk.text
	}
	body, err := json.Marshal(presidioReq{Text: texts, Language: b.lang, Entities: entities})
	if err != nil {
		return nil, fmt.Errorf("%w: marshal request: %w", ErrUnavailable, err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, ep.url, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("%w: build request: %w", ErrUnavailable, err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := ep.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: call presidio %s: %w", ErrUnavailable, b.lang, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, presidioMaxAnswerBytes))
		return nil, fmt.Errorf("%w: presidio %s answered %d", ErrUnavailable, b.lang, resp.StatusCode)
	}

	rawBody, err := egress.ReadAllLimit(resp.Body, presidioMaxAnswerBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: read presidio %s response: %w", ErrUnavailable, b.lang, err)
	}

	batchSpans, err := decodePresidioResponse(rawBody, len(texts))
	if err != nil {
		return nil, fmt.Errorf("%w: decode presidio %s response: %w", ErrUnavailable, b.lang, err)
	}
	if len(batchSpans) != len(texts) {
		return nil, fmt.Errorf("%w: presidio %s returned %d lists for %d texts", ErrUnavailable, b.lang, len(batchSpans), len(texts))
	}

	out := make([][]Span, len(b.pieces))
	for i, piece := range b.pieces {
		spans, err := convertPresidioSpans(piece.chunk, batchSpans[i], entities)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
		}
		out[i] = spans
	}
	return out, nil
}

// decodePresidioResponse parses either a batch response ([][]presidioSpan) or a
// single-text Presidio response ([]presidioSpan when textCount == 1).
func decodePresidioResponse(rawBody []byte, textCount int) ([][]presidioSpan, error) {
	var batchSpans [][]presidioSpan
	err := json.Unmarshal(rawBody, &batchSpans)
	if err == nil {
		return batchSpans, nil
	}
	if textCount != 1 {
		return nil, err
	}
	var single []presidioSpan
	if err2 := json.Unmarshal(rawBody, &single); err2 != nil {
		return nil, err
	}
	return [][]presidioSpan{single}, nil
}

func (ep *presidioEndpoint) acquire(ctx context.Context, tenant string) (func(), error) {
	if tenant == "" {
		tenant = "default"
	}
	ep.mu.Lock()
	ts := ep.tenants[tenant]
	if ts == nil {
		ts = &tenantSlots{slots: semaphore.NewWeighted(ep.perTenant)}
		ep.tenants[tenant] = ts
	}
	ts.users++
	ep.mu.Unlock()

	leave := func() {
		ep.mu.Lock()
		ts.users--
		if ts.users == 0 {
			delete(ep.tenants, tenant)
		}
		ep.mu.Unlock()
	}

	if err := ts.slots.Acquire(ctx, 1); err != nil {
		leave()
		return nil, err
	}
	if err := ep.slots.Acquire(ctx, 1); err != nil {
		ts.slots.Release(1)
		leave()
		return nil, err
	}
	return func() {
		ep.slots.Release(1)
		ts.slots.Release(1)
		leave()
	}, nil
}

func convertPresidioSpans(c textChunk, got []presidioSpan, entities []Entity) ([]Span, error) {
	if len(got) == 0 {
		return nil, nil
	}
	offsets := runeOffsets(c.text)
	spans := make([]Span, len(got))
	for i, g := range got {
		if g.Start < 0 || g.End <= g.Start || g.End >= len(offsets) {
			return nil, errors.New("presidio returned out-of-range span offsets")
		}
		if len(entities) > 0 && !slices.Contains(entities, g.EntityType) {
			return nil, fmt.Errorf("presidio returned unrequested entity %q", g.EntityType)
		}
		spans[i] = Span{
			Entity: g.EntityType,
			Start:  c.start + offsets[g.Start],
			End:    c.start + offsets[g.End],
			Score:  g.Score,
		}
	}
	return spans, nil
}

func splitText(text string, limit int) []textChunk {
	var chunks []textChunk
	start := 0
	for utf8.RuneCountInString(text[start:]) > limit {
		window := text[start:]
		end := byteOfRune(window, limit)
		cut := lastSentenceEnd(window[:end])
		if cut == 0 {
			cut = strings.LastIndexAny(window[:end], " \t") + 1
		}
		if cut == 0 {
			cut = end
		}
		chunks = append(chunks, textChunk{text: window[:cut], start: start})
		next := start + cut
		if back := overlapStart(window[:cut]); back > 0 {
			next = start + back
		}
		start = next
	}
	return append(chunks, textChunk{text: text[start:], start: start})
}

func overlapStart(s string) int {
	n := utf8.RuneCountInString(s)
	repeat := min(presidioOverlap, n/2)
	if repeat == 0 {
		return 0
	}
	back := byteOfRune(s, n-repeat)
	if space := strings.IndexAny(s[back:], " \t\n"); space >= 0 && back+space+1 < len(s) {
		back += space + 1
	}
	return back
}

func lastSentenceEnd(s string) int {
	for i := len(s) - 1; i > 0; i-- {
		switch s[i] {
		case '\n':
			return i + 1
		case ' ':
			if r, _ := utf8.DecodeLastRuneInString(s[:i]); strings.ContainsRune(".!?؟", r) {
				return i + 1
			}
		}
	}
	return 0
}

func byteOfRune(s string, n int) int {
	for i := range s {
		if n == 0 {
			return i
		}
		n--
	}
	return len(s)
}

func runeOffsets(s string) []int {
	offsets := make([]int, 0, len(s)+1)
	for i := range s {
		offsets = append(offsets, i)
	}
	return append(offsets, len(s))
}

// localFirstAnalyzer detects local entities in-process and sends only the rest
// (names, places) to remote, so pattern entities work in every language and
// never leave the gateway.
type localFirstAnalyzer struct {
	local  *RegexAnalyzer
	remote Analyzer
}

func (a *localFirstAnalyzer) Name() string { return a.remote.Name() }

func (a *localFirstAnalyzer) Analyze(ctx context.Context, tenant string, texts []string, entities []Entity) ([][]Span, error) {
	local, remote := splitLocalEntities(entities)
	out := make([][]Span, len(texts))
	if len(remote) > 0 {
		spans, err := a.remote.Analyze(ctx, tenant, texts, remote)
		if err != nil {
			return nil, err
		}
		copy(out, spans)
	}
	if len(local) > 0 {
		spans, err := a.local.Analyze(ctx, tenant, texts, local)
		if err != nil {
			return nil, err
		}
		for i := range out {
			out[i] = resolveSpans(append(out[i], spans[i]...))
		}
	}
	return out, nil
}

func splitLocalEntities(entities []Entity) (local, remote []Entity) {
	for _, e := range entities {
		if isLocalEntity(e) {
			local = append(local, e)
		} else {
			remote = append(remote, e)
		}
	}
	return local, remote
}
