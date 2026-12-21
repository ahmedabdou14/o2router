package pii_test

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"

	"github.com/ahmedabdou14/o2router/plugins/pii"
)

func maskPrompt(t *testing.T, p *pii.Plugin, prompt string) (string, *schemas.LLMPluginShortCircuit) {
	t.Helper()
	req := &schemas.BifrostRequest{
		RequestType: schemas.ChatCompletionRequest,
		ChatRequest: &schemas.BifrostChatRequest{
			Input: []schemas.ChatMessage{{
				Role:    schemas.ChatMessageRoleUser,
				Content: &schemas.ChatMessageContent{ContentStr: &prompt},
			}},
		},
	}
	_, sc, err := p.PreLLMHook(schemas.NewBifrostContext(context.Background(), schemas.NoDeadline), req)
	if err != nil {
		t.Fatalf("PreLLMHook: %v", err)
	}
	return prompt, sc
}

func TestNew_RejectsEntitiesNobodyDetects(t *testing.T) {
	t.Parallel()
	srv := presidioServer(t, []pii.Entity{pii.EntityPerson, "US_SSN"}, func(http.ResponseWriter, *http.Request) {})
	cases := []struct {
		name    string
		cfg     pii.Config
		wantErr string
	}{
		{"regex_person", pii.Config{Entities: []pii.Entity{pii.EntityEmail, pii.EntityPerson}}, "PERSON"},
		{"regex_typo", pii.Config{Entities: []pii.Entity{"EMAIL"}}, "EMAIL"},
		{"presidio_only_local", pii.Config{Backend: "presidio", PresidioURLs: map[string]string{"en": srv.URL}, Entities: []pii.Entity{pii.EntitySSN}}, "no entity to send"},
		{"presidio_unsupported", pii.Config{Backend: "presidio", PresidioURLs: map[string]string{"en": srv.URL}, Entities: []pii.Entity{pii.EntityPerson, pii.EntityLocation}}, "LOCATION"},
		{"presidio_native_name", pii.Config{Backend: "presidio", PresidioURLs: map[string]string{"en": srv.URL}, Entities: []pii.Entity{pii.EntityPerson, "US_SSN", pii.EntitySSN}}, ""},
		{"presidio_unreachable", pii.Config{Backend: "presidio", PresidioURLs: map[string]string{"en": "http://127.0.0.1:1"}, Entities: []pii.Entity{pii.EntityPerson}}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := pii.New(tc.cfg, srv.Client(), slog.New(slog.DiscardHandler))
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("pii.New: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("pii.New error = %v, want one naming %q", err, tc.wantErr)
			}
		})
	}
}

// TestPresidio_PatternEntitiesStayLocal pins the sovereign profile's setup:
// Presidio gets only the NER entities, and the pattern entities are masked in
// process even in Arabic text with Arabic-Indic digits.
func TestPresidio_PatternEntitiesStayLocal(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	var sent [][]pii.Entity
	srv := presidioServer(t, []pii.Entity{pii.EntityPerson, pii.EntityLocation}, func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Text     []string     `json:"text"`
			Entities []pii.Entity `json:"entities"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		mu.Lock()
		sent = append(sent, req.Entities)
		mu.Unlock()
		resp := make([][]map[string]any, len(req.Text))
		for i, txt := range req.Text {
			runes := []rune(txt)
			name := []rune("أحمد")
			for at := range runes {
				if at+len(name) <= len(runes) && string(runes[at:at+len(name)]) == string(name) {
					resp[i] = append(resp[i], map[string]any{"entity_type": "PERSON", "start": at, "end": at + len(name), "score": 0.9})
				}
			}
		}
		_ = json.NewEncoder(w).Encode(resp)
	})
	p, err := pii.New(pii.Config{
		Backend:      "presidio",
		PresidioURLs: map[string]string{"en": srv.URL, "ar": srv.URL},
		Entities: []pii.Entity{
			pii.EntityPerson, pii.EntityLocation, pii.EntityEmail, pii.EntityCreditCard,
			pii.EntitySSN,
		},
	}, srv.Client(), slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatalf("pii.New: %v", err)
	}

	prompt := "أحمد يدفع بالبطاقة ٤١١١ ١١١١ ١١١١ ١١١١، SSN 123-45-6789"
	got, sc := maskPrompt(t, p, prompt)
	if sc != nil {
		t.Fatalf("short circuit: %+v", sc.Error)
	}
	want := "<PERSON_1> يدفع بالبطاقة <CREDIT_CARD_1>، SSN <SSN_1>"
	if got != want {
		t.Fatalf("masked prompt:\n got %q\nwant %q", got, want)
	}
	mu.Lock()
	defer mu.Unlock()
	for _, entities := range sent {
		if !slices.Equal(entities, []pii.Entity{pii.EntityPerson, pii.EntityLocation}) {
			t.Fatalf("presidio was asked for %v, want only PERSON and LOCATION", entities)
		}
	}
}

// TestPresidio_CheckedBeforeFirstUse covers a Presidio that was down at
// startup: the first request checks the entity list and fails closed when the
// endpoint cannot detect a configured entity.
func TestPresidio_CheckedBeforeFirstUse(t *testing.T) {
	t.Parallel()
	var up atomic.Bool
	var analyzed atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("GET /supportedentities", func(w http.ResponseWriter, _ *http.Request) {
		if !up.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_ = json.NewEncoder(w).Encode([]pii.Entity{pii.EntityLocation})
	})
	mux.HandleFunc("POST /analyze", func(w http.ResponseWriter, _ *http.Request) {
		analyzed.Add(1)
		_, _ = w.Write([]byte("[[]]"))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	p, err := pii.New(pii.Config{
		Backend:      "presidio",
		PresidioURLs: map[string]string{"en": srv.URL},
		Entities:     []pii.Entity{pii.EntityPerson},
	}, srv.Client(), slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatalf("pii.New with presidio down: %v", err)
	}
	up.Store(true)
	_, sc := maskPrompt(t, p, "Alice wrote this.")
	if sc == nil || sc.Error == nil || sc.Error.StatusCode == nil || *sc.Error.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("want 503 pii_unavailable, got %+v", sc)
	}
	if analyzed.Load() != 0 {
		t.Fatal("analyze ran although the endpoint cannot detect PERSON")
	}
}

// TestRegexAnalyzer_NonASCIIDigitsAndSeparators covers values a model reads as
// plain digits that ASCII-only patterns used to miss.
func TestRegexAnalyzer_NonASCIIDigitsAndSeparators(t *testing.T) {
	t.Parallel()
	an := pii.NewRegexAnalyzer()
	cases := []struct {
		name   string
		entity pii.Entity
		value  string
	}{
		{"arabic_indic_card", pii.EntityCreditCard, "٤١١١ ١١١١ ١١١١ ١١١١"},
		{"eastern_arabic_indic_card", pii.EntityCreditCard, "۴۱۱۱-۱۱۱۱-۱۱۱۱-۱۱۱۱"},
		{"fullwidth_card", pii.EntityCreditCard, "４１１１－１１１１－１１１１－１１１１"},
		{"devanagari_card", pii.EntityCreditCard, "४१११ ११११ ११११ ११११"},
		{"nbsp_card", pii.EntityCreditCard, "4111\u00a01111\u00a01111\u00a01111"},
		{"zero_width_card", pii.EntityCreditCard, "4111\u200b1111\u200b1111\u200b1111"},
		{"en_dash_ssn", pii.EntitySSN, "123\u201345\u20136789"},
		{"arabic_indic_ssn", pii.EntitySSN, "١٢٣-٤٥-٦٧٨٩"},
		{"fullwidth_email", pii.EntityEmail, "ａｌｉｃｅ＠ｅｘａｍｐｌｅ．ｃｏｍ"},
		{"arabic_indic_phone", pii.EntityPhone, "+٩٧٤ ٥٥١٢ ٣٤٥٦"},
		{"arabic_indic_ip", pii.EntityIPAddress, "١٩٢.١٦٨.١.٤٢"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			text := "مرحبا " + tc.value + " شكرا"
			res, err := an.Analyze(context.Background(), "t", []string{text}, []pii.Entity{tc.entity})
			if err != nil {
				t.Fatal(err)
			}
			if len(res[0]) != 1 {
				t.Fatalf("want one %s span in %q, got %+v", tc.entity, text, res[0])
			}
			if got := text[res[0][0].Start:res[0][0].End]; got != tc.value {
				t.Fatalf("span = %q, want %q", got, tc.value)
			}
		})
	}
}

// TestSecretScanner_ImportedTokenRules checks a few Betterleaks token formats
// end to end, short and past the RE2 size gate, and that only the secret part
// is masked.
func TestSecretScanner_ImportedTokenRules(t *testing.T) {
	t.Parallel()
	an := pii.NewRegexAnalyzer()
	tokens := []string{
		"glpat-" + "x7Kq2Lm9Pw4Rt7Yv1Nb5",
		"shpat_" + "0a1b2c3d4e5f60718293a4b5c6d7e8f9",
		"lin_api_" + "Zx8Kq2Lm9Pw4Rt7Yv1Nb5Hc3Df6Gh8Jk0Lm2Np4Q",
		"pplx-" + "Zx8Kq2Lm9Pw4Rt7Yv1Nb5Hc3Df6Gh8Jk0Lm2Np4Qr6St8Uvw",
		"dop_v1_" + strings.Repeat("9f2c4e6a8b0d1f3e", 4),
	}
	for _, pad := range []int{0, 4096} {
		for _, tok := range tokens {
			text := strings.Repeat("filler text ", pad/12) + "export TOKEN='" + tok + "' # rotate"
			res, err := an.Analyze(context.Background(), "t", []string{text}, []pii.Entity{pii.EntityProviderAPIKey})
			if err != nil {
				t.Fatal(err)
			}
			if len(res[0]) != 1 || text[res[0][0].Start:res[0][0].End] != tok {
				t.Errorf("pad %d: want exactly %q masked, got %+v", pad, tok, res[0])
			}
		}
	}
	placeholder := "glpat-" + "xxxxxxxxxxxxxxxxxxxx"
	res, _ := an.Analyze(context.Background(), "t", []string{"token " + placeholder}, []pii.Entity{pii.EntityProviderAPIKey})
	if len(res[0]) != 0 {
		t.Errorf("placeholder token was masked: %+v", res[0])
	}
}
