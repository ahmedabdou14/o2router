package limits

import (
	"slices"
	"testing"
	"time"
)

func TestParseAdmitReply(t *testing.T) {
	scopes := []ScopeLimit{
		{Scope: "vk", RequestsPerMinute: 3, Windows: []WindowLimit{{Window: WindowDay, MaxTokens: 10}}},
		{Scope: "team", Windows: []WindowLimit{{Window: WindowDay, MaxRequests: 10}}},
		{Scope: "vk", MaxInFlight: 1, Windows: []WindowLimit{{Window: "monthly", LimitMicroUSD: 50}}},
	}
	idx := []int{0, 2}
	sub := pick(scopes, idx)
	day := time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC).UnixMilli()
	month := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC).UnixMilli()
	reply := []any{int64(0), "", int64(0), []any{int64(10), int64(0)}, []any{day, month}}
	cases := []struct {
		name string
		res  any
		ok   bool
		ref  *Refusal
	}{
		{"admitted", reply, true, nil},
		{"per-minute refusal", []any{int64(1), "requests", int64(2500), int64(0)}, true, &Refusal{Scope: "vk", Kind: KindRequests, RetryAfter: 2500 * time.Millisecond}},
		{"quota refusal", []any{int64(1), "tokens", int64(2000), int64(1)}, true, &Refusal{Scope: "vk", Kind: KindTokens, Window: WindowDay, RetryAfter: 2 * time.Second}},
		{"wrong envelope", nil, false, nil},
		{"window in a different scope", []any{int64(1), "tokens", int64(1000), int64(2)}, false, nil},
		{"disabled budget", []any{int64(1), "budget_exceeded", int64(1000), int64(1)}, false, nil},
		{"zero wait", []any{int64(1), "requests", int64(0), int64(0)}, false, nil},
		{"wait longer than quota window", []any{int64(1), "tokens", (24 * time.Hour).Milliseconds() + 1, int64(1)}, false, nil},
		{"invalid admission marker", []any{reply[0], nil, reply[2], reply[3], reply[4]}, false, nil},
		{"zero active expiry", []any{reply[0], reply[1], reply[2], []any{int64(0), int64(0)}, reply[4]}, false, nil},
		{"misaligned day", []any{reply[0], reply[1], reply[2], reply[3], []any{day + 1, month}}, false, nil},
		{"nonoverlapping windows", []any{reply[0], reply[1], reply[2], reply[3], []any{day, int64(0)}}, false, nil},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			held := Held{windows: []int64{0, 20, 0}, windowStarts: []int64{0, 25, 0}}
			ref, ok := parseAdmitReply(tt.res, &held, scopes, idx, sub)
			if ok != tt.ok || (ref == nil) != (tt.ref == nil) || (ref != nil && *ref != *tt.ref) {
				t.Fatalf("parseAdmitReply = %+v, %t; want %+v, %t", ref, ok, tt.ref, tt.ok)
			}
			wantExpiries, wantStarts := []int64{0, 20, 0}, []int64{0, 25, 0}
			if tt.ok && tt.ref == nil {
				wantExpiries, wantStarts = []int64{10, 20, 0}, []int64{day, 25, month}
			}
			if !slices.Equal(held.windows, wantExpiries) || !slices.Equal(held.windowStarts, wantStarts) {
				t.Fatalf("held = %v, %v; want %v, %v", held.windows, held.windowStarts, wantExpiries, wantStarts)
			}
		})
	}
}
