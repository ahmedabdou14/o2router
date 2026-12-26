package limits

import (
	"math"
	"slices"
	"sync"
	"time"
)

const aimdFull = 1000

// aimdSettings is the AIMD controller's integer configuration.
// Multipliers are thousandths: 1000 is full headroom.
type aimdSettings struct {
	floor int
	step  int
	cool  time.Duration
	every time.Duration
}

type aimdState struct {
	milli   int
	updated time.Time
	cool    time.Time
	hits    int64
}

// pressure tracks per provider and model admission headroom.
type pressure struct {
	mu       sync.Mutex
	settings aimdSettings
	buckets  map[string]*aimdState
}

func newPressure(s aimdSettings) *pressure {
	return &pressure{settings: s, buckets: map[string]*aimdState{}}
}

func pressureKey(provider, model string) string {
	return provider + "\x00" + model
}

func (p *pressure) bucket(provider, model string) *aimdState {
	k := pressureKey(provider, model)
	b := p.buckets[k]
	if b == nil {
		b = &aimdState{milli: aimdFull}
		p.buckets[k] = b
	}
	return b
}

// milli returns the current headroom after additive recovery.
func (p *pressure) milli(provider, model string, now time.Time) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	b := p.buckets[pressureKey(provider, model)]
	if b == nil {
		return aimdFull
	}
	b.milli, b.updated = recoverMilli(b.milli, b.updated, now, p.settings.every, p.settings.step)
	return b.milli
}

// observe429 halves headroom unless the bucket is inside its cooldown.
// A full multiplier ignores the cooldown so the first 429 still halves.
func (p *pressure) observe429(provider, model string, now time.Time) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	b := p.bucket(provider, model)
	b.milli, b.updated, b.cool = tighten(b.milli, b.updated, b.cool, now, p.settings)
	b.hits++
	return b.milli
}

// adopt replaces the cached multiplier with one read from a shared store.
func (p *pressure) adopt(provider, model string, milli int, updated, cool time.Time, hits int64) {
	if milli < 1 {
		milli = 1
	}
	if milli > aimdFull {
		milli = aimdFull
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	b := p.bucket(provider, model)
	b.milli = milli
	b.updated = updated
	b.cool = cool
	if hits > b.hits {
		b.hits = hits
	}
}

func tighten(milli int, updated, cool, now time.Time, s aimdSettings) (int, time.Time, time.Time) {
	// A 429 inside the cooldown neither halves again nor gives headroom back.
	if milli < aimdFull && now.Before(cool) {
		return milli, updated, cool
	}
	milli, _ = recoverMilli(milli, updated, now, s.every, s.step)
	floor := min(max(s.floor, 1), aimdFull-1)
	return max(milli/2, floor), now, now.Add(s.cool)
}

// recoverMilli adds one step per clean interval and moves updated forward by
// the intervals it consumed, so a later call does not count them again.
func recoverMilli(milli int, updated, now time.Time, every time.Duration, step int) (int, time.Time) {
	if milli >= aimdFull || every <= 0 || step <= 0 || updated.IsZero() || !now.After(updated) {
		return milli, updated
	}
	steps := int(now.Sub(updated) / every)
	if steps <= 0 {
		return milli, updated
	}
	milli = min(aimdFull, milli+steps*step)
	return milli, updated.Add(time.Duration(steps) * every)
}

type pressureBucket struct {
	Provider string
	Model    string
	Milli    int
	Hits     int64
}

func (p *pressure) bucketsAt(now time.Time) []pressureBucket {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]pressureBucket, 0, len(p.buckets))
	for key, b := range p.buckets {
		milli, updated := recoverMilli(b.milli, b.updated, now, p.settings.every, p.settings.step)
		b.milli, b.updated = milli, updated
		provider, model, _ := splitPressureKey(key)
		out = append(out, pressureBucket{Provider: provider, Model: model, Milli: milli, Hits: b.hits})
	}
	slices.SortFunc(out, func(a, b pressureBucket) int {
		if a.Provider != b.Provider {
			if a.Provider < b.Provider {
				return -1
			}
			return 1
		}
		if a.Model < b.Model {
			return -1
		}
		if a.Model > b.Model {
			return 1
		}
		return 0
	})
	return out
}

func splitPressureKey(key string) (string, string, bool) {
	for i := range len(key) {
		if key[i] == 0 {
			return key[:i], key[i+1:], true
		}
	}
	return key, "", false
}

func scaleScopes(scopes []ScopeLimit, milli int) []ScopeLimit {
	if milli >= aimdFull {
		return scopes
	}
	if milli < 1 {
		milli = 1
	}
	out := make([]ScopeLimit, len(scopes))
	for i, s := range scopes {
		out[i] = s
		out[i].Windows = slices.Clone(s.Windows)
		out[i].RequestsPerMinute = scaleMilli(s.RequestsPerMinute, milli)
		out[i].TokensPerMinute = scaleMilli(s.TokensPerMinute, milli)
		out[i].MaxInFlight = scaleMilli(s.MaxInFlight, milli)
	}
	return out
}

func scaleMilli(n, milli int) int {
	if n <= 0 || milli >= aimdFull {
		return n
	}
	if milli < 1 {
		milli = 1
	}
	v := n * milli / aimdFull
	if v < 1 {
		return 1
	}
	return v
}

func roundMilli(milli int) float64 {
	return math.Round(float64(milli)) / aimdFull
}
