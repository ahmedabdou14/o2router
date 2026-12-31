package limits

import (
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
)

// leaseMode is one Valkey script path that stores in-flight leases in a shared sorted set.
type leaseMode struct {
	name      string
	opts      ValkeyOptions
	inFlight  int
	protected bool
}

func (m leaseMode) scope() ScopeLimit {
	s := ScopeLimit{Scope: "vk", ID: "cap", MaxInFlight: m.inFlight}
	if m.protected {
		s.priority = &callPriority{Tier: "interactive", Protected: true, FloorPercent: 90}
	}
	return s
}

func leaseModes() []leaseMode {
	return []leaseMode{
		{name: "flat", inFlight: 2},
		{name: "rolling", inFlight: 2, opts: ValkeyOptions{Rolling: true, RollingSpan: 61 * time.Second}},
		{name: "priority", inFlight: 3, protected: true, opts: ValkeyOptions{PriorityOn: true}},
	}
}

// leaseFixture is a Valkey store on a frozen miniredis clock with renewal stopped,
// so a test can interleave settlement and refresh itself.
type leaseFixture struct {
	mr     *miniredis.Miniredis
	st     *ValkeyStore
	clock  *syncClock
	scopes []ScopeLimit
}

func newLeaseFixture(t *testing.T, mode leaseMode) *leaseFixture {
	t.Helper()
	start := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	mr := miniredis.RunT(t)
	mr.SetTime(start)
	mr.ClockTTL(true)
	clock := newSyncClock(start)
	opts := mode.opts
	opts.Lease = 30 * time.Second
	opts.MaxHold = 36 * time.Second
	opts.Now = clock.Now
	return &leaseFixture{
		mr: mr, st: newStoppedLeaseStore(t, mr, opts), clock: clock, scopes: []ScopeLimit{mode.scope()},
	}
}

func newStoppedLeaseStore(t *testing.T, mr *miniredis.Miniredis, opts ValkeyOptions) *ValkeyStore {
	t.Helper()
	rdb := NewTestValkeyClient(t, mr)
	st := NewValkeyStore(rdb, rdb.Close, opts, discardLog())
	st.stopRenewal()
	<-st.done
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func (f *leaseFixture) advance(d time.Duration) {
	f.clock.Advance(d)
	f.mr.SetTime(f.clock.Now())
}

func (f *leaseFixture) admit(t *testing.T, id string) Held {
	t.Helper()
	held, ref := f.st.Admit(t.Context(), "tenant", id, f.scopes, 0)
	if ref != nil || held.member == "" {
		t.Fatalf("admit %s: held %+v refusal %+v", id, held, ref)
	}
	return held
}

func (f *leaseFixture) slot(t *testing.T, member string) openSlot {
	t.Helper()
	f.st.mu.Lock()
	slot, ok := f.st.open[member]
	f.st.mu.Unlock()
	if !ok {
		t.Fatalf("lease %s is not tracked", member)
	}
	return slot
}

func (f *leaseFixture) tracked(member string) bool {
	f.st.mu.Lock()
	_, ok := f.st.open[member]
	f.st.mu.Unlock()
	return ok
}

// refresh runs the renewal that already passed the local open check, which is
// the race a settlement on this replica or another can win first.
func (f *leaseFixture) refresh(t *testing.T, slot openSlot) {
	t.Helper()
	closed, err := f.st.renewOne(t.Context(), slot)
	if closed || err != nil {
		t.Fatalf("refresh closed=%v err=%v", closed, err)
	}
}

func (f *leaseFixture) settle(t *testing.T, kind string, held Held) {
	t.Helper()
	switch kind {
	case "finish":
		if _, ok := f.st.Finish(t.Context(), "tenant", held.member, f.scopes, 0, 0, held); !ok {
			t.Fatal("finish did not settle")
		}
	case "rollback":
		if f.st.enhanced() {
			if !f.st.Release(held, f.scopes) {
				t.Fatal("release did not roll back")
			}
			return
		}
		f.st.rollback(t.Context(), "tenant", held.member, f.scopes, tagGroups(f.scopes), held, f.clock.Now().Add(time.Minute))
		f.st.mu.Lock()
		delete(f.st.open, held.member)
		f.st.mu.Unlock()
	default:
		t.Fatalf("unknown settlement %q", kind)
	}
}

func memberScore(mr *miniredis.Miniredis, key, member string) (float64, bool) {
	set, err := mr.SortedSet(key)
	if err != nil {
		return 0, false
	}
	score, ok := set[member]
	return score, ok
}

func findLeaseKey(mr *miniredis.Miniredis, scope ScopeLimit, member string) (string, bool) {
	tag := scopeTag(scope)
	for _, key := range []string{"inland:inflight:" + tag, "inland:inflight:res:" + tag} {
		if _, ok := memberScore(mr, key, member); ok {
			return key, true
		}
	}
	return "", false
}

func requireSharedKey(t *testing.T, mr *miniredis.Miniredis, scope ScopeLimit, a, b string) string {
	t.Helper()
	keyA, okA := findLeaseKey(mr, scope, a)
	keyB, okB := findLeaseKey(mr, scope, b)
	if !okA || !okB || keyA != keyB {
		t.Fatalf("leases are on %q and %q, want one shared sorted set", keyA, keyB)
	}
	return keyA
}

func TestValkeyRefreshDoesNotResurrectSettledLease(t *testing.T) {
	t.Parallel()
	for _, mode := range leaseModes() {
		for _, kind := range []string{"finish", "rollback"} {
			t.Run(mode.name+"/"+kind, func(t *testing.T) {
				t.Parallel()
				f := newLeaseFixture(t, mode)
				a := f.admit(t, "a")
				b := f.admit(t, "b")
				key := requireSharedKey(t, f.mr, f.scopes[0], a.member, b.member)
				slot := f.slot(t, a.member)
				f.settle(t, kind, a)
				if _, ok := memberScore(f.mr, key, a.member); ok {
					t.Fatal("settlement left the member in the sorted set")
				}
				f.refresh(t, slot)
				if _, ok := memberScore(f.mr, key, a.member); ok {
					t.Fatal("refresh resurrected a settled lease")
				}
				if _, ok := memberScore(f.mr, key, b.member); !ok {
					t.Fatal("refresh dropped the other active lease")
				}
			})
		}
		t.Run(mode.name+"/removed", func(t *testing.T) {
			t.Parallel()
			f := newLeaseFixture(t, mode)
			a := f.admit(t, "a")
			b := f.admit(t, "b")
			key := requireSharedKey(t, f.mr, f.scopes[0], a.member, b.member)
			slot := f.slot(t, a.member)
			if _, err := f.mr.ZRem(key, a.member); err != nil {
				t.Fatalf("remove member: %v", err)
			}
			slot.admitted = f.clock.Now().Add(-f.st.maxHold + time.Second)
			before := f.mr.TTL(key)
			f.refresh(t, slot)
			if _, ok := memberScore(f.mr, key, a.member); ok {
				t.Fatal("refresh resurrected a removed lease")
			}
			if _, ok := memberScore(f.mr, key, b.member); !ok {
				t.Fatal("refresh dropped the other active lease")
			}
			if got := f.mr.TTL(key); got < before {
				t.Fatalf("refresh of a removed lease shortened ttl from %s to %s", before, got)
			}
		})
		t.Run(mode.name+"/fence", func(t *testing.T) {
			t.Parallel()
			f := newLeaseFixture(t, mode)
			a := f.admit(t, "a")
			key, ok := findLeaseKey(f.mr, f.scopes[0], a.member)
			if !ok {
				t.Fatal("admitted lease has no sorted set")
			}
			slot := f.slot(t, a.member)
			f.settle(t, "finish", a)
			if _, err := f.mr.ZAdd(key, 1, a.member); err != nil {
				t.Fatalf("replant member: %v", err)
			}
			f.mr.SetTTL(key, f.st.lease)
			slot.admitted = f.clock.Now().Add(-f.st.maxHold + time.Second)
			f.refresh(t, slot)
			score, present := memberScore(f.mr, key, a.member)
			if !present || score != 1 {
				t.Fatalf("fenced refresh changed the planted score to %v present=%v", score, present)
			}
			if got := f.mr.TTL(key); got != f.st.lease {
				t.Fatalf("fenced refresh changed ttl to %s, want %s", got, f.st.lease)
			}
		})
	}
}

func TestValkeyRefreshKeepsSharedZSetTTL(t *testing.T) {
	t.Parallel()
	for _, mode := range leaseModes() {
		t.Run(mode.name+"/short_renewal", func(t *testing.T) {
			t.Parallel()
			f := newLeaseFixture(t, mode)
			a := f.admit(t, "a")
			f.advance(10 * time.Second)
			b := f.admit(t, "b")
			key := requireSharedKey(t, f.mr, f.scopes[0], a.member, b.member)
			beforeTTL := f.mr.TTL(key)
			if beforeTTL != f.st.lease {
				t.Fatalf("setup ttl = %s, want %s", beforeTTL, f.st.lease)
			}
			scoreA, _ := memberScore(f.mr, key, a.member)
			scoreB, _ := memberScore(f.mr, key, b.member)
			slot := f.slot(t, a.member)
			rem := slot.admitted.Add(f.st.maxHold).Sub(f.clock.Now())
			if rem <= 0 || rem >= f.st.lease {
				t.Fatalf("remaining max_hold = %s, want shorter than lease %s", rem, f.st.lease)
			}
			f.refresh(t, slot)
			gotA, okA := memberScore(f.mr, key, a.member)
			gotB, okB := memberScore(f.mr, key, b.member)
			if !okA || !okB || gotA <= scoreA || gotB != scoreB {
				t.Fatalf("scores A %v->%v (%v) B %v->%v (%v)", scoreA, gotA, okA, scoreB, gotB, okB)
			}
			remainB := time.UnixMilli(int64(gotB)).Sub(f.clock.Now())
			if got := f.mr.TTL(key); got < beforeTTL || got < remainB {
				t.Fatalf("sorted set ttl %s is below the other lease expiry %s (was %s)", got, remainB, beforeTTL)
			}
		})
		t.Run(mode.name+"/extends_shorter_ttl", func(t *testing.T) {
			t.Parallel()
			f := newLeaseFixture(t, mode)
			a := f.admit(t, "a")
			key, ok := findLeaseKey(f.mr, f.scopes[0], a.member)
			if !ok {
				t.Fatal("admitted lease has no sorted set")
			}
			f.mr.SetTTL(key, 5*time.Second)
			f.refresh(t, f.slot(t, a.member))
			if got := f.mr.TTL(key); got != f.st.lease {
				t.Fatalf("renewal left ttl at %s, want %s", got, f.st.lease)
			}
		})
	}
}

func TestValkeyRefreshLeavesExpiredUnprunedLease(t *testing.T) {
	t.Parallel()
	for _, mode := range leaseModes() {
		t.Run(mode.name, func(t *testing.T) {
			t.Parallel()
			f := newLeaseFixture(t, mode)
			a := f.admit(t, "a")
			// B is admitted later, so its score outlives A while A is already expired.
			f.advance(20 * time.Second)
			b := f.admit(t, "b")
			key := requireSharedKey(t, f.mr, f.scopes[0], a.member, b.member)
			scoreA, okA := memberScore(f.mr, key, a.member)
			scoreB, okB := memberScore(f.mr, key, b.member)
			if !okA || !okB {
				t.Fatal("both leases must be in the sorted set before expiry")
			}
			f.advance(11 * time.Second)
			nowMs := float64(f.clock.Now().UnixMilli())
			if scoreA > nowMs || scoreB <= nowMs {
				t.Fatalf("setup scores A=%v B=%v at %v, want A expired and B live", scoreA, scoreB, nowMs)
			}
			f.refresh(t, f.slot(t, a.member))
			gotA, stillA := memberScore(f.mr, key, a.member)
			gotB, stillB := memberScore(f.mr, key, b.member)
			if !stillA || gotA != scoreA {
				t.Fatalf("expired lease was renewed: %v -> %v present=%v", scoreA, gotA, stillA)
			}
			if !stillB || gotB != scoreB {
				t.Fatalf("live lease changed: %v -> %v present=%v", scoreB, gotB, stillB)
			}
			if f.tracked(a.member) {
				t.Fatal("expired lease stayed in the renewal set")
			}
			if !f.tracked(b.member) {
				t.Fatal("live lease was pruned")
			}
		})
	}
}

func TestValkeyAdmitKeepsLongerSharedZSetTTL(t *testing.T) {
	t.Parallel()
	for _, mode := range leaseModes() {
		t.Run(mode.name, func(t *testing.T) {
			t.Parallel()
			start := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
			mr := miniredis.RunT(t)
			mr.SetTime(start)
			mr.ClockTTL(true)
			clock := newSyncClock(start)
			longOpts := mode.opts
			longOpts.Lease = 30 * time.Second
			longOpts.MaxHold = 30 * time.Second
			longOpts.Now = clock.Now
			shortOpts := longOpts
			shortOpts.Lease = 5 * time.Second
			shortOpts.MaxHold = 5 * time.Second
			longStore := newStoppedLeaseStore(t, mr, longOpts)
			shortStore := newStoppedLeaseStore(t, mr, shortOpts)
			scopes := []ScopeLimit{mode.scope()}
			longHeld, ref := longStore.Admit(t.Context(), "tenant", "long", scopes, 0)
			if ref != nil {
				t.Fatalf("long admit: %+v", ref)
			}
			shortHeld, ref := shortStore.Admit(t.Context(), "tenant", "short", scopes, 0)
			if ref != nil {
				t.Fatalf("short admit: %+v", ref)
			}
			key := requireSharedKey(t, mr, scopes[0], longHeld.member, shortHeld.member)
			longScore, _ := memberScore(mr, key, longHeld.member)
			shortScore, _ := memberScore(mr, key, shortHeld.member)
			if shortScore >= longScore {
				t.Fatalf("short score %v is not below long score %v", shortScore, longScore)
			}
			if got := mr.TTL(key); got != longOpts.Lease {
				t.Fatalf("shorter admit changed sorted set ttl to %s, want %s", got, longOpts.Lease)
			}
		})
	}
}
