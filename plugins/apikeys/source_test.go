package apikeys

import (
	"log/slog"
	"slices"
	"testing"
)

func TestValidRows_NewestRowWins(t *testing.T) {
	t.Parallel()
	a1, _ := keyFor(t, "a")
	a2, _ := keyFor(t, "a")
	thief := a1
	thief.ID = "thief"
	heir := a1
	heir.ID = "heir"
	b1, _ := keyFor(t, "b")
	b2 := b1
	b2.CIDRs = []string{"not-a-cidr"}
	c1, _ := keyFor(t, "c")
	stolen := c1
	stolen.ID = "d"

	rows := []SourceKey{
		{StaticKey: a1, RowVersion: 1},
		{StaticKey: thief, RowVersion: 2}, // a still holds this hash
		{StaticKey: a2, RowVersion: 3},    // a rotates, freeing a1's hash
		{StaticKey: heir, RowVersion: 4},  // so another key may take it
		{StaticKey: b1, RowVersion: 5},
		{StaticKey: b2, RowVersion: 6}, // b's newest row is invalid
		{StaticKey: c1, RowVersion: 7},
		{StaticKey: stolen, RowVersion: 8}, // d claims c's hash
	}
	records, drop := validRows(rows, slog.New(slog.DiscardHandler))

	got := map[string]Record{}
	for _, r := range records {
		got[r.ID] = r
	}
	if len(records) != 3 || len(got) != 3 {
		t.Fatalf("records = %+v", records)
	}
	if r := got[IDPrefix+"a"]; r.Hash != a2.Hash || r.RowVersion != 3 {
		t.Errorf("a = hash %s version %d, want the rotated row", r.Hash, r.RowVersion)
	}
	if r := got[IDPrefix+"heir"]; r.Hash != a1.Hash {
		t.Errorf("heir did not get the freed hash: %+v", r)
	}
	if _, ok := got[IDPrefix+"c"]; !ok {
		t.Errorf("c lost its key to a conflicting row")
	}
	want := []string{IDPrefix + "thief", IDPrefix + "b", IDPrefix + "d"}
	if !slices.Equal(drop, want) {
		t.Errorf("drop = %v, want %v", drop, want)
	}
}
