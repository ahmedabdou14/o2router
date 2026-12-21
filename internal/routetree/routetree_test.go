package routetree

import "testing"

func TestTreeMatchesRouterPrecedence(t *testing.T) {
	t.Parallel()
	tr := New[string]()
	for _, tmpl := range []string{"/", "/{filepath:*}", "/v1/files", "/v1/files/{id}", "/v1/files/{id}/content", "/v1/models/{model:*}"} {
		if err := tr.Add(tmpl, tmpl); err != nil {
			t.Fatal(err)
		}
	}
	for path, want := range map[string]string{
		"/":                     "/",
		"/v1/files":             "/v1/files",
		"/v1/files/f1":          "/v1/files/{id}",
		"/v1/files/f1/content":  "/v1/files/{id}/content",
		"/v1/models/openai/gpt": "/v1/models/{model:*}",
		"/api/providers":        "/{filepath:*}",
		"/v1/files/f1/other":    "/{filepath:*}",
	} {
		if got, ok := tr.Get(path); !ok || got != want {
			t.Errorf("Get(%q) = %q %v, want %q", path, got, ok, want)
		}
	}
	if got, ok := tr.Get("/v1/files/"); ok {
		t.Errorf("trailing-slash redirect path matched %q", got)
	}
	if err := tr.Add("/v1/files", "again"); err == nil {
		t.Error("duplicate template: expected error")
	}
}

func TestTreeGetDoesNotAllocateOnStaticPaths(t *testing.T) {
	tr := New[*int]()
	v := new(int)
	if err := tr.Add("/v1/chat/completions", v); err != nil {
		t.Fatal(err)
	}
	tr.Get("/v1/chat/completions")
	if n := testing.AllocsPerRun(100, func() { tr.Get("/v1/chat/completions") }); n != 0 {
		t.Fatalf("Get allocated %v times", n)
	}
}

func TestNilAndZeroTreeMatchNothing(t *testing.T) {
	t.Parallel()
	var nilTree *Tree[string]
	for name, tr := range map[string]*Tree[string]{"nil": nilTree, "zero": {}} {
		if got, ok := tr.Get("/v1/files"); ok || got != "" {
			t.Errorf("%s tree Get = %q %v", name, got, ok)
		}
	}
	if err := (&Tree[string]{}).Add("/v1/files", "x"); err == nil {
		t.Error("zero tree Add: expected error")
	}
}
