package cfgutil_test

import (
	"strings"
	"testing"
	"time"

	"github.com/ahmedabdou14/o2router/internal/cfgutil"
)

type inner struct {
	Mode    string         `json:"mode"`
	Timeout time.Duration  `json:"timeout"`
	Every   *time.Duration `json:"every"`
}

type outer struct {
	Inner *inner          `json:"inner"`
	Wait  time.Duration   `json:"wait"`
	Waits []time.Duration `json:"waits"`
}

func TestDecodeYAML(t *testing.T) {
	t.Parallel()

	var got outer
	err := cfgutil.DecodeYAML([]byte("wait: 30s\nwaits: [1m, 5]\ninner:\n  timeout: 1500000000\n  every: 2h\n"), &got)
	if err != nil {
		t.Fatal(err)
	}
	if got.Wait != 30*time.Second || got.Inner.Timeout != 1500*time.Millisecond || *got.Inner.Every != 2*time.Hour ||
		len(got.Waits) != 2 || got.Waits[0] != time.Minute || got.Waits[1] != 5 {
		t.Fatalf("decoded %+v %+v", got, got.Inner)
	}

	for in, want := range map[string]string{
		"inner:\n  mdoe: x\n":    `unknown object member name "mdoe" within "/inner"`,
		"inner:\n  Mode: x\n":    `unknown object member name "Mode" within "/inner"`,
		"inner:\n  timeout: x\n": `within "/inner/timeout"`,
		"wait: true\n":           `within "/wait"`,
		"waits: [1s, soon]\n":    `within "/waits/1"`,
		"inner:\n  every: 10q\n": `invalid duration "10q"`,
		"inner: [1]\n":           `within "/inner"`,
		"wait: 30s\nwait: 40s\n": `already defined`,
		"inner:\n  mode: [x]\n":  `within "/inner/mode"`,
		"inner:\n  timeout: 1.5": `within "/inner/timeout"`,
	} {
		var dst outer
		if err := cfgutil.DecodeYAML([]byte(in), &dst); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: got %v, want an error containing %s", in, err, want)
		}
	}
}
