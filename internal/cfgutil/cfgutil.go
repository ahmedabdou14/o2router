// Package cfgutil holds O2 Router's strict configuration decoding shared by the
// gateway's o2router.yaml loader and plugin sections. It stays free of Bifrost
// and fasthttp so leaf packages can depend on it.
package cfgutil

import (
	"bytes"
	jsonv1 "encoding/json"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

// DecodeYAML parses YAML (or JSON) bytes, resolves secret references, and
// strictly decodes the result into dst. Empty input leaves dst untouched.
func DecodeYAML(data []byte, dst any) error {
	generic, err := ParseYAML(data)
	if err != nil {
		return err
	}
	return Decode(generic, dst)
}

// ParseYAML parses YAML (or JSON) bytes into a generic tree for Has and Decode.
func ParseYAML(data []byte) (any, error) {
	var generic any
	if err := yaml.Unmarshal(data, &generic); err != nil {
		return nil, fmt.Errorf("decode yaml: %w", err)
	}
	return generic, nil
}

// Has reports whether the nested key path is present in a parsed tree, even
// when its value is null.
func Has(raw any, path ...string) bool {
	for _, key := range path {
		var ok bool
		switch m := raw.(type) {
		case map[string]any:
			raw, ok = m[key]
		case map[any]any:
			raw, ok = m[key]
		}
		if !ok {
			return false
		}
	}
	return true
}

// CheckRenamed returns an error naming the replacement of a retired key found
// in the section at path, so a renamed key never reaches strict decoding.
func CheckRenamed(raw any, renamed map[string]string, path ...string) error {
	for _, old := range slices.Sorted(maps.Keys(renamed)) {
		key := slices.Concat(path, []string{old})
		if Has(raw, key...) {
			return fmt.Errorf("%s was renamed to %s", strings.Join(key, "."), renamed[old])
		}
	}
	return nil
}

// Decode resolves secret references in an already decoded YAML/JSON tree and
// strictly decodes it into dst, rejecting unknown fields. A nil raw value
// leaves dst untouched.
func Decode(raw, dst any) error {
	if raw == nil {
		return nil
	}
	resolved, err := ResolveSecretRefs(raw)
	if err != nil {
		return err
	}
	return DecodeLiteral(resolved, dst)
}

// DecodeLiteral strictly decodes a tree into dst with every string taken as
// written: env.* references are not resolved and vault.* strings are not
// refused. A tree is resolved exactly once, so a secret whose value starts with
// "env." or "vault." is never expanded or refused again. A nil raw value leaves
// dst untouched.
//
// Keys match field names exactly, an unknown key is an error naming its path,
// and every time.Duration accepts what ParseDuration does.
func DecodeLiteral(raw, dst any) error {
	if raw == nil {
		return nil
	}
	b, err := json.Marshal(stringKeys(raw), jsonv1.FormatDurationAsNano(true))
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}
	return json.Unmarshal(b, dst, strict)
}

// LiteralObject normalizes typed or YAML sections before their schema is
// known. Keep number tokens exact until the owning plugin decodes its fields.
func LiteralObject(raw any) (map[string]any, error) {
	if raw == nil {
		return nil, nil
	}
	// Match the JSON tags on the embedding API's config structs: unset
	// optional numbers and booleans are absent in the serialized document.
	b, err := json.Marshal(stringKeys(raw), jsonv1.FormatDurationAsNano(true), jsonv1.OmitEmptyWithLegacySemantics(true))
	if err != nil {
		return nil, fmt.Errorf("marshal config: %w", err)
	}
	dec := jsonv1.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil {
		return nil, err
	}
	return obj, nil
}

var strict = json.JoinOptions(
	json.RejectUnknownMembers(true),
	json.WithUnmarshalers(json.UnmarshalFromFunc(func(dec *jsontext.Decoder, d *time.Duration) error {
		v, err := dec.ReadValue()
		if err != nil {
			return err
		}
		*d, err = ParseDuration(v)
		return err
	})),
)

// ResolveSecretRefs replaces whole-value "env.VAR" strings anywhere in the tree
// and refuses whole-value "vault.path" strings. Partial matches are left alone
// so regex templates and inline "$" survive. A missing env var is an error.
func ResolveSecretRefs(v any) (any, error) {
	switch cur := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(cur))
		for k, val := range cur {
			rv, err := ResolveSecretRefs(val)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", k, err)
			}
			out[k] = rv
		}
		return out, nil
	case map[any]any:
		out := make(map[string]any, len(cur))
		for k, val := range cur {
			ks := fmt.Sprint(k)
			rv, err := ResolveSecretRefs(val)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", ks, err)
			}
			out[ks] = rv
		}
		return out, nil
	case []any:
		out := make([]any, len(cur))
		for i, item := range cur {
			rv, err := ResolveSecretRefs(item)
			if err != nil {
				return nil, fmt.Errorf("[%d]: %w", i, err)
			}
			out[i] = rv
		}
		return out, nil
	case string:
		return resolveStringRef(cur)
	default:
		return cur, nil
	}
}

func resolveStringRef(cur string) (string, error) {
	if envKey, ok := strings.CutPrefix(cur, "env."); ok && envKey != "" {
		val, found := os.LookupEnv(envKey)
		if !found {
			return "", fmt.Errorf("environment variable %q referenced by %q is not set", envKey, cur)
		}
		return val, nil
	}
	// Refused rather than kept, so a stale vault reference never reaches a
	// backend as a literal credential.
	if strings.HasPrefix(cur, "vault.") && len(cur) > len("vault.") {
		return "", fmt.Errorf("%q: vault.* references are not supported; use an env.* reference", cur)
	}
	return cur, nil
}

// stringKeys converts YAML maps with non-string keys so the tree marshals as
// JSON.
func stringKeys(v any) any {
	switch cur := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(cur))
		for k, val := range cur {
			out[k] = stringKeys(val)
		}
		return out
	case map[any]any:
		out := make(map[string]any, len(cur))
		for k, val := range cur {
			out[fmt.Sprint(k)] = stringKeys(val)
		}
		return out
	case []any:
		out := make([]any, len(cur))
		for i, item := range cur {
			out[i] = stringKeys(item)
		}
		return out
	default:
		return cur
	}
}

// ParseDuration decodes a JSON duration given either as a Go duration string
// ("30s", empty means zero) or as integer nanoseconds. A null is zero.
func ParseDuration(b []byte) (time.Duration, error) {
	if len(b) > 0 && b[0] == '"' {
		var s string
		if err := json.Unmarshal(b, &s); err != nil {
			return 0, err
		}
		if s == "" {
			return 0, nil
		}
		d, err := time.ParseDuration(s)
		if err != nil {
			return 0, fmt.Errorf("invalid duration %q: %w", s, err)
		}
		return d, nil
	}
	var ns int64
	if err := json.Unmarshal(b, &ns); err != nil {
		return 0, err
	}
	return time.Duration(ns), nil
}
