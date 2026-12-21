// Package devcopy rewrites a profile's o2router.yaml and o2router-ui.yaml into the
// throwaway copies profiles/run.sh boots on one machine. Committed profiles stay
// production-safe; only these copies let loopback clients in and turn off
// dashboard single sign-on, which needs a real identity provider.
package devcopy

import (
	"bytes"
	"fmt"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Loopback is the CIDR added to every non-empty allowed_cidrs list.
const Loopback = "127.0.0.0/8"

// Gateway rewrites an o2router.yaml. Each note describes one change.
func Gateway(src []byte) (out []byte, notes []string, err error) {
	doc, err := parse(src)
	if err != nil {
		return nil, nil, err
	}
	notes = allowLoopback(doc, nil, "edge")
	notes = allowLoopback(doc, notes, "admin_api", "edge")
	return encode(doc, notes)
}

// Dashboard rewrites an o2router-ui.yaml. exists reports whether a local file is
// present, so a production egress.ca_file missing on this machine is dropped.
func Dashboard(src []byte, exists func(path string) bool) (out []byte, notes []string, err error) {
	doc, err := parse(src)
	if err != nil {
		return nil, nil, err
	}
	notes = allowLoopback(doc, nil, "edge")
	if auth := section(doc, "auth"); auth != nil && auth["enabled"] == true {
		auth["enabled"] = false
		notes = append(notes, "auth.enabled: false (OIDC sign-on is off; sign in with the gateway admin account)")
	}
	if eg := section(doc, "egress"); eg != nil {
		if ca, ok := eg["ca_file"].(string); ok && ca != "" && !exists(ca) {
			delete(eg, "ca_file")
			if len(eg) == 0 {
				delete(doc, "egress")
			}
			notes = append(notes, fmt.Sprintf("egress.ca_file dropped (%s does not exist here)", ca))
		}
	}
	return encode(doc, notes)
}

func parse(src []byte) (map[string]any, error) {
	var doc map[string]any
	if err := yaml.Unmarshal(src, &doc); err != nil {
		return nil, fmt.Errorf("devcopy: %w", err)
	}
	if doc == nil {
		doc = map[string]any{}
	}
	return doc, nil
}

func encode(doc map[string]any, notes []string) ([]byte, []string, error) {
	var out bytes.Buffer
	out.WriteString("# Local copy written by profiles/devcopy. Edit the profile, not this file.\n")
	enc := yaml.NewEncoder(&out)
	enc.SetIndent(2)
	if err := enc.Encode(doc); err != nil {
		return nil, nil, fmt.Errorf("devcopy: %w", err)
	}
	if err := enc.Close(); err != nil {
		return nil, nil, fmt.Errorf("devcopy: %w", err)
	}
	return out.Bytes(), notes, nil
}

// section returns the mapping at path, or nil.
func section(doc map[string]any, path ...string) map[string]any {
	cur := doc
	for _, key := range path {
		next, ok := cur[key].(map[string]any)
		if !ok {
			return nil
		}
		cur = next
	}
	return cur
}

// allowLoopback adds Loopback to the allowed_cidrs list under path when that
// list is non-empty. An empty list already allows every client.
func allowLoopback(doc map[string]any, notes []string, path ...string) []string {
	s := section(doc, path...)
	if s == nil {
		return notes
	}
	cidrs, _ := s["allowed_cidrs"].([]any)
	if len(cidrs) == 0 || slices.Contains(cidrs, any(Loopback)) {
		return notes
	}
	s["allowed_cidrs"] = append(cidrs, Loopback)
	return append(notes, fmt.Sprintf("%s.allowed_cidrs += %s", strings.Join(path, "."), Loopback))
}
