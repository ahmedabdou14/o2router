package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/google/jsonschema-go/jsonschema"
	validator "github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/ahmedabdou14/o2router"
	"github.com/ahmedabdou14/o2router/cluster"
	"github.com/ahmedabdou14/o2router/edge"
	"github.com/ahmedabdou14/o2router/gateway"
	"github.com/ahmedabdou14/o2router/internal/cfgutil"
	"github.com/ahmedabdou14/o2router/plugins/apikeys"
	"github.com/ahmedabdou14/o2router/plugins/cachesalt"
	"github.com/ahmedabdou14/o2router/plugins/compaction"
	"github.com/ahmedabdou14/o2router/plugins/jwtauth"
	"github.com/ahmedabdou14/o2router/plugins/limits"
	"github.com/ahmedabdou14/o2router/plugins/mcpguard"
	"github.com/ahmedabdou14/o2router/plugins/pii"
	"github.com/ahmedabdou14/o2router/plugins/routing"
	"github.com/ahmedabdou14/o2router/plugins/scrub"
	"github.com/ahmedabdou14/o2router/plugins/usage"
	"github.com/ahmedabdou14/o2router/plugins/websearch"
)

var updateSchema = flag.Bool("update", false, "rewrite the published o2router.yaml schema")

const schemaPath = "../../site/public/o2router.schema.json"

// pluginConfigs is the type each factory decodes its plugins.<name> section into.
var pluginConfigs = map[string]reflect.Type{
	"scrub":      reflect.TypeFor[scrub.Config](),
	"jwtauth":    reflect.TypeFor[jwtauth.Config](),
	"apikeys":    reflect.TypeFor[apikeys.Config](),
	"routing":    reflect.TypeFor[routing.Config](),
	"compaction": reflect.TypeFor[compaction.Config](),
	"pii":        reflect.TypeFor[pii.Config](),
	"websearch":  reflect.TypeFor[websearch.Config](),
	"limits":     reflect.TypeFor[limits.Config](),
	"cachesalt":  reflect.TypeFor[cachesalt.Config](),
	"mcpguard":   reflect.TypeFor[mcpguard.Config](),
	"usage":      reflect.TypeFor[usage.Config](),
}

// configSchema builds the JSON Schema of o2router.yaml as cfgutil decodes it.
func configSchema(t *testing.T) []byte {
	t.Helper()
	duration := &jsonschema.Schema{
		Types:       []string{"string", "integer"},
		Description: "Go duration such as 30s or 1h30m, or integer nanoseconds",
	}
	opts := &jsonschema.ForOptions{TypeSchemas: map[reflect.Type]*jsonschema.Schema{
		reflect.TypeFor[time.Duration]():               duration,
		reflect.TypeFor[edge.Mode]():                   {Type: "string", Enum: []any{edge.ModePassthrough, edge.ModeAllowlist}},
		reflect.TypeFor[edge.ClientCertHeaderFormat](): {Type: "string", Enum: []any{edge.ClientCertHeaderThumbprint, edge.ClientCertHeaderPEM, edge.ClientCertHeaderXFCC}},
	}}
	root, err := jsonschema.For[gateway.FileConfig](opts)
	if err != nil {
		t.Fatal(err)
	}
	plugins := &jsonschema.Schema{
		Types:                []string{"null", "object"},
		Properties:           map[string]*jsonschema.Schema{},
		AdditionalProperties: &jsonschema.Schema{Not: &jsonschema.Schema{}},
	}
	for _, f := range o2router.Factories() {
		if plugins.Properties[f.Name], err = jsonschema.ForType(pluginConfigs[f.Name], opts); err != nil {
			t.Fatalf("plugins.%s: %v", f.Name, err)
		}
		plugins.PropertyOrder = append(plugins.PropertyOrder, f.Name)
	}
	root.Properties["plugins"] = plugins
	mtlsEnum := []any{jwtauth.MTLSBindingOff, jwtauth.MTLSBindingOptional, jwtauth.MTLSBindingRequired}
	jwtProps := plugins.Properties["jwtauth"].Properties
	jwtProps["mtls_binding"].Enum = mtlsEnum
	jwtProps["issuers"].Items.Properties["mtls_binding"].Enum = mtlsEnum
	clusterProps := root.Properties["cluster"].Properties
	clusterProps["backend"].Enum = []any{cluster.BackendValkey, cluster.BackendNoop}
	clusterProps["on_non_scalable"].Enum = []any{cluster.OnNonScalableFail, cluster.OnNonScalableWarn}
	// Every key is optional: the gateway checks what it needs after decoding.
	dropRequired(root)
	root.Schema = "https://json-schema.org/draft/2020-12/schema"
	root.Title = "o2router.yaml"

	b, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return append(b, '\n')
}

func dropRequired(s *jsonschema.Schema) {
	if s == nil {
		return
	}
	s.Required = nil
	for _, p := range s.Properties {
		dropRequired(p)
	}
	dropRequired(s.Items)
	dropRequired(s.AdditionalProperties)
}

func TestConfigSchemaCoversEveryFactory(t *testing.T) {
	t.Parallel()
	var names []string
	for _, f := range o2router.Factories() {
		names = append(names, f.Name)
	}
	if got := slices.Sorted(maps.Keys(pluginConfigs)); !slices.Equal(got, slices.Sorted(slices.Values(names))) {
		t.Fatalf("pluginConfigs has %v, factories are %v", got, names)
	}
}

// The published schema matches the code. Regenerate it with
// task gateway:schema.
func TestConfigSchemaIsCurrent(t *testing.T) {
	got := configSchema(t)
	if *updateSchema {
		if err := os.WriteFile(schemaPath, got, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(schemaPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("%s is stale; run task gateway:schema", schemaPath)
	}
}

// Every committed profile is valid against the schema, which also catches a
// schema stricter than the decoder.
func TestProfilesMatchConfigSchema(t *testing.T) {
	t.Parallel()
	doc, err := validator.UnmarshalJSON(bytes.NewReader(configSchema(t)))
	if err != nil {
		t.Fatal(err)
	}
	c := validator.NewCompiler()
	if err := c.AddResource("o2router.schema.json", doc); err != nil {
		t.Fatal(err)
	}
	schema, err := c.Compile("o2router.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	paths, err := filepath.Glob("../../profiles/*/o2router.yaml")
	if err != nil || len(paths) == 0 {
		t.Fatalf("no profiles found: %v", err)
	}
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		tree, err := cfgutil.ParseYAML(data)
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		b, err := json.Marshal(tree)
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		inst, err := validator.UnmarshalJSON(bytes.NewReader(b))
		if err != nil {
			t.Fatal(err)
		}
		if err := schema.Validate(inst); err != nil {
			t.Errorf("%s: %v", path, err)
		}
	}
}
