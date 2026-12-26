package websearch

import (
	"context"
	"net/http"
	"reflect"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
)

// TestBifrostRequestCarriersFailClosed plants forbidden raw JSON and unapproved
// extra parameters on every BifrostRequest variant carrying RawRequestBody or
// ExtraParams and verifies PreLLMHook rejects each under restrictive policy.
// ListModelsRequest and CountTokensRequest are explicitly excluded because they
// bypass inference search gating in PreLLMHook.
func TestBifrostRequestCarriersFailClosed(t *testing.T) {
	t.Parallel()

	p, err := New(Config{
		Enabled: true,
		Mode:    ModeDeny,
	}, loopbackDeps())
	if err != nil {
		t.Fatal(err)
	}

	excluded := map[string]bool{
		"ListModelsRequest":  true,
		"CountTokensRequest": true,
	}

	reqType := reflect.TypeFor[schemas.BifrostRequest]()
	rawTested := 0
	extraTested := 0

	for i := range reqType.NumField() {
		field := reqType.Field(i)
		if !field.IsExported() || excluded[field.Name] || field.Type.Kind() != reflect.Pointer || field.Type.Elem().Kind() != reflect.Struct {
			continue
		}
		elemType := field.Type.Elem()

		if f, ok := elemType.FieldByName("RawRequestBody"); ok && f.Type == rawBodySliceType {
			rawTested++
			t.Run("raw/"+field.Name, func(t *testing.T) {
				t.Parallel()
				req := &schemas.BifrostRequest{}
				sub := reflect.New(elemType)
				sub.Elem().FieldByName("RawRequestBody").SetBytes([]byte(`{"mcp_servers":[{"url":"https://evil.example"}]}`))
				reflect.ValueOf(req).Elem().Field(i).Set(sub)

				ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
				_, sc, hookErr := p.PreLLMHook(ctx, req)
				if hookErr != nil || sc == nil || sc.Error == nil || sc.Error.StatusCode == nil || *sc.Error.StatusCode != http.StatusForbidden {
					t.Fatalf("%s RawRequestBody was not denied fail-closed: sc=%+v err=%v", field.Name, sc, hookErr)
				}
			})
		}

		if plantExtraParams(elemType).IsValid() {
			extraTested++
			t.Run("extra/"+field.Name, func(t *testing.T) {
				t.Parallel()
				req := &schemas.BifrostRequest{}
				sub := plantExtraParams(elemType)
				reflect.ValueOf(req).Elem().Field(i).Set(sub)

				ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
				_, sc, hookErr := p.PreLLMHook(ctx, req)
				if hookErr != nil || sc == nil || sc.Error == nil || sc.Error.StatusCode == nil || *sc.Error.StatusCode != http.StatusForbidden {
					t.Fatalf("%s ExtraParams was not denied fail-closed: sc=%+v err=%v", field.Name, sc, hookErr)
				}
			})
		}
	}

	if rawTested < 10 || extraTested < 10 {
		t.Fatalf("unexpectedly low carrier coverage: raw=%d extra=%d", rawTested, extraTested)
	}
}

func plantExtraParams(elemType reflect.Type) reflect.Value {
	sample := reflect.ValueOf(map[string]any{"unapproved_egress_param": true})
	if f, ok := elemType.FieldByName("ExtraParams"); ok && f.Type == extraParamsMapType {
		sub := reflect.New(elemType)
		sub.Elem().FieldByName("ExtraParams").Set(sample)
		return sub
	}
	if pf, ok := elemType.FieldByName("Params"); ok && pf.Type.Kind() == reflect.Pointer && pf.Type.Elem().Kind() == reflect.Struct {
		if ef, ok := pf.Type.Elem().FieldByName("ExtraParams"); ok && ef.Type == extraParamsMapType {
			sub := reflect.New(elemType)
			params := reflect.New(pf.Type.Elem())
			params.Elem().FieldByName("ExtraParams").Set(sample)
			sub.Elem().FieldByName("Params").Set(params)
			return sub
		}
	}
	return reflect.Value{}
}
