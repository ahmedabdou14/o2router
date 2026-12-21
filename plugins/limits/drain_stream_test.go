package limits_test

import (
	"context"
	"testing"
	"testing/synctest"
	"time"

	"github.com/maximhq/bifrost/core/schemas"
)

func TestDrainStreamPreservesTerminalReconciliation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p, store := budgetPlugin(t)
		ctx, httpReq := budgetCtx("vk-drain", 0.1)
		_, _ = p.HTTPTransportPreHook(ctx, httpReq)
		_, sc, err := p.PreLLMHook(ctx, &schemas.BifrostRequest{RequestType: schemas.ChatCompletionStreamRequest})
		if err != nil || sc != nil {
			t.Fatalf("admission: %v, %v", sc, err)
		}
		_, _, _ = p.PostLLMHook(ctx, chatResp(5, 1), nil)
		done := make(chan error, 1)
		go func() { _, err := p.EndRequests(context.Background()); done <- err }()
		<-ctx.Done()
		if store.finishes.Load() != 0 {
			t.Fatal("drain preempted the terminal hook")
		}
		_, _, _ = p.PostLLMHook(ctx, nil, cancelledErr(9))
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		_ = p.HTTPTransportPostHook(ctx, httpReq, nil)
		time.Sleep(time.Minute)
		if store.finishes.Load() != 1 || store.tokens.Load() != 9 || store.cost.Load() != 100_000 {
			t.Fatalf("drained %d finishes, %d tokens, %d micro-USD", store.finishes.Load(), store.tokens.Load(), store.cost.Load())
		}
	})
}
