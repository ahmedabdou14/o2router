// Package routetree maps router templates to values with the radix tree behind
// github.com/fasthttp/router, which Bifrost's own router uses, so a raw request
// path matches the same template here as it does upstream.
package routetree

import (
	"fmt"
	"sync"

	"github.com/fasthttp/router/radix"
	"github.com/valyala/fasthttp"
)

// Tree is a radix tree of templates such as "/v1/files/{file_id}" or
// "/genai/{path:*}". It is safe for concurrent Get once built.
type Tree[T any] struct{ tree *radix.Tree }

// New returns an empty Tree.
func New[T any]() *Tree[T] { return &Tree[T]{tree: radix.New()} }

type valueKey struct{}

// Add stores v under template. Where the router would panic, such as on a
// duplicate template or conflicting wildcards, Add returns an error and the
// Tree must be discarded.
func (t *Tree[T]) Add(template string, v T) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("routetree: %s: %v", template, r)
		}
	}()
	var boxed any = v
	t.tree.Add(template, func(ctx *fasthttp.RequestCtx) { ctx.SetUserValue(valueKey{}, boxed) })
	return nil
}

// The radix tree stores only handlers, so each template's handler reports its
// value back on a scratch context.
var scratch = sync.Pool{New: func() any { return new(fasthttp.RequestCtx) }}

// Get returns the value of the template rawPath dispatches to. A path the
// router would only answer with a trailing-slash redirect has no value, and
// neither does any path in a nil or zero Tree.
func (t *Tree[T]) Get(rawPath string) (T, bool) {
	var zero T
	if t == nil || t.tree == nil {
		return zero, false
	}
	h, _ := t.tree.Get(rawPath, nil)
	if h == nil {
		return zero, false
	}
	ctx, _ := scratch.Get().(*fasthttp.RequestCtx)
	defer scratch.Put(ctx)
	h(ctx)
	v, ok := ctx.UserValue(valueKey{}).(T)
	ctx.ResetUserValues()
	if !ok {
		return zero, false
	}
	return v, true
}
