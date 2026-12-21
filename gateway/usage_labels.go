package gateway

import (
	"bytes"
	"errors"
	"slices"

	"github.com/valyala/fasthttp"

	"github.com/ahmedabdou14/o2router/internal/usagemeta"
)

func (g *Gateway) withUsageLabels(next fasthttp.RequestHandler) fasthttp.RequestHandler {
	enabled := slices.ContainsFunc(g.opts.plugins, func(entry pluginEntry) bool {
		return entry.plugin.GetName() == usagemeta.PluginName
	})
	return func(ctx *fasthttp.RequestCtx) {
		// Bifrost snapshots headers before plugin hooks. Keep private labels
		// out of passthrough and extra headers even when usage is disabled.
		h := &ctx.Request.Header
		for _, name := range []string{"X-Inland-Session-Id", "X-Inland-Tags"} {
			if len(h.PeekAll(name)) != 0 || len(h.PeekAll("x-bf-eh-"+name)) != 0 {
				ctx.Error("retired usage header", fasthttp.StatusBadRequest)
				return
			}
		}
		if enabled {
			if err := captureUsageLabels(ctx); err != nil {
				ctx.Error(err.Error(), fasthttp.StatusBadRequest)
				return
			}
		}
		h.Del(usagemeta.SessionHeader)
		h.Del(usagemeta.TagsHeader)
		h.Del("x-bf-eh-" + usagemeta.SessionHeader)
		h.Del("x-bf-eh-" + usagemeta.TagsHeader)
		next(ctx)
	}
}

func captureUsageLabels(ctx *fasthttp.RequestCtx) error {
	h := &ctx.Request.Header
	sessions := h.PeekAll(usagemeta.SessionHeader)
	if len(sessions) > 1 {
		return errors.New("multiple X-O2Router-Session-Id headers")
	}
	session := ""
	if len(sessions) == 1 {
		session = string(sessions[0])
	}
	tags := h.PeekAll(usagemeta.TagsHeader)
	if session == "" && len(tags) == 0 {
		return nil
	}
	labels, err := usagemeta.Parse(session, string(bytes.Join(tags, []byte(","))))
	if err != nil {
		return err
	}
	ctx.SetUserValue(usagemeta.LabelsKey{}, labels)
	return nil
}
