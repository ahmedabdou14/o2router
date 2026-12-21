package dashboard

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	"github.com/valyala/fasthttp"
)

const (
	maxHandshakeBytes = 16 << 10
	maxRefusalBody    = 64 << 10
	handshakeTimeout  = 10 * time.Second

	// loopbackOrigin is the Origin the upstream sees on /ws. The upstream accepts
	// a loopback origin; the browser's real Origin was checked at the edge.
	loopbackOrigin = "http://127.0.0.1"
)

var errHandshakeTooLarge = errors.New("dashboard: upstream WebSocket handshake too large")

// proxyWebSocket relays one /ws handshake to the upstream and, once the upstream
// switches protocols, pipes raw bytes both ways on the hijacked connection.
// A refused handshake is passed back as an ordinary response, which lets the BFF
// retry it with a fresh credential.
func (s *Server) proxyWebSocket(ctx *fasthttp.RequestCtx) {
	if !ctx.IsGet() || !bytes.EqualFold(ctx.Request.Header.Peek(fasthttp.HeaderUpgrade), []byte("websocket")) {
		writeJSONError(ctx, fasthttp.StatusBadRequest, "websocket_required", "Expected a WebSocket upgrade.")
		return
	}
	dialCtx, cancel := context.WithTimeout(ctx, handshakeTimeout)
	defer cancel()
	up, err := s.dialUpstream(dialCtx)
	if err != nil {
		s.upstreamError(ctx, err)
		return
	}
	raw, br, err := s.handshake(up, &ctx.Request)
	if err != nil {
		_ = up.Close()
		s.upstreamError(ctx, err)
		return
	}
	if !switchingProtocols(raw) {
		defer func() { _ = up.Close() }()
		s.relayRefusal(ctx, raw, br)
		return
	}
	ctx.HijackSetNoResponse(true)
	ctx.Hijack(func(client net.Conn) {
		// Serve keeps hijacked connections, so closing client really closes it.
		defer func() { _ = client.Close() }()
		defer func() { _ = up.Close() }()
		if !s.trackWebSocket(client) {
			return
		}
		defer s.untrackWebSocket(client)
		_ = client.SetDeadline(time.Time{})
		_ = up.SetDeadline(time.Time{})
		if _, err := client.Write(raw); err != nil {
			return
		}
		pipe(client, io.MultiReader(br, up), up)
	})
}

func (s *Server) dialUpstream(ctx context.Context) (net.Conn, error) {
	conn, err := (&net.Dialer{Timeout: upstreamDialTimeout}).DialContext(ctx, "tcp", s.up.addr)
	if err != nil {
		return nil, err
	}
	if !s.up.tls {
		return conn, nil
	}
	tc := tls.Client(conn, s.tlsCfg.Clone())
	if err := tc.HandshakeContext(ctx); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return tc, nil
}

// handshake writes the upgrade request and reads the upstream's raw response
// header. The returned reader holds any frame bytes already buffered after it.
func (s *Server) handshake(up net.Conn, req *fasthttp.Request) ([]byte, *bufio.Reader, error) {
	_ = up.SetDeadline(time.Now().Add(handshakeTimeout))

	var out fasthttp.RequestHeader
	req.Header.CopyTo(&out)
	req.URI().DisablePathNormalizing = true
	out.SetRequestURIBytes(req.URI().RequestURI())
	out.SetHost(s.up.hostPort)
	out.Set(fasthttp.HeaderOrigin, loopbackOrigin)
	for _, h := range []string{"Keep-Alive", "Proxy-Authorization", "Proxy-Connection", fasthttp.HeaderTE, fasthttp.HeaderTrailer} {
		out.Del(h)
	}
	out.Set(fasthttp.HeaderConnection, "Upgrade")
	out.Set(fasthttp.HeaderUpgrade, "websocket")
	if _, err := up.Write(out.Header()); err != nil {
		return nil, nil, err
	}

	br := bufio.NewReaderSize(up, 4096)
	var raw []byte
	for {
		line, err := br.ReadSlice('\n')
		if err != nil {
			return nil, nil, err
		}
		raw = append(raw, line...)
		if len(raw) > maxHandshakeBytes {
			return nil, nil, errHandshakeTooLarge
		}
		if len(bytes.TrimRight(line, "\r\n")) == 0 {
			return raw, br, nil
		}
	}
}

func switchingProtocols(raw []byte) bool {
	status, _, _ := bytes.Cut(raw, []byte("\n"))
	fields := bytes.Fields(status)
	return len(fields) >= 2 && bytes.HasPrefix(fields[0], []byte("HTTP/1.")) && string(fields[1]) == "101"
}

// relayRefusal copies a non-101 handshake answer, with a bounded body, to the client.
func (s *Server) relayRefusal(ctx *fasthttp.RequestCtx, raw []byte, br *bufio.Reader) {
	var resp fasthttp.Response
	if err := resp.ReadLimitBody(bufio.NewReader(io.MultiReader(bytes.NewReader(raw), br)), maxRefusalBody); err != nil {
		s.upstreamError(ctx, err)
		return
	}
	resp.CopyTo(&ctx.Response)
	s.fromUpstream(&ctx.Response.Header)
	ctx.SetConnectionClose()
}

// pipe copies both directions until either side ends, then closes both.
func pipe(client net.Conn, fromUp io.Reader, up net.Conn) {
	var wg sync.WaitGroup
	wg.Go(func() {
		_, _ = io.Copy(up, client)
		_ = up.Close()
	})
	_, _ = io.Copy(client, fromUp)
	_ = client.Close()
	wg.Wait()
}
