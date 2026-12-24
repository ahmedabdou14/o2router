package mcpguard

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"net/url"
	"strings"
)

const maxSSEEndpointEventBytes = 64 << 10

var errInvalidSSEEndpoint = errors.New("mcpguard: sse endpoint rejected")

// sseEndpointRewriter wraps an upstream text/event-stream body and rewrites
// same-origin `event: endpoint` data URIs to the relay's /e/<token> endpoint
// prefix so legacy HTTP+SSE MCP clients post JSON-RPC messages back through
// the loopback relay instead of escaping to the relay root or another origin.
type sseEndpointRewriter struct {
	body   io.ReadCloser
	br     *bufio.Reader
	target *url.URL
	token  string

	outBuf bytes.Buffer
	err    error

	pending      [][]byte
	pendingBytes int
	isEndpoint   bool
	passthrough  bool
	inLongLine   bool
}

func newSSEEndpointRewriter(body io.ReadCloser, target *url.URL, token string) io.ReadCloser {
	return &sseEndpointRewriter{
		body:   body,
		br:     bufio.NewReaderSize(body, maxSSEEndpointEventBytes),
		target: target.Clone(),
		token:  token,
	}
}

func (r *sseEndpointRewriter) Close() error {
	return r.body.Close()
}

func (r *sseEndpointRewriter) Read(p []byte) (int, error) {
	for {
		if r.outBuf.Len() > 0 {
			return r.outBuf.Read(p)
		}
		if r.err != nil {
			return 0, r.err
		}

		line, err := r.br.ReadSlice('\n')
		if len(line) > 0 {
			if errors.Is(err, bufio.ErrBufferFull) {
				if procErr := r.processLongLineChunk(line); procErr != nil {
					_ = r.body.Close()
					r.err = procErr
					return 0, procErr
				}
				continue
			}
			if procErr := r.processLine(line); procErr != nil {
				_ = r.body.Close()
				r.err = procErr
				return 0, procErr
			}
		}

		if err != nil && !errors.Is(err, bufio.ErrBufferFull) {
			if finErr := r.finalizeEOF(); finErr != nil {
				_ = r.body.Close()
				r.err = finErr
				return 0, finErr
			}
			r.err = err
		}
	}
}

func (r *sseEndpointRewriter) processLongLineChunk(chunk []byte) error {
	if r.isEndpoint {
		return errInvalidSSEEndpoint
	}
	if !r.inLongLine {
		if _, ok := parseSSEField(chunk, "event"); ok {
			return errInvalidSSEEndpoint
		}
		r.flushToPassthrough()
		r.inLongLine = true
	}
	r.outBuf.Write(chunk)
	return nil
}

func (r *sseEndpointRewriter) flushToPassthrough() {
	if !r.passthrough {
		for _, prev := range r.pending {
			r.outBuf.Write(prev)
		}
		r.pending = nil
		r.pendingBytes = 0
		r.isEndpoint = false
		r.passthrough = true
	}
}

func (r *sseEndpointRewriter) resetEvent() {
	r.pending = nil
	r.pendingBytes = 0
	r.isEndpoint = false
	r.passthrough = false
	r.inLongLine = false
}

func (r *sseEndpointRewriter) processLine(line []byte) error {
	if r.inLongLine {
		r.outBuf.Write(line)
		r.inLongLine = false
		return nil
	}
	blank := isBlankSSELine(line)
	if blank {
		if r.passthrough {
			r.outBuf.Write(line)
			r.resetEvent()
			return nil
		}
		return r.finishBufferedEvent(line)
	}

	if eventName, ok := parseSSEField(line, "event"); ok {
		isEP := strings.TrimSpace(eventName) == "endpoint"
		if r.passthrough {
			if isEP {
				return errInvalidSSEEndpoint
			}
			r.outBuf.Write(line)
			return nil
		}
		// WHATWG SSE: the last event: field in an event determines its type.
		r.isEndpoint = isEP
	} else if r.passthrough {
		r.outBuf.Write(line)
		return nil
	}

	if r.pendingBytes+len(line) > maxSSEEndpointEventBytes {
		if r.isEndpoint {
			return errInvalidSSEEndpoint
		}
		r.flushToPassthrough()
		r.outBuf.Write(line)
		return nil
	}

	r.pending = append(r.pending, bytes.Clone(line))
	r.pendingBytes += len(line)
	return nil
}

func (r *sseEndpointRewriter) finalizeEOF() error {
	if len(r.pending) == 0 {
		return nil
	}
	return r.finishBufferedEvent(nil)
}

func (r *sseEndpointRewriter) finishBufferedEvent(blankLine []byte) error {
	if !r.isEndpoint {
		for _, prev := range r.pending {
			r.outBuf.Write(prev)
		}
		if len(blankLine) > 0 {
			r.outBuf.Write(blankLine)
		}
		r.resetEvent()
		return nil
	}

	var dataParts []string
	var nonDataLines [][]byte
	for _, prev := range r.pending {
		if val, ok := parseSSEField(prev, "data"); ok {
			dataParts = append(dataParts, val)
			continue
		}
		nonDataLines = append(nonDataLines, prev)
	}

	rewritten, err := rewriteSSEEndpointURI(strings.Join(dataParts, "\n"), r.target, r.token)
	if err != nil {
		r.resetEvent()
		return err
	}

	for _, prev := range nonDataLines {
		r.outBuf.Write(prev)
	}
	r.outBuf.WriteString("data: ")
	r.outBuf.WriteString(rewritten)
	r.outBuf.WriteByte('\n')
	if len(blankLine) > 0 {
		r.outBuf.Write(blankLine)
	}
	r.resetEvent()
	return nil
}

func isBlankSSELine(line []byte) bool {
	return len(line) == 0 ||
		(len(line) == 1 && line[0] == '\n') ||
		(len(line) == 2 && line[0] == '\r' && line[1] == '\n')
}

func parseSSEField(line []byte, field string) (string, bool) {
	trimmed := bytes.TrimRight(line, "\r\n")
	colon := bytes.IndexByte(trimmed, ':')
	if colon <= 0 {
		return "", false
	}
	if string(trimmed[:colon]) != field {
		return "", false
	}
	val := trimmed[colon+1:]
	if len(val) > 0 && val[0] == ' ' {
		val = val[1:]
	}
	return string(val), true
}

func rewriteSSEEndpointURI(raw string, target *url.URL, token string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || target == nil || token == "" || strings.ContainsAny(trimmed, "\r\n\x00") {
		return "", errInvalidSSEEndpoint
	}
	ref, err := url.Parse(trimmed)
	if err != nil || ref.Opaque != "" || ref.User != nil {
		return "", errInvalidSSEEndpoint
	}
	if hasDotDotSegment(ref.Path) {
		return "", errInvalidSSEEndpoint
	}
	resolved := target.ResolveReference(ref)
	if resolved.User != nil || !sameOrigin(target, resolved) || hasDotDotSegment(resolved.Path) {
		return "", errInvalidSSEEndpoint
	}
	escapedPath := resolved.EscapedPath()
	if escapedPath == "" {
		escapedPath = "/"
	}
	if !strings.HasPrefix(escapedPath, "/") {
		escapedPath = "/" + escapedPath
	}
	out := relayEndpointPrefix + token + escapedPath
	if resolved.RawQuery != "" {
		out += "?" + resolved.RawQuery
	}
	return out, nil
}
