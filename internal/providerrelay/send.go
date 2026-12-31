package providerrelay

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/ahmedabdou14/o2router/internal/egress"
)

// sendOptions is the parsed form of AttemptOptions. The zero value adds nothing
// to the relay's own policy.
type sendOptions struct {
	upstream         *url.URL
	allowPrivate     bool
	allowHTTP        bool
	maxResponseBytes int64
	wrapTransport    func(http.RoundTripper) http.RoundTripper
}

func newAttempt(provider string, opts AttemptOptions) (*attemptEntry, error) {
	digest, hasDigest, err := parseExpectedDigest(opts.ExpectedBodySHA256)
	if err != nil {
		return nil, err
	}
	if opts.MaxResponseBytes < 0 {
		return nil, fmt.Errorf("%w: MaxResponseBytes must not be negative", ErrInvalidOptions)
	}
	var target targetSpec
	if opts.UpstreamURL != "" {
		if target = parseTargetSpec(opts.UpstreamURL); target.parseErr != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalidOptions, target.parseErr)
		}
	}
	return &attemptEntry{
		provider:           provider,
		expectedBodySHA256: digest,
		hasExpectedDigest:  hasDigest,
		upstream:           target.parsed,
		allowPrivate:       opts.AllowPrivate,
		allowHTTP:          opts.AllowHTTP,
		maxResponseBytes:   opts.MaxResponseBytes,
		wrapTransport:      opts.WrapTransport,
	}, nil
}

// upstreamSend is what every redirect hop of one provider send shares.
type upstreamSend struct {
	sendOptions
	relay         *Relay
	privateOrigin *url.URL // Where the provider's own AllowPrivate applies, if anywhere.
	credential    *CredentialConfig
	transport     *http.Transport
	onSend        func()
	onTooLarge    func()
}

type hopKey struct{}

// hop is the checked transport for one upstream request. A wrapper can refuse or
// decorate the send, but the hop dials once, only for the origin the relay
// checked, and only when the request still carries the hop's context.
type hop struct {
	*upstreamSend
	url      *url.URL
	policy   *egress.Policy
	body     preparedBody
	dialed   atomic.Bool
	tooLarge atomic.Bool
}

func (s *upstreamSend) withHop(ctx context.Context, u *url.URL, body preparedBody) context.Context {
	policy := s.relay.policy
	if s.allowPrivate || sameOrigin(s.privateOrigin, u) {
		policy = s.relay.privatePolicy
	}
	return withPinnedDNS(context.WithValue(ctx, hopKey{}, &hop{upstreamSend: s, url: u, policy: policy, body: body}))
}

func hopFromContext(ctx context.Context) *hop {
	h, _ := ctx.Value(hopKey{}).(*hop)
	return h
}

// BodyDigest returns the SHA-256 of the whole request body to a WrapTransport
// transport. It reports false when the relay streams the body without hashing
// all of it.
func BodyDigest(ctx context.Context) ([sha256.Size]byte, bool) {
	h := hopFromContext(ctx)
	if h == nil || !h.body.hasFullBodyDigest {
		return [sha256.Size]byte{}, false
	}
	return h.body.bodyDigest, true
}

func (h *hop) RoundTrip(req *http.Request) (*http.Response, error) {
	if hopFromContext(req.Context()) != h || !sameOrigin(h.url, req.URL) {
		closeBodyQuiet(req.Body)
		return nil, fmt.Errorf("%w: request left its checked hop", egress.ErrBlocked)
	}
	h.onSend()
	resp, err := h.transport.RoundTrip(req)
	if err != nil || h.maxResponseBytes == 0 || resp.Body == http.NoBody {
		return resp, err
	}
	// Capped below any wrapper, so a wrapper that buffers the body is bounded too.
	h.tooLarge.Store(resp.ContentLength > h.maxResponseBytes)
	resp.Body = &cappedBody{http.MaxBytesReader(nil, resp.Body, h.maxResponseBytes), h.onTooLarge}
	return resp, nil
}

// cappedBody reports overflow as egress.ErrResponseTooLarge, so it cannot be
// mistaken for a request body that hit its own http.MaxBytesReader.
type cappedBody struct {
	io.ReadCloser
	onTooLarge func()
}

func (b *cappedBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
		b.onTooLarge()
		return n, egress.ErrResponseTooLarge
	}
	return n, err
}

// forward checks upstreamURL, then sends in to it. It owns body.
func (r *Relay) forward(
	in *http.Request,
	provider string,
	target *providerTarget,
	opts sendOptions,
	upstreamURL *url.URL,
	body preparedBody,
) (*http.Response, context.Context, error) {
	if limit := r.cfg.MaxResponseBytes; opts.maxResponseBytes == 0 || (limit > 0 && limit < opts.maxResponseBytes) {
		opts.maxResponseBytes = limit
	}
	send := &upstreamSend{
		sendOptions: opts,
		relay:       r,
		credential:  target.credential,
		transport:   target.transport,
		onSend:      sync.OnceFunc(func() { r.requestsSent.Add(1) }),
		onTooLarge: sync.OnceFunc(func() {
			r.responsesTooLarge.Add(1)
			r.cfg.Logger.Warn("providerrelay: upstream response exceeded size limit", "provider", provider)
		}),
	}
	if send.transport == nil {
		send.transport = r.transport
	}
	// A provider's private-network allowance covers its registered URLs, not
	// whatever URL an attempt or a redirect names.
	onOrigin := sameOrigin(target.base.parsed, upstreamURL)
	if target.allowPrivate && (opts.upstream == nil || onOrigin) {
		send.privateOrigin = upstreamURL
	}

	ctx := send.withHop(in.Context(), upstreamURL, body)
	if target.credential != nil && !onOrigin {
		closeBodyQuiet(body.body)
		return nil, ctx, errCredentialOrigin
	}
	addrs, err := r.validateTargetURL(ctx, upstreamURL)
	if err != nil {
		closeBodyQuiet(body.body)
		return nil, ctx, err
	}
	out, err := buildOutboundRequest(ctx, in, upstreamURL, body.body, body.contentLength, target.credential)
	if err != nil {
		closeBodyQuiet(body.body)
		return nil, ctx, err
	}
	return r.executeWithRedirects(send, out, addrs)
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

// RoundTripper sends requests that do not come from Bifrost under the relay's
// egress policy, pinned DNS, body limits and opts. The target is req.URL unless
// opts.UpstreamURL replaces it, and opts.AllowHTTP covers either. A named
// provider must be registered. It lends its CA bundle and timeout, plus its
// credential and private-network allowance on its own origin. An empty provider
// lends nothing.
func (r *Relay) RoundTripper(provider string, opts AttemptOptions) http.RoundTripper {
	attempt, optsErr := newAttempt(provider, opts)
	return roundTripperFunc(func(req *http.Request) (*http.Response, error) {
		if req == nil {
			return nil, errNoURL
		}
		target, err := r.directTarget(provider)
		if req.URL == nil && opts.UpstreamURL == "" {
			err = errors.Join(err, errNoURL)
		}
		if err = errors.Join(optsErr, err); err != nil {
			closeBodyQuiet(req.Body)
			return nil, err
		}
		body, err := r.prepareBody(nil, req, attempt, !isIdempotentMethod(req.Method))
		if err != nil || body.hasFullBodyDigest {
			closeBodyQuiet(req.Body) // Refused or fully buffered. A streamed body closes itself.
		}
		if err != nil {
			return nil, err
		}
		send := attempt.sendOptions
		if send.upstream == nil {
			send.upstream = req.URL
		}
		resp, ctx, err := r.forward(req, provider, target, send, send.upstream, body)
		if err != nil {
			if !errors.Is(err, context.Canceled) {
				r.recordUpstreamError(ctx, provider, send.upstream.Hostname(), err)
			}
			return nil, err
		}
		// The request on the wire carries the provider credential.
		resp.Request = req
		return resp, nil
	})
}

func (r *Relay) directTarget(provider string) (*providerTarget, error) {
	if r == nil || !r.active.Load() {
		return nil, ErrClosed
	}
	if strings.TrimSpace(provider) == "" {
		return &providerTarget{}, nil
	}
	r.mu.RLock()
	target := r.targets[provider]
	r.mu.RUnlock()
	if target == nil {
		return nil, fmt.Errorf("providerrelay: provider %q is not registered", provider)
	}
	return target, nil
}
