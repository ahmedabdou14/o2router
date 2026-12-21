package edge

import (
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/ahmedabdou14/o2router/internal/compactapi"
	"github.com/ahmedabdou14/o2router/internal/routetree"
)

// RouteGroup names a set of public routes an allowlist-mode operator enables together.
type RouteGroup string

const (
	GroupHealth      RouteGroup = "health"
	GroupInference   RouteGroup = "inference"
	GroupAnthropic   RouteGroup = "anthropic"
	GroupMCP         RouteGroup = "mcp"
	GroupAudio       RouteGroup = "audio"
	GroupImages      RouteGroup = "images"
	GroupRealtime    RouteGroup = "realtime"
	GroupAgents      RouteGroup = "agents"
	GroupStateful    RouteGroup = "stateful"
	GroupPassthrough RouteGroup = "provider_passthrough"
)

func (g RouteGroup) known() bool {
	switch g {
	case GroupHealth, GroupInference, GroupAnthropic, GroupMCP,
		GroupAudio, GroupImages, GroupRealtime, GroupAgents, GroupStateful, GroupPassthrough:
		return true
	}
	return false
}

// removedGroups explains route groups that no longer exist on the public listener.
var removedGroups = map[RouteGroup]string{
	"admin": "/api and /ws are served only on the admin_api listener",
	"ui":    "the dashboard is no longer served by the gateway",
}

// Class says which listener may serve a route.
type Class int

const (
	// ClassNever is served on no listener: the UI.
	ClassNever Class = iota
	// ClassPublic is served on the public listener in passthrough mode. In allowlist
	// mode it needs its group enabled or extra_routes to name it.
	ClassPublic
	// ClassAdmin is served only on the admin listener.
	ClassAdmin
	// ClassAdminMCP is Bifrost's management API as MCP tools, served on the admin
	// listener only when admin_api.bifrost_mcp is set.
	ClassAdminMCP
	// ClassProbe is served on both listeners.
	ClassProbe
)

// inferenceRoots are protocol families whose routes are classified by the
// segments after the family prefix.
var inferenceRoots = map[string]bool{
	"v1":         true,
	"openai":     true,
	"genai":      true,
	"bedrock":    true,
	"cohere":     true,
	"litellm":    true,
	"langchain":  true,
	"pydanticai": true,
	"azure":      true,
	"elevenlabs": true,
}

// Classify returns the listener class and public group for a route, given as a
// Bifrost router template ("/v1/files/{file_id}") or as a decoded request path.
// It is the single route table both listeners and the route-inventory test use.
func Classify(method, path string) (Class, RouteGroup) {
	if path == "/" || !strings.HasPrefix(path, "/") {
		return ClassNever, ""
	}
	segs := strings.Split(path[1:], "/")
	root := segs[0]
	switch {
	case strings.HasPrefix(root, "{"), root == "robots.txt":
		return ClassNever, "" // the UI
	case root == "api", root == "ws", path == "/metrics":
		return ClassAdmin, ""
	case path == "/health":
		return ClassProbe, GroupHealth
	case root == "v1" && len(segs) > 1 && segs[1] == "mcp":
		return ClassAdminMCP, ""
	}
	return ClassPublic, publicGroup(method, path, segs)
}

// publicGroup returns "" for public routes in no group, such as /mcp/{slug},
// OAuth and IDE integrations, which allowlist mode serves only through extra_routes.
func publicGroup(method, path string, segs []string) RouteGroup {
	root := segs[0]
	switch {
	case path == compactapi.Path:
		return GroupInference
	case strings.HasSuffix(root, "_passthrough"):
		return GroupPassthrough
	case path == "/mcp":
		return GroupMCP
	case root == "agents":
		return GroupAgents
	case root == "voice-live":
		return GroupRealtime
	case root == "anthropic":
		if g := tailGroup(method, segs[1:]); g != GroupInference {
			return g
		}
		return GroupAnthropic
	case root == "genai" && genaiInteractions(segs):
		return GroupStateful
	case inferenceRoots[root]:
		return tailGroup(method, segs[1:])
	}
	return ""
}

func genaiInteractions(segs []string) bool {
	return (len(segs) > 2 && segs[2] == "interactions") ||
		(len(segs) > 6 && segs[2] == "projects" && segs[4] == "locations" && segs[6] == "interactions")
}

// tailGroup classifies the segments after an inference family prefix. The first
// segment naming non-token work wins, so version and provider prefixes in front
// of it do not matter.
func tailGroup(method string, segs []string) RouteGroup {
	for i, seg := range segs {
		if strings.HasPrefix(seg, "{") {
			continue
		}
		// Bifrost reads a Gemini action as the suffix after the last colon.
		name, action, _ := strings.CutLast(seg, ":")
		if g, ok := actionGroup(action); ok {
			return g
		}
		switch name {
		case "files", "upload", "batches", "batchPredictionJobs", "containers", "videos",
			"cachedContents", "operations", "model-invocation-job", "model-invocation-jobs", "async":
			return GroupStateful
		case "responses":
			if i+1 < len(segs) && segs[i+1] != "input_tokens" {
				return GroupStateful // stored responses, compact, cancel, input_items
			}
			if i+1 == len(segs) && method == "GET" {
				return GroupRealtime // the Responses WebSocket mode
			}
		case "audio", "speech", "speechtotext", "stt", "tts", "cognitiveservices",
			"text-to-speech", "speech-to-text", "text-to-dialogue":
			return GroupAudio
		case "images", "ocr":
			return GroupImages
		case "realtime", "live", "ws":
			return GroupRealtime
		case "decisions":
			return ""
		}
	}
	return GroupInference
}

// actionGroup classifies Gemini model actions: :predict is Imagen (or
// embeddings, which stay opt-in with it), :predictLongRunning is video, and
// :batchGenerateContent is a batch.
func actionGroup(action string) (RouteGroup, bool) {
	switch action {
	case "predict":
		return GroupImages, true
	case "predictLongRunning", "batchGenerateContent":
		return GroupStateful, true
	}
	return "", false
}

// Surface is the route table one gateway listener serves.
type Surface struct {
	// Admin selects the admin listener: admin and probe routes only.
	Admin bool
	// BifrostMCP also serves /v1/mcp on the admin listener.
	BifrostMCP bool
	// MCPOAuthConsent also serves GET /oauth2/authorize on the admin listener.
	MCPOAuthConsent bool
	// Routes lists the registered routes by method, as router.List returns them.
	Routes map[string][]string
}

// routeEntry is a registered route's decision on one listener.
type routeEntry struct {
	allowed bool
	// recheck classifies the request path again, because a catch-all template
	// (such as an Azure deployment path) can carry any operation.
	recheck bool
}

var denied = &routeEntry{}

// routeTable matches with the radix tree behind the gateway router, on the raw
// path the router reads, so each request gets the decision of the route the
// router will dispatch it to. Every registered route is in the table, denied
// ones included, so an allowed catch-all never wins over a denied static route.
type routeTable struct {
	methods map[string]*routetree.Tree[*routeEntry]
	// all serves every public route, as passthrough mode does.
	all     bool
	enabled map[RouteGroup]bool
}

func newRouteTable(cfg Config, s Surface) (*routeTable, error) {
	if s.Admin && (cfg.Mode == ModeAllowlist || len(cfg.AllowedGroups) > 0 || len(cfg.ExtraRoutes) > 0) {
		return nil, errors.New("edge: the admin listener serves a fixed route set; remove mode, allowed_groups and extra_routes")
	}
	t := &routeTable{methods: map[string]*routetree.Tree[*routeEntry]{}, all: cfg.Mode != ModeAllowlist, enabled: map[RouteGroup]bool{}}
	for _, g := range cfg.AllowedGroups {
		t.enabled[g] = true
	}
	explicit := map[string]bool{}
	for _, r := range cfg.ExtraRoutes {
		explicit[strings.TrimSpace(r)] = false
	}

	for method, paths := range s.Routes {
		for _, path := range paths {
			key := method + " " + path
			_, named := explicit[key]
			e, err := t.decide(s, method, path, named)
			if err != nil {
				return nil, err
			}
			if named {
				explicit[key] = true
			}
			tree := t.methods[method]
			if tree == nil {
				tree = routetree.New[*routeEntry]()
				t.methods[method] = tree
			}
			if err := tree.Add(path, e); err != nil {
				return nil, fmt.Errorf("edge: route table: %w", err)
			}
		}
	}
	for r, found := range explicit {
		if !found {
			return nil, fmt.Errorf("edge: extra route %q is not a registered route (want \"METHOD /template\" as the router lists it)", r)
		}
	}
	return t, nil
}

func (t *routeTable) decide(s Surface, method, path string, named bool) (*routeEntry, error) {
	if s.Admin && s.MCPOAuthConsent && method == "GET" && path == "/oauth2/authorize" {
		return &routeEntry{allowed: true}, nil
	}
	class, group := Classify(method, path)
	if named && class != ClassPublic && class != ClassProbe {
		return nil, fmt.Errorf("edge: extra route %q is not a public route", method+" "+path)
	}
	if !t.serves(s, class, group, named) {
		return denied, nil
	}
	// A route named in extra_routes is served whole, whatever its path carries.
	return &routeEntry{allowed: true, recheck: class == ClassPublic && !named && strings.Contains(path, ":*}")}, nil
}

func (t *routeTable) serves(s Surface, class Class, group RouteGroup, named bool) bool {
	switch class {
	case ClassAdmin:
		return s.Admin
	case ClassAdminMCP:
		return s.Admin && s.BifrostMCP
	case ClassProbe:
		return s.Admin || t.all || named || t.enabled[group]
	case ClassPublic:
		return !s.Admin && (t.all || named || (group != "" && t.enabled[group]))
	case ClassNever:
	}
	return false
}

// match reports whether rawPath is served for method on this listener and whether
// the route takes a request body. A CORS preflight is matched as the method it
// asks about.
func (t *routeTable) match(method, preflightMethod, rawPath string) (allowed, takesBody bool) {
	if method == "OPTIONS" && preflightMethod != "" {
		method = preflightMethod
	}
	// The router binds an empty segment to a parameter; no route takes one.
	if strings.Contains(rawPath, "//") {
		return false, false
	}
	e := t.lookup(method, rawPath)
	if e == nil || !e.allowed {
		return false, false
	}
	if e.recheck && !t.recheckAllowed(method, rawPath) {
		return false, false
	}
	// DELETE may carry a body: Bifrost's DELETE /api/logs takes the ids to delete.
	return true, method != "GET" && method != "HEAD"
}

// lookup tries the method's tree, then the router's wildcard-method tree.
func (t *routeTable) lookup(method, rawPath string) *routeEntry {
	if tree := t.methods[method]; tree != nil {
		if e, ok := tree.Get(rawPath); ok {
			return e
		}
	}
	if tree := t.methods["*"]; tree != nil {
		e, _ := tree.Get(rawPath)
		return e
	}
	return nil
}

func (t *routeTable) recheckAllowed(method, rawPath string) bool {
	decoded, err := url.PathUnescape(rawPath)
	if err != nil {
		return false
	}
	class, group := Classify(method, decoded)
	return class == ClassPublic && (t.all || t.enabled[group])
}

// invalidPath reports whether rawPath could decode or clean into a different route
// than the raw, case-sensitive path the allowlist and Bifrost's router match on. It
// rejects control characters, backslashes, and dot segments, raw or percent-encoded.
// An encoded slash is rejected in the segments allowlist decisions read (the first,
// and the second under /v1), and elsewhere may only separate names that are neither
// empty nor dots, because Bedrock routes take an ARN with encoded slashes as a later
// {modelId} segment.
func invalidPath(rawPath string) bool {
	if !strings.HasPrefix(rawPath, "/") {
		return true
	}
	segments := strings.Split(rawPath[1:], "/")
	for i, seg := range segments {
		if strings.ContainsFunc(seg, isUnsafePathRune) {
			return true
		}
		if !strings.Contains(seg, "%") {
			if seg == "." || seg == ".." {
				return true
			}
			continue
		}
		decoded, err := url.PathUnescape(seg)
		if err != nil || decoded == "." || decoded == ".." || strings.ContainsFunc(decoded, isUnsafePathRune) {
			return true
		}
		if badEncodedSlash(decoded, i == 0 || (i == 1 && segments[0] == "v1")) {
			return true
		}
	}
	return false
}

// badEncodedSlash reports whether a decoded segment's slashes are not allowed:
// any in a deciding segment, else one next to an empty or dot name.
func badEncodedSlash(decoded string, deciding bool) bool {
	if !strings.Contains(decoded, "/") {
		return false
	}
	if deciding {
		return true
	}
	for name := range strings.SplitSeq(decoded, "/") {
		if name == "" || name == "." || name == ".." {
			return true
		}
	}
	return false
}

func isUnsafePathRune(r rune) bool {
	return r < 0x20 || r == 0x7f || r == '\\'
}
