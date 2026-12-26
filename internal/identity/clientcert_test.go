package identity_test

import (
	"crypto/sha256"
	"encoding/base64"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"

	"github.com/ahmedabdou14/o2router/internal/clientcert"
	"github.com/ahmedabdou14/o2router/internal/identity"
)

func TestClientCertThumbprint(t *testing.T) {
	t.Parallel()
	if _, ok := identity.ClientCertThumbprint(nil); ok {
		t.Fatal("nil context must return false")
	}
	ctx := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
	if _, ok := identity.ClientCertThumbprint(ctx); ok {
		t.Fatal("unset context must return false")
	}

	sum := sha256.Sum256([]byte("cert-der-bytes"))
	thumb := base64.RawURLEncoding.EncodeToString(sum[:])
	ctx.SetValue(clientcert.Key, thumb)

	got, ok := identity.ClientCertThumbprint(ctx)
	if !ok || got != thumb {
		t.Fatalf("ClientCertThumbprint() = (%q, %v), want (%q, true)", got, ok, thumb)
	}
}
