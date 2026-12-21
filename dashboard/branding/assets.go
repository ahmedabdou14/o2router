package branding

import "embed"

// Canonical O2 Router marks. site/ and image builds can copy dashboard/branding/assets/*.svg
// from the same files this binary embeds.
//
//go:embed assets/*.svg
var embeddedSVG embed.FS

var (
	defaultLogoLightSVG []byte
	defaultLogoDarkSVG  []byte
	defaultIconLightSVG []byte
	defaultIconDarkSVG  []byte
	defaultFaviconSVG   []byte
)

func init() {
	defaultLogoLightSVG = readEmbeddedSVG("assets/logo-light.svg")
	defaultLogoDarkSVG = readEmbeddedSVG("assets/logo-dark.svg")
	defaultIconLightSVG = readEmbeddedSVG("assets/mark-light.svg")
	defaultIconDarkSVG = readEmbeddedSVG("assets/mark-dark.svg")
	defaultFaviconSVG = readEmbeddedSVG("assets/favicon.svg")
}

func readEmbeddedSVG(name string) []byte {
	data, err := embeddedSVG.ReadFile(name)
	if err != nil {
		panic("branding: missing embedded asset " + name)
	}
	return data
}
