package branding

import (
	"errors"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
)

const (
	minTextContrast = 4.5

	defaultAccentLight     = "#155e47"
	defaultAccentDark      = "#75c9a8"
	defaultAccentTextLight = "#155e47"
)

// rgb channels are 0-255 and a is 0-1.
type rgb struct {
	r float64
	g float64
	b float64
	a float64
}

// Theme surfaces each accent is drawn on or carries text against. Every one is checked because a
// translucent accent blends with each surface differently.
var (
	lightAccentSurfaces = []namedRGB{
		{"#f8f9fa", rgb{r: 248, g: 249, b: 250, a: 1}},
		{"#ffffff", rgb{r: 255, g: 255, b: 255, a: 1}},
	}
	darkAccentSurfaces = []namedRGB{
		{"#0e0f10", rgb{r: 14, g: 15, b: 16, a: 1}},
		{"#16181a", rgb{r: 22, g: 24, b: 26, a: 1}},
		{"#1d2023", rgb{r: 29, g: 32, b: 35, a: 1}},
	}

	hexColorRe = regexp.MustCompile(`^#[0-9a-fA-F]{3}([0-9a-fA-F]{3})?$`)
	rgbColorRe = regexp.MustCompile(`(?i)^rgba?\([0-9.,%/ ]+\)$`)
	hslColorRe = regexp.MustCompile(`(?i)^hsla?\([0-9.,%/ deg]+\)$`)
)

func resolveAccents(lightRaw, darkRaw string) (light, dark, lightText string, lightCustom, darkCustom bool, err error) {
	light, lightCustom, err = resolveOneAccent("accent_color_light", lightRaw, defaultAccentLight, checkLightAccent)
	if err != nil {
		return "", "", "", false, false, err
	}
	dark, darkCustom, err = resolveOneAccent("accent_color_dark", darkRaw, defaultAccentDark, checkDarkAccent)
	if err != nil {
		return "", "", "", false, false, err
	}
	lightText = defaultAccentTextLight
	if lightCustom {
		lightText = light
	}
	return light, dark, lightText, lightCustom, darkCustom, nil
}

func resolveOneAccent(field, raw, fallback string, check func(rgb) error) (string, bool, error) {
	color := strings.TrimSpace(raw)
	if color == "" {
		return fallback, false, nil
	}
	if len(color) > maxAccentLen {
		return "", false, fmt.Errorf("branding: %s exceeds maximum length", field)
	}
	parsed, err := parseBrandColor(color)
	if err != nil {
		return "", false, fmt.Errorf("branding: invalid %s %q (%w)", field, color, err)
	}
	if err := check(parsed); err != nil {
		return "", false, fmt.Errorf("branding: invalid %s %q (%w)", field, color, err)
	}
	return color, !strings.EqualFold(color, fallback), nil
}

type namedRGB struct {
	label string
	rgb   rgb
}

func checkLightAccent(c rgb) error {
	return requireTextContrastOn(c, lightAccentSurfaces)
}

func checkDarkAccent(c rgb) error {
	return requireTextContrastOn(c, darkAccentSurfaces)
}

func requireTextContrastOn(c rgb, surfaces []namedRGB) error {
	for _, s := range surfaces {
		if err := requireTextContrast(c, s.rgb, s.label); err != nil {
			return err
		}
	}
	return nil
}

func requireTextContrast(fg, bg rgb, bgLabel string) error {
	ratio := contrastRatio(fg, bg)
	if ratio+1e-6 < minTextContrast {
		return fmt.Errorf("contrast %.2f:1 on %s is below WCAG AA %.1f:1", ratio, bgLabel, minTextContrast)
	}
	return nil
}

func contrastRatio(fg, bg rgb) float64 {
	l1 := relativeLuminance(fg.over(bg))
	l2 := relativeLuminance(bg)
	if l1 < l2 {
		l1, l2 = l2, l1
	}
	return (l1 + 0.05) / (l2 + 0.05)
}

func (c rgb) over(bg rgb) rgb {
	if c.a >= 1 {
		return rgb{r: c.r, g: c.g, b: c.b, a: 1}
	}
	a := c.a
	if a < 0 {
		a = 0
	}
	return rgb{
		r: c.r*a + bg.r*(1-a),
		g: c.g*a + bg.g*(1-a),
		b: c.b*a + bg.b*(1-a),
		a: 1,
	}
}

func relativeLuminance(c rgb) float64 {
	return 0.2126*channelLin(c.r) + 0.7152*channelLin(c.g) + 0.0722*channelLin(c.b)
}

func channelLin(c float64) float64 {
	s := c / 255
	if s <= 0.04045 {
		return s / 12.92
	}
	return math.Pow((s+0.055)/1.055, 2.4)
}

func parseBrandColor(raw string) (rgb, error) {
	switch {
	case hexColorRe.MatchString(raw):
		return parseHex(raw)
	case rgbColorRe.MatchString(raw):
		return parseRGBFunc(raw)
	case hslColorRe.MatchString(raw):
		return parseHSLFunc(raw)
	default:
		return rgb{}, errors.New("expected #RGB, #RRGGBB, rgb(), or hsl()")
	}
}

func parseHex(raw string) (rgb, error) {
	h := raw[1:]
	if len(h) == 3 {
		h = string([]byte{h[0], h[0], h[1], h[1], h[2], h[2]})
	}
	n, err := strconv.ParseUint(h, 16, 32)
	if err != nil {
		return rgb{}, err
	}
	return rgb{
		r: float64(n >> 16),
		g: float64((n >> 8) & 0xff),
		b: float64(n & 0xff),
		a: 1,
	}, nil
}

func parseRGBFunc(raw string) (rgb, error) {
	parts, err := colorArgs(raw)
	if err != nil {
		return rgb{}, err
	}
	if len(parts) != 3 && len(parts) != 4 {
		return rgb{}, errors.New("expected #RGB, #RRGGBB, rgb(), or hsl()")
	}
	channels := make([]float64, 3)
	for i := range channels {
		channels[i], err = parseChannel(parts[i])
		if err != nil {
			return rgb{}, err
		}
	}
	alpha := 1.0
	if len(parts) == 4 {
		alpha, err = parseAlpha(parts[3])
		if err != nil {
			return rgb{}, err
		}
	}
	return rgb{r: channels[0], g: channels[1], b: channels[2], a: alpha}, nil
}

func parseHSLFunc(raw string) (rgb, error) {
	parts, err := colorArgs(raw)
	if err != nil {
		return rgb{}, err
	}
	if len(parts) != 3 && len(parts) != 4 {
		return rgb{}, errors.New("expected #RGB, #RRGGBB, rgb(), or hsl()")
	}
	hue, err := parseHue(parts[0])
	if err != nil {
		return rgb{}, err
	}
	sat, err := parsePercent(parts[1])
	if err != nil {
		return rgb{}, err
	}
	light, err := parsePercent(parts[2])
	if err != nil {
		return rgb{}, err
	}
	alpha := 1.0
	if len(parts) == 4 {
		alpha, err = parseAlpha(parts[3])
		if err != nil {
			return rgb{}, err
		}
	}
	r, g, b := hslToRGB(hue, sat, light)
	return rgb{r: r * 255, g: g * 255, b: b * 255, a: alpha}, nil
}

func colorArgs(raw string) ([]string, error) {
	open := strings.IndexByte(raw, '(')
	end := strings.LastIndexByte(raw, ')')
	if open < 0 || end <= open {
		return nil, errors.New("expected #RGB, #RRGGBB, rgb(), or hsl()")
	}
	parts := strings.Split(raw[open+1:end], ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			return nil, errors.New("expected #RGB, #RRGGBB, rgb(), or hsl()")
		}
		out = append(out, part)
	}
	return out, nil
}

func parseChannel(raw string) (float64, error) {
	if strings.HasSuffix(raw, "%") {
		pct, err := parsePercent(raw)
		if err != nil {
			return 0, err
		}
		return pct * 255, nil
	}
	n, err := strconv.ParseFloat(raw, 64)
	if err != nil || n < 0 || n > 255 {
		return 0, errors.New("expected #RGB, #RRGGBB, rgb(), or hsl()")
	}
	return n, nil
}

func parsePercent(raw string) (float64, error) {
	raw = strings.TrimSuffix(strings.TrimSpace(raw), "%")
	n, err := strconv.ParseFloat(raw, 64)
	if err != nil || n < 0 || n > 100 {
		return 0, errors.New("expected #RGB, #RRGGBB, rgb(), or hsl()")
	}
	return n / 100, nil
}

func parseHue(raw string) (float64, error) {
	raw = strings.TrimSuffix(strings.TrimSpace(raw), "deg")
	n, err := strconv.ParseFloat(raw, 64)
	if err != nil {
		return 0, errors.New("expected #RGB, #RRGGBB, rgb(), or hsl()")
	}
	return math.Mod(math.Mod(n, 360)+360, 360), nil
}

func parseAlpha(raw string) (float64, error) {
	if strings.HasSuffix(raw, "%") {
		return parsePercent(raw)
	}
	n, err := strconv.ParseFloat(raw, 64)
	if err != nil || n < 0 || n > 1 {
		return 0, errors.New("expected #RGB, #RRGGBB, rgb(), or hsl()")
	}
	return n, nil
}

func hslToRGB(h, s, l float64) (float64, float64, float64) {
	c := (1 - math.Abs(2*l-1)) * s
	hp := math.Mod(h/60, 6)
	x := c * (1 - math.Abs(math.Mod(hp, 2)-1))
	var r, g, b float64
	switch {
	case hp < 1:
		r, g, b = c, x, 0
	case hp < 2:
		r, g, b = x, c, 0
	case hp < 3:
		r, g, b = 0, c, x
	case hp < 4:
		r, g, b = 0, x, c
	case hp < 5:
		r, g, b = x, 0, c
	default:
		r, g, b = c, 0, x
	}
	m := l - c/2
	return r + m, g + m, b + m
}
