package main

import "embed"

// Populated by `node dashboard/web/build.mjs`; ui/.gitkeep keeps clean checkouts buildable.
//
//go:embed all:ui
var embeddedUI embed.FS
