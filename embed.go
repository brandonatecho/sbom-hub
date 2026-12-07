// Package sbomhub embeds the project's user documentation so the binary carries its own guides.
package sbomhub

import "embed"

// Docs holds README.md and docs/*.md. The web UI's Docs tab and `sbom-hub docs` read from it.
//
//go:embed README.md docs/*.md
var Docs embed.FS
