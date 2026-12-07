package generate

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"

	"github.com/brandonatecho/sbom-hub/internal/runner"
)

// imageRefRe accepts registry image references such as "ghcr.io/org/app:1.2" or
// "alpine@sha256:...". A leading "-" is rejected so a reference can never be read as a flag.
var imageRefRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/:@-]{0,254}$`)

// Syft drives Anchore's Syft, which inspects what is actually deployed: published
// application folders (IIS sites, publish output), archives (jar/war/zip) and container
// images. It needs no build and no source. It does not read .NET source trees or
// packages.config, and for Maven it only parses pom.xml without resolving transitives, so
// source repositories are better served by the Maven and .NET generators.
type Syft struct{ Run runner.Func }

func (s *Syft) Name() string { return "syft" }
func (s *Syft) Tool() string { return "syft" }

// Detect is true for any existing directory. The registry tries Syft last, as a fallback
// for directories that are neither Maven nor .NET source.
func (s *Syft) Detect(dir string) bool {
	fi, err := os.Stat(dir)
	return err == nil && fi.IsDir()
}

// Generate scans a directory or a single archive file.
func (s *Syft) Generate(ctx context.Context, path string) ([]byte, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	scheme := "dir:"
	if !fi.IsDir() {
		scheme = "file:"
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	return s.scan(ctx, scheme+abs)
}

// ScanImage scans a container image straight from its registry (no Docker daemon needed).
// Private registries use the credentials in the standard Docker config.
func (s *Syft) ScanImage(ctx context.Context, ref string) ([]byte, error) {
	if !imageRefRe.MatchString(ref) {
		return nil, fmt.Errorf("invalid image reference %q", ref)
	}
	return s.scan(ctx, "registry:"+ref)
}

func (s *Syft) scan(ctx context.Context, source string) ([]byte, error) {
	dir, err := os.MkdirTemp("", "sbomhub-syft-")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	out := filepath.Join(dir, "bom.json")
	if _, err := s.Run(ctx, "", "syft", "scan", source, "--quiet", "-o", "cyclonedx-json="+out); err != nil {
		return nil, fmt.Errorf("syft scan failed: %w", err)
	}
	b, err := os.ReadFile(out) //nolint:gosec // path is inside our own temp dir
	if err != nil {
		return nil, fmt.Errorf("syft finished but produced no output: %w", err)
	}
	return b, nil
}
