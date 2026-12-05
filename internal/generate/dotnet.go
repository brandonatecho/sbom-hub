package generate

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/buildecho/sbom-hub/internal/runner"
)

// Dotnet drives the CycloneDX for .NET global tool (dotnet-cyclonedx).
// SDK-style projects/solutions are resolved through MSBuild; legacy
// .NET Framework apps are found by recursively scanning packages.config.
type Dotnet struct{ Run runner.Func }

func (d *Dotnet) Name() string { return "dotnet" }
func (d *Dotnet) Tool() string { return "dotnet-cyclonedx" }

// target returns the project file to analyse, or "" with legacy=true when only
// packages.config files exist.
func (d *Dotnet) target(dir string) (target string, legacy bool, ok bool) {
	for _, pat := range []string{"*.sln", "*.slnx", "*.csproj", "*.vbproj", "*.fsproj"} {
		if m, _ := filepath.Glob(filepath.Join(dir, pat)); len(m) > 0 {
			return m[0], false, true
		}
	}
	found := false
	_ = filepath.WalkDir(dir, func(p string, e fs.DirEntry, err error) error {
		if err != nil || found {
			return filepath.SkipDir
		}
		if e.IsDir() && (e.Name() == ".git" || e.Name() == "node_modules") {
			return filepath.SkipDir
		}
		if !e.IsDir() && strings.EqualFold(e.Name(), "packages.config") {
			found = true
		}
		return nil
	})
	if found {
		return dir, true, true
	}
	return "", false, false
}

func (d *Dotnet) Detect(dir string) bool { _, _, ok := d.target(dir); return ok }

func (d *Dotnet) Generate(ctx context.Context, dir string) ([]byte, error) {
	target, legacy, ok := d.target(dir)
	if !ok {
		return nil, ErrNotApplicable
	}
	outDir, err := os.MkdirTemp("", "sbomhub-dotnet-")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(outDir) }()

	args := []string{target, "-o", outDir, "-fn", "bom.json", "-F", "Json"}
	if legacy {
		args = append(args, "-rs") // scan recursively for packages.config
	}
	if _, err := d.Run(ctx, dir, "dotnet-cyclonedx", args...); err != nil {
		return nil, fmt.Errorf("dotnet sbom generation failed: %w", err)
	}
	b, err := os.ReadFile(filepath.Join(outDir, "bom.json")) //nolint:gosec // path is inside our own temp dir
	if err != nil {
		return nil, fmt.Errorf("dotnet-cyclonedx finished but produced no bom.json: %w", err)
	}
	return b, nil
}
