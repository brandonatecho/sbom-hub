package generate

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/brandonatecho/sbom-hub/internal/runner"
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
	// Legacy packages.config scans read the files directly and do no restore, so only
	// SDK-style projects can be routed through Echo.
	if r, ok := echoRouting(ctx); ok {
		if legacy {
			warn(ctx, "dotnet: packages.config projects are not restored, so Echo routing does not apply; use the coverage report")
		} else {
			b, err := d.run(ctx, dir, target, legacy, &r)
			if err == nil {
				return b, nil
			}
			warn(ctx, "dotnet: restoring through Echo failed, fell back to upstream: %v", err)
		}
	}
	return d.run(ctx, dir, target, legacy, nil)
}

func (d *Dotnet) run(ctx context.Context, dir, target string, legacy bool, r *EchoRouting) ([]byte, error) {
	outDir, err := os.MkdirTemp("", "sbomhub-dotnet-")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(outDir) }()

	args := []string{target, "-o", outDir, "-fn", "bom.json", "-F", "Json"}
	if legacy {
		args = append(args, "-rs") // scan recursively for packages.config
	}
	if r != nil {
		if err := requireKeyEnv(); err != nil {
			return nil, err
		}
		cfg, cleanup, err := writeTemp("NuGet.Config", NuGetConfig(r.Username))
		if err != nil {
			return nil, err
		}
		defer cleanup()
		// An isolated packages folder: packages already in the global cache would otherwise satisfy
		// the restore without ever contacting Echo.
		pkgs, err := os.MkdirTemp("", "sbomhub-nuget-")
		if err != nil {
			return nil, err
		}
		defer func() { _ = os.RemoveAll(pkgs) }()
		if _, err := d.Run(ctx, dir, "dotnet", "restore", target, "--configfile", cfg, "--packages", pkgs, "--force", "--no-cache"); err != nil {
			return nil, fmt.Errorf("dotnet restore through Echo failed: %w", err)
		}
		args = append(args, "-dpr") // we restored already; the tool must not restore from nuget.org again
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
