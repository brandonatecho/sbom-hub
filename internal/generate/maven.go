package generate

import (
	"context"
	"fmt"
	"os"
	"path/filepath"

	"github.com/brandonatecho/sbom-hub/internal/runner"
)

// CycloneDXMavenPlugin is the pinned plugin coordinate used for BOM generation.
const CycloneDXMavenPlugin = "org.cyclonedx:cyclonedx-maven-plugin:2.9.1"

// Maven drives the CycloneDX Maven plugin (makeAggregateBom) against a pom.xml project.
type Maven struct{ Run runner.Func }

func (m *Maven) Name() string { return "maven" }
func (m *Maven) Tool() string { return "mvn" }

func (m *Maven) Detect(dir string) bool {
	_, err := os.Stat(filepath.Join(dir, "pom.xml"))
	return err == nil
}

// Generate runs the aggregate goal, which covers multi-module builds and also
// works for single-module projects, and reads target/bom.json from dir.
// With Echo routing on ctx, dependencies resolve through Echo's Maven index
// (isolated local repository, so cached upstream jars cannot mask it); if that
// build fails, it retries against upstream and emits a warning.
func (m *Maven) Generate(ctx context.Context, dir string) ([]byte, error) {
	if !m.Detect(dir) {
		return nil, ErrNotApplicable
	}
	if r, ok := echoRouting(ctx); ok {
		b, err := m.run(ctx, dir, &r)
		if err == nil {
			return b, nil
		}
		warn(ctx, "maven: resolving through Echo failed, fell back to upstream: %v", err)
	}
	return m.run(ctx, dir, nil)
}

func (m *Maven) run(ctx context.Context, dir string, r *EchoRouting) ([]byte, error) {
	out := filepath.Join(dir, "target", "bom.json")
	_ = os.Remove(out) // never return a stale BOM from a previous run
	args := []string{"--batch-mode", "--no-transfer-progress"}
	if r != nil {
		if err := requireKeyEnv(); err != nil {
			return nil, err
		}
		settings, cleanup, err := writeTemp("settings.xml", MavenSettings(r.Username))
		if err != nil {
			return nil, err
		}
		defer cleanup()
		repo, err := os.MkdirTemp("", "sbomhub-m2-")
		if err != nil {
			return nil, err
		}
		defer func() { _ = os.RemoveAll(repo) }()
		args = append(args, "-s", settings, "-Dmaven.repo.local="+repo)
	}
	args = append(args,
		CycloneDXMavenPlugin+":makeAggregateBom",
		"-DoutputFormat=json",
		"-DoutputName=bom",
		"-DschemaVersion=1.6",
		"-DincludeTestScope=false",
		// Many repos set maven.deploy.skip on the root; the plugin would otherwise skip them.
		"-Dcyclonedx.skipNotDeployed=false",
	)
	if _, err := m.Run(ctx, dir, "mvn", args...); err != nil {
		return nil, fmt.Errorf("maven sbom generation failed: %w", err)
	}
	b, err := os.ReadFile(out) //nolint:gosec // fixed path under the scanned project
	if err != nil {
		return nil, fmt.Errorf("maven finished but %s was not produced: %w", out, err)
	}
	return b, nil
}
