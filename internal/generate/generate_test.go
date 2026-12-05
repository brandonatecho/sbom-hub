package generate

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestMavenGenerateUsesAggregateGoalAndReadsBOM(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "pom.xml"), []byte("<project/>"), 0o644); err != nil {
		t.Fatal(err)
	}
	var gotName string
	var gotArgs []string
	m := &Maven{Run: func(_ context.Context, d, name string, args ...string) ([]byte, error) {
		gotName, gotArgs = name, args
		_ = os.MkdirAll(filepath.Join(d, "target"), 0o755)
		return nil, os.WriteFile(filepath.Join(d, "target", "bom.json"), []byte(`{"bomFormat":"CycloneDX"}`), 0o644)
	}}
	b, err := m.Generate(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if gotName != "mvn" || !strings.Contains(strings.Join(gotArgs, " "), CycloneDXMavenPlugin+":makeAggregateBom") {
		t.Fatalf("unexpected command: %s %v", gotName, gotArgs)
	}
	if !contains(gotArgs, "-Dcyclonedx.skipNotDeployed=false") {
		t.Fatalf("must include modules that skip deploy: %v", gotArgs)
	}
	if !strings.Contains(string(b), "CycloneDX") {
		t.Fatalf("bom not returned: %s", b)
	}
}

func TestMavenDoesNotReturnStaleBOM(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "pom.xml"), []byte("<project/>"), 0o644)
	_ = os.MkdirAll(filepath.Join(dir, "target"), 0o755)
	_ = os.WriteFile(filepath.Join(dir, "target", "bom.json"), []byte(`{"stale":true}`), 0o644)
	m := &Maven{Run: func(context.Context, string, string, ...string) ([]byte, error) { return nil, nil }}
	if _, err := m.Generate(context.Background(), dir); err == nil {
		t.Fatal("expected error when the plugin produces no BOM, got stale data")
	}
}

func TestMavenNotApplicableWithoutPom(t *testing.T) {
	m := &Maven{}
	if _, err := m.Generate(context.Background(), t.TempDir()); !errors.Is(err, ErrNotApplicable) {
		t.Fatalf("got %v", err)
	}
}

// Real end-to-end run; skipped unless a JDK and mvn are installed and RUN_MAVEN_E2E=1.
func TestMavenRealGeneration(t *testing.T) {
	if os.Getenv("RUN_MAVEN_E2E") != "1" {
		t.Skip("set RUN_MAVEN_E2E=1 to run (needs mvn, a JDK and network)")
	}
	if _, err := exec.LookPath("mvn"); err != nil {
		t.Skip("mvn not installed")
	}
	src, _ := filepath.Abs("testdata/maven-app")
	dir := t.TempDir()
	b, _ := os.ReadFile(filepath.Join(src, "pom.xml"))
	_ = os.WriteFile(filepath.Join(dir, "pom.xml"), b, 0o644)
	out, err := NewRegistry().Gens()[0].Generate(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Components []struct{ Purl string } `json:"components"`
	}
	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, c := range doc.Components {
		if strings.HasPrefix(c.Purl, "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1") {
			found = true
		}
	}
	if !found {
		t.Fatalf("log4j-core 2.14.1 missing from %d components", len(doc.Components))
	}
}

func TestDotnetDetect(t *testing.T) {
	d := &Dotnet{}
	root := t.TempDir()
	if d.Detect(root) {
		t.Fatal("empty dir must not match")
	}
	_ = os.WriteFile(filepath.Join(root, "app.csproj"), []byte("<Project/>"), 0o644)
	if !d.Detect(root) {
		t.Fatal("csproj should match")
	}
	legacy := t.TempDir()
	_ = os.MkdirAll(filepath.Join(legacy, "src", "Web"), 0o755)
	_ = os.WriteFile(filepath.Join(legacy, "src", "Web", "packages.config"), []byte("<packages/>"), 0o644)
	tgt, isLegacy, ok := d.target(legacy)
	if !ok || !isLegacy || tgt != legacy {
		t.Fatalf("legacy detection wrong: %v %v %v", tgt, isLegacy, ok)
	}
}

func TestDotnetArgsForLegacyAndSDK(t *testing.T) {
	var args []string
	run := func(_ context.Context, _ string, _ string, a ...string) ([]byte, error) {
		args = a
		// emulate the tool writing bom.json into the -o directory
		for i, v := range a {
			if v == "-o" {
				_ = os.WriteFile(filepath.Join(a[i+1], "bom.json"), []byte("{}"), 0o644)
			}
		}
		return nil, nil
	}
	legacy := t.TempDir()
	_ = os.WriteFile(filepath.Join(legacy, "packages.config"), []byte("<packages/>"), 0o644)
	if _, err := (&Dotnet{Run: run}).Generate(context.Background(), legacy); err != nil {
		t.Fatal(err)
	}
	if !contains(args, "-rs") {
		t.Fatalf("legacy must use -rs: %v", args)
	}
	sdk := t.TempDir()
	_ = os.WriteFile(filepath.Join(sdk, "a.csproj"), []byte("<Project/>"), 0o644)
	if _, err := (&Dotnet{Run: run}).Generate(context.Background(), sdk); err != nil {
		t.Fatal(err)
	}
	if contains(args, "-rs") {
		t.Fatalf("sdk project must not use -rs: %v", args)
	}
}

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

func TestSPDXToCycloneDX(t *testing.T) {
	in, err := os.ReadFile("testdata/github-spdx.json")
	if err != nil {
		t.Fatal(err)
	}
	bom, n, skipped, err := SPDXToCycloneDX(in, "demo")
	if err != nil {
		t.Fatal(err)
	}
	if n == 0 || skipped < 1 {
		t.Fatalf("components=%d skipped=%d", n, skipped)
	}
	var doc map[string]any
	if err := json.Unmarshal(bom, &doc); err != nil {
		t.Fatal(err)
	}
	if doc["bomFormat"] != "CycloneDX" || doc["specVersion"] != "1.5" {
		t.Fatalf("bad header: %v", doc)
	}
	if !strings.HasPrefix(doc["serialNumber"].(string), "urn:uuid:") {
		t.Fatal("bad serial")
	}
	if _, _, _, err := SPDXToCycloneDX([]byte(`{"x":1}`), "demo"); err == nil {
		t.Fatal("non-SPDX input must be rejected")
	}
}

func TestRegistry(t *testing.T) {
	r := NewRegistry()
	if _, err := r.Get("nope"); err == nil {
		t.Fatal("unknown generator must error")
	}
	if len(r.List()) != 2 {
		t.Fatalf("expected maven+dotnet, got %v", r.List())
	}
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "pom.xml"), []byte("<project/>"), 0o644)
	g, err := r.Detect(dir)
	if err != nil || g.Name() != "maven" {
		t.Fatalf("detect: %v %v", g, err)
	}
}
