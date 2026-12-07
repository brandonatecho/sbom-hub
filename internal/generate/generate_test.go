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
	if len(r.List()) != 3 {
		t.Fatalf("expected maven+dotnet+syft, got %v", r.List())
	}
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "pom.xml"), []byte("<project/>"), 0o644)
	g, err := r.Detect(dir)
	if err != nil || g.Name() != "maven" {
		t.Fatalf("detect: %v %v", g, err)
	}
}

func writeBOMRunner(calls *[][]string, failFirst bool) func(context.Context, string, string, ...string) ([]byte, error) {
	n := 0
	return func(_ context.Context, d, name string, args ...string) ([]byte, error) {
		n++
		*calls = append(*calls, append([]string{name}, args...))
		if failFirst && n == 1 {
			return nil, errors.New("404 from echo")
		}
		_ = os.MkdirAll(filepath.Join(d, "target"), 0o755)
		return nil, os.WriteFile(filepath.Join(d, "target", "bom.json"), []byte("{}"), 0o644)
	}
}

func TestMavenEchoRoutingUsesMirrorSettingsAndNoSecretOnDisk(t *testing.T) {
	t.Setenv(LibrariesKeyEnv, "s3cret")
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "pom.xml"), []byte("<project/>"), 0o644)
	var calls [][]string
	var settingsBody string
	run := writeBOMRunner(&calls, false)
	m := &Maven{Run: func(ctx context.Context, d, name string, args ...string) ([]byte, error) {
		for i, a := range args {
			if a == "-s" {
				b, _ := os.ReadFile(args[i+1])
				settingsBody = string(b)
			}
		}
		return run(ctx, d, name, args...)
	}}
	ctx := WithEchoRouting(context.Background(), EchoRouting{Username: "et-1"})
	if _, err := m.Generate(ctx, dir); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 1 || !contains(calls[0], "-s") {
		t.Fatalf("expected one routed call: %v", calls)
	}
	var repoLocal bool
	for _, a := range calls[0] {
		if strings.HasPrefix(a, "-Dmaven.repo.local=") {
			repoLocal = true
		}
	}
	if !repoLocal {
		t.Fatal("routed builds need an isolated local repo so cached upstream jars cannot mask Echo")
	}
	if !strings.Contains(settingsBody, "https://maven.echohq.com") || !strings.Contains(settingsBody, "${env."+LibrariesKeyEnv+"}") {
		t.Fatalf("settings: %s", settingsBody)
	}
	if strings.Contains(settingsBody, "s3cret") {
		t.Fatal("the key must never be written to the settings file")
	}
}

func TestMavenEchoFallsBackWithWarning(t *testing.T) {
	t.Setenv(LibrariesKeyEnv, "k")
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "pom.xml"), []byte("<project/>"), 0o644)
	var calls [][]string
	var warnings []string
	ctx := WithWarn(WithEchoRouting(context.Background(), EchoRouting{Username: "et-1"}), func(s string) { warnings = append(warnings, s) })
	if _, err := (&Maven{Run: writeBOMRunner(&calls, true)}).Generate(ctx, dir); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 2 || contains(calls[1], "-s") {
		t.Fatalf("second call must be plain upstream: %v", calls)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "fell back to upstream") {
		t.Fatalf("warnings: %v", warnings)
	}
}

func TestMavenEchoRoutingWithoutKeyFallsBackNotSilently(t *testing.T) {
	t.Setenv(LibrariesKeyEnv, "")
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "pom.xml"), []byte("<project/>"), 0o644)
	var calls [][]string
	var warnings []string
	ctx := WithWarn(WithEchoRouting(context.Background(), EchoRouting{Username: "et-1"}), func(s string) { warnings = append(warnings, s) })
	if _, err := (&Maven{Run: writeBOMRunner(&calls, false)}).Generate(ctx, dir); err != nil {
		t.Fatal(err)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], LibrariesKeyEnv) {
		t.Fatalf("missing key must be reported: %v", warnings)
	}
}

func TestDotnetEchoRestoresThroughEchoThenSkipsToolRestore(t *testing.T) {
	t.Setenv(LibrariesKeyEnv, "k")
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "a.csproj"), []byte("<Project/>"), 0o644)
	var order []string
	var restoreArgs, toolArgs []string
	run := func(_ context.Context, _ string, name string, a ...string) ([]byte, error) {
		order = append(order, name)
		if name == "dotnet" {
			restoreArgs = a
			return nil, nil
		}
		toolArgs = a
		for i, v := range a {
			if v == "-o" {
				_ = os.WriteFile(filepath.Join(a[i+1], "bom.json"), []byte("{}"), 0o644)
			}
		}
		return nil, nil
	}
	ctx := WithEchoRouting(context.Background(), EchoRouting{Username: "et-1"})
	if _, err := (&Dotnet{Run: run}).Generate(ctx, dir); err != nil {
		t.Fatal(err)
	}
	if strings.Join(order, ",") != "dotnet,dotnet-cyclonedx" || !contains(restoreArgs, "--configfile") || !contains(restoreArgs, "--packages") || !contains(toolArgs, "-dpr") {
		t.Fatalf("order=%v restore=%v tool=%v", order, restoreArgs, toolArgs)
	}
}

func TestNuGetConfigIsEchoOnlyAndSecretFree(t *testing.T) {
	c := NuGetConfig("et-1")
	if !strings.Contains(c, "<clear />") || !strings.Contains(c, "nuget.echohq.com") || !strings.Contains(c, "%"+LibrariesKeyEnv+"%") {
		t.Fatal(c)
	}
}

func TestSyftScanArgsAndOutput(t *testing.T) {
	var gotName string
	var gotArgs []string
	s := &Syft{Run: func(_ context.Context, _ string, name string, args ...string) ([]byte, error) {
		gotName, gotArgs = name, args
		for _, a := range args {
			if p, ok := strings.CutPrefix(a, "cyclonedx-json="); ok {
				return nil, os.WriteFile(p, []byte(`{"bomFormat":"CycloneDX"}`), 0o644)
			}
		}
		return nil, errors.New("no output arg")
	}}
	dir := t.TempDir()
	b, err := s.Generate(context.Background(), dir)
	if err != nil || !strings.Contains(string(b), "CycloneDX") {
		t.Fatalf("%s %v", b, err)
	}
	if gotName != "syft" || gotArgs[0] != "scan" || !strings.HasPrefix(gotArgs[1], "dir:") {
		t.Fatalf("dirs use the dir: scheme: %v", gotArgs)
	}
	f := filepath.Join(dir, "app.war")
	_ = os.WriteFile(f, []byte("x"), 0o644)
	if _, err := s.Generate(context.Background(), f); err != nil || !strings.HasPrefix(gotArgs[1], "file:") {
		t.Fatalf("archives use the file: scheme: %v %v", gotArgs, err)
	}
	if _, err := s.ScanImage(context.Background(), "ghcr.io/org/app:1.2"); err != nil || gotArgs[1] != "registry:ghcr.io/org/app:1.2" {
		t.Fatalf("images use the registry: scheme: %v %v", gotArgs, err)
	}
}

func TestSyftRejectsFlagLikeImageRefs(t *testing.T) {
	s := &Syft{Run: func(context.Context, string, string, ...string) ([]byte, error) {
		t.Fatal("must not run syft for an invalid reference")
		return nil, nil
	}}
	for _, bad := range []string{"--config=/etc/passwd", "-o", "a b", "", "x;rm"} {
		if _, err := s.ScanImage(context.Background(), bad); err == nil {
			t.Errorf("%q should be rejected", bad)
		}
	}
}

func TestAutoDetectFallsBackToSyftLast(t *testing.T) {
	r := NewRegistry()
	dir := t.TempDir()
	g, err := r.Detect(dir)
	if err != nil || g.Name() != "syft" {
		t.Fatalf("plain directory should fall back to syft: %v %v", g, err)
	}
	_ = os.WriteFile(filepath.Join(dir, "pom.xml"), []byte("<project/>"), 0o644)
	if g, _ = r.Detect(dir); g.Name() != "maven" {
		t.Fatalf("maven must win over syft, got %s", g.Name())
	}
}
