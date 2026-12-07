package hub

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/brandonatecho/sbom-hub/internal/generate"
	"github.com/brandonatecho/sbom-hub/internal/store"
)

func TestValidateSource(t *testing.T) {
	good := "sha256:0f325286b946ac2e3595a2681b0b673213127e7a97976a0732c2b9d8a68ddb8d"
	cases := []struct {
		name string
		s    store.Source
		ok   bool
	}{
		{"auto path", store.Source{Name: "a", Version: "1", Type: "auto", Path: "/x"}, true},
		{"missing name", store.Source{Version: "1", Type: "auto", Path: "/x"}, false},
		{"missing version", store.Source{Name: "a", Type: "auto", Path: "/x"}, false},
		{"no path or git", store.Source{Name: "a", Version: "1", Type: "maven"}, false},
		{"git https", store.Source{Name: "a", Version: "1", Type: "maven", GitURL: "https://github.com/o/r.git"}, true},
		{"git ext transport", store.Source{Name: "a", Version: "1", Type: "maven", GitURL: "ext::sh -c id"}, false},
		{"git file scheme", store.Source{Name: "a", Version: "1", Type: "maven", GitURL: "file:///etc"}, false},
		{"git option injection", store.Source{Name: "a", Version: "1", Type: "maven", GitURL: "--upload-pack=x"}, false},
		{"git embedded creds", store.Source{Name: "a", Version: "1", Type: "maven", GitURL: "https://tok:x@github.com/o/r.git"}, false},
		{"git scp style", store.Source{Name: "a", Version: "1", Type: "dotnet", GitURL: "git@github.com:o/r.git"}, true},
		{"github ok", store.Source{Name: "a", Version: "1", Type: "github", Repo: "o/r"}, true},
		{"github bad", store.Source{Name: "a", Version: "1", Type: "github", Repo: "o/r/../x"}, false},
		{"echo ok", store.Source{Name: "a", Version: "1", Type: "echo-image", Digest: good}, true},
		{"echo bad", store.Source{Name: "a", Version: "1", Type: "echo-image", Digest: "latest"}, false},
		{"image ok", store.Source{Name: "a", Version: "1", Type: "image", Image: "ghcr.io/o/r:1"}, true},
		{"image flag-like", store.Source{Name: "a", Version: "1", Type: "image", Image: "--help"}, false},
		{"syft path", store.Source{Name: "a", Version: "1", Type: "syft", Path: "/inetpub/site"}, true},
		{"unknown", store.Source{Name: "a", Version: "1", Type: "zip"}, false},
	}
	for _, c := range cases {
		if err := ValidateSource(c.s); (err == nil) != c.ok {
			t.Errorf("%s: err=%v want ok=%v", c.name, err, c.ok)
		}
	}
}

func TestSanitizeURL(t *testing.T) {
	if got := SanitizeURL("https://u:p@dt.example.com:8080/x"); got != "https://dt.example.com:8080/x" {
		t.Fatal(got)
	}
}

func TestExecutePreferEchoTagsCoverageAndWarnsWithoutRoutingKey(t *testing.T) {
	var uploaded map[string]any
	dt := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut && r.URL.Path == "/api/v1/bom" {
			_ = json.NewDecoder(r.Body).Decode(&uploaded)
			_, _ = w.Write([]byte(`{"token":"t","projectUuid":"u1"}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer dt.Close()
	echo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/api/v2/auth/token":
			_, _ = w.Write([]byte(`{"token":"j"}`))
		case strings.HasSuffix(r.URL.Path, "/maven/a:covered"):
			_, _ = w.Write([]byte(`{"isVetted":true,"isEchoBuilt":true}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer echo.Close()

	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "pom.xml"), []byte("<project/>"), 0o644)
	h := New(Config{DataDir: t.TempDir(), DTrackURL: dt.URL, DTrackAPIKey: "k", EchoKeyName: "n", EchoKey: "k", EchoAPI: echo.URL}, nil)
	h.Gens = generate.NewRegistryWith(func(_ context.Context, d, _ string, _ ...string) ([]byte, error) {
		_ = os.MkdirAll(filepath.Join(d, "target"), 0o755)
		return nil, os.WriteFile(filepath.Join(d, "target", "bom.json"),
			[]byte(`{"components":[{"purl":"pkg:maven/a/covered@1"},{"purl":"pkg:maven/b/other@1"}]}`), 0o644)
	})
	res, err := h.Execute(context.Background(), store.Source{Name: "app", Version: "1", Type: "maven", Path: dir, PreferEcho: true, Tags: []string{"team:x"}})
	if err != nil {
		t.Fatal(err)
	}
	if res.Echo == nil || res.Echo.Status != "partial" || res.Echo.Covered != 1 || res.Echo.Eligible != 2 {
		t.Fatalf("echo summary: %+v", res.Echo)
	}
	if len(res.Echo.Uncovered) != 1 || res.Echo.Uncovered[0] != "maven:b:other@1" {
		t.Fatalf("uncovered: %v", res.Echo.Uncovered)
	}
	tags := fmt.Sprint(uploaded["projectTags"])
	if !strings.Contains(tags, "echo:partial") || !strings.Contains(tags, "team:x") {
		t.Fatalf("tags: %s", tags)
	}
	if len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0], "SBOMHUB_ECHO_LIBRARIES_KEY_NAME") {
		t.Fatalf("expected a not-routed warning, got %v", res.Warnings)
	}

	// without the flag: no coverage lookups, no echo tag
	uploaded = nil
	res, err = h.Execute(context.Background(), store.Source{Name: "app", Version: "1", Type: "maven", Path: dir})
	if err != nil || res.Echo != nil || strings.Contains(fmt.Sprint(uploaded["projectTags"]), "echo:") {
		t.Fatalf("flag off must not touch Echo: %+v %v %v", res.Echo, err, uploaded["projectTags"])
	}
}

func TestExecuteWarnsOnEmptyBOM(t *testing.T) {
	dt := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"token":"t","projectUuid":"u"}`))
	}))
	defer dt.Close()
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "pom.xml"), []byte("<project/>"), 0o644)
	h := New(Config{DataDir: t.TempDir(), DTrackURL: dt.URL, DTrackAPIKey: "k"}, nil)
	h.Gens = generate.NewRegistryWith(func(_ context.Context, d, _ string, _ ...string) ([]byte, error) {
		_ = os.MkdirAll(filepath.Join(d, "target"), 0o755)
		return nil, os.WriteFile(filepath.Join(d, "target", "bom.json"), []byte(`{"bomFormat":"CycloneDX","components":[]}`), 0o644)
	})
	res, err := h.Execute(context.Background(), store.Source{Name: "a", Version: "1", Type: "maven", Path: dir})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0], "no components") {
		t.Fatalf("warnings: %v", res.Warnings)
	}
}

func TestCheckVulnData(t *testing.T) {
	calls := 0
	have := map[string]bool{canaryNuGet: true, canaryMaven: false}
	dt := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		for id, ok := range have {
			if strings.HasSuffix(r.URL.Path, "/vuln/"+id) && ok {
				_, _ = w.Write([]byte(`{}`))
				return
			}
		}
		http.NotFound(w, r)
	}))
	h := New(Config{DataDir: t.TempDir(), DTrackURL: dt.URL, DTrackAPIKey: "k"}, nil)
	v := h.CheckVulnData(context.Background())
	if !v.Checked || !v.NuGet || v.Maven {
		t.Fatalf("expected NuGet yes, Maven no: %+v", v)
	}
	before := calls
	h.CheckVulnData(context.Background())
	if calls != before {
		t.Fatal("the answer should be cached for a minute")
	}
	dt.Close()
	// unreachable Dependency-Track: unchecked, never "missing"
	h2 := New(Config{DataDir: t.TempDir(), DTrackURL: dt.URL, DTrackAPIKey: "k"}, nil)
	if v := h2.CheckVulnData(context.Background()); v.Checked {
		t.Fatalf("an unreachable server must not be reported as a data gap: %+v", v)
	}
	// not configured at all
	if v := New(Config{DataDir: t.TempDir()}, nil).CheckVulnData(context.Background()); v.Checked {
		t.Fatalf("unconfigured: %+v", v)
	}
}
