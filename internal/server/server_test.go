package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/buildecho/sbom-hub/internal/hub"
	"github.com/buildecho/sbom-hub/internal/store"
)

func newTestServer(t *testing.T) http.Handler {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "s.json"))
	if err != nil {
		t.Fatal(err)
	}
	return New(hub.New(hub.Config{DataDir: t.TempDir()}, st)).Handler()
}

func do(h http.Handler, method, path, body string, hdr map[string]string) *httptest.ResponseRecorder {
	r := httptest.NewRequestWithContext(context.Background(), method, path, strings.NewReader(body))
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

var js = map[string]string{"Content-Type": "application/json"}

func TestSourceLifecycle(t *testing.T) {
	h := newTestServer(t)
	if w := do(h, "POST", "/api/sources", `{"name":"a","version":"1","type":"maven","path":"/tmp"}`, js); w.Code != 201 {
		t.Fatalf("create: %d %s", w.Code, w.Body)
	}
	if w := do(h, "GET", "/api/sources", "", nil); !strings.Contains(w.Body.String(), `"name":"a"`) {
		t.Fatalf("list: %s", w.Body)
	}
	if w := do(h, "POST", "/api/sources", `{"name":"","version":"1","type":"maven","path":"/tmp"}`, js); w.Code != 400 {
		t.Fatalf("invalid should be 400, got %d", w.Code)
	}
	if w := do(h, "POST", "/api/sources", `{"name":"a","version":"1","bogus":1}`, js); w.Code != 400 {
		t.Fatalf("unknown field should be 400, got %d", w.Code)
	}
	if w := do(h, "DELETE", "/api/sources/missing", "", nil); w.Code != 404 {
		t.Fatalf("delete missing: %d", w.Code)
	}
}

func TestRunWithoutDependencyTrackFailsCleanly(t *testing.T) {
	h := newTestServer(t)
	w := do(h, "POST", "/api/sources", `{"name":"a","version":"1","type":"maven","path":"/tmp"}`, js)
	id := between(w.Body.String(), `"id":"`, `"`)
	if w := do(h, "POST", "/api/sources/"+id+"/run", "", nil); w.Code != 202 {
		t.Fatalf("run: %d", w.Code)
	}
	// the run executes in the background; wait for it so it cannot outlive the temp dir
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if body := do(h, "GET", "/api/runs", "", nil).Body.String(); strings.Contains(body, `"status":"failed"`) {
			if !strings.Contains(body, "not configured") {
				t.Fatalf("expected a not-configured failure, got %s", body)
			}
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if w := do(h, "GET", "/api/projects", "", nil); w.Code != 409 {
		t.Fatalf("projects without DT: %d", w.Code)
	}
}

func TestCSRFGuard(t *testing.T) {
	h := newTestServer(t)
	body := `{"name":"a","version":"1","type":"maven","path":"/tmp"}`
	if w := do(h, "POST", "/api/sources", body, map[string]string{"Content-Type": "application/json", "Origin": "https://evil.example"}); w.Code != 403 {
		t.Fatalf("cross-origin POST must be refused, got %d", w.Code)
	}
	if w := do(h, "POST", "/api/sources", body, map[string]string{"Content-Type": "text/plain"}); w.Code != 415 {
		t.Fatalf("non-JSON POST must be refused, got %d", w.Code)
	}
}

func TestStatusNeverLeaksSecrets(t *testing.T) {
	st, _ := store.Open(filepath.Join(t.TempDir(), "s.json"))
	h := New(hub.New(hub.Config{DataDir: t.TempDir(), DTrackAPIKey: "SUPERSECRET", EchoKey: "ECHOSECRET", GitHubToken: "GHSECRET"}, st)).Handler()
	body := do(h, "GET", "/api/status", "", nil).Body.String()
	for _, s := range []string{"SUPERSECRET", "ECHOSECRET", "GHSECRET"} {
		if strings.Contains(body, s) {
			t.Fatalf("status leaked %s", s)
		}
	}
}

func TestSPAFallbackAndHeaders(t *testing.T) {
	h := newTestServer(t)
	w := do(h, "GET", "/sources/anything", "", nil)
	// 503 when the UI has not been built (plain `go test`), 200 when it has
	if (w.Code != 200 && w.Code != 503) || w.Header().Get("X-Frame-Options") != "DENY" {
		t.Fatalf("code=%d hdr=%v", w.Code, w.Header())
	}
}

func between(s, a, b string) string {
	i := strings.Index(s, a)
	if i < 0 {
		return ""
	}
	s = s[i+len(a):]
	return s[:strings.Index(s, b)]
}

func TestComponentsEndpointValidatesID(t *testing.T) {
	h := newTestServer(t)
	if w := do(h, "GET", "/api/projects/not-a-uuid/components", "", nil); w.Code != 400 && w.Code != 409 {
		t.Fatalf("bad id: %d %s", w.Code, w.Body)
	}
}

func TestDocsEndpoints(t *testing.T) {
	st, _ := store.Open(filepath.Join(t.TempDir(), "s.json"))
	s := New(hub.New(hub.Config{DataDir: t.TempDir()}, st))
	s.Docs = fstest.MapFS{
		"README.md":          {Data: []byte("# Hub\n")},
		"docs/01-install.md": {Data: []byte("# Install\n\nbody\n")},
	}
	h := s.Handler()
	w := do(h, "GET", "/api/docs", "", nil)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"slug":"install"`) || !strings.Contains(w.Body.String(), `"slug":"overview"`) {
		t.Fatalf("list: %d %s", w.Code, w.Body)
	}
	w = do(h, "GET", "/api/docs/install", "", nil)
	if w.Code != 200 || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/markdown") || !strings.Contains(w.Body.String(), "body") {
		t.Fatalf("get: %d %s %v", w.Code, w.Body, w.Header())
	}
	for _, bad := range []string{"missing", "..%2FREADME.md", "docs%2F01-install.md"} {
		if w := do(h, "GET", "/api/docs/"+bad, "", nil); w.Code != 404 {
			t.Errorf("%s: want 404, got %d", bad, w.Code)
		}
	}
}

func TestIndexFillsAbsolutePreviewURLs(t *testing.T) {
	st, _ := store.Open(filepath.Join(t.TempDir(), "s.json"))
	s := New(hub.New(hub.Config{DataDir: t.TempDir()}, st))
	s.UI = fstest.MapFS{
		"index.html":   {Data: []byte(`<meta property="og:image" content="__ORIGIN__/og-image.png"><meta property="og:url" content="__ORIGIN__/">`)},
		"og-image.png": {Data: []byte("png")},
	}
	h := s.Handler()
	get := func(path, host string, hdr map[string]string) string {
		r := httptest.NewRequestWithContext(context.Background(), "GET", path, nil)
		r.Host = host
		for k, v := range hdr {
			r.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != 200 {
			t.Fatalf("%s: %d", path, w.Code)
		}
		return w.Body.String()
	}
	if b := get("/", "hub.example.com:8088", nil); !strings.Contains(b, `content="http://hub.example.com:8088/og-image.png"`) {
		t.Fatalf("host not used: %s", b)
	}
	if b := get("/inventory/deep/link", "hub.example.com", map[string]string{"X-Forwarded-Proto": "https"}); !strings.Contains(b, `content="https://hub.example.com/og-image.png"`) {
		t.Fatalf("SPA fallback and X-Forwarded-Proto: %s", b)
	}
	if b := get("/index.html", "[::1]:8088", nil); !strings.Contains(b, "http://[::1]:8088/") {
		t.Fatalf("ipv6: %s", b)
	}
	// a hostile Host header must never reach the page
	for _, evil := range []string{`x"><script>alert(1)</script>`, "a b", "evil.com/../x", ""} {
		b := get("/", evil, nil)
		if strings.Contains(b, "<script>") || strings.Contains(b, evil) && evil != "" {
			t.Fatalf("host header injected into page: %q -> %s", evil, b)
		}
		if !strings.Contains(b, "http://localhost/og-image.png") {
			t.Fatalf("invalid host should fall back to localhost: %q -> %s", evil, b)
		}
	}
	// static assets are served untouched
	if b := get("/og-image.png", "h", nil); b != "png" {
		t.Fatalf("asset: %q", b)
	}
}

func TestManifestContentType(t *testing.T) {
	st, _ := store.Open(filepath.Join(t.TempDir(), "s.json"))
	s := New(hub.New(hub.Config{DataDir: t.TempDir()}, st))
	s.UI = fstest.MapFS{"index.html": {Data: []byte("x")}, "site.webmanifest": {Data: []byte("{}")}}
	w := do(s.Handler(), "GET", "/site.webmanifest", "", nil)
	if got := w.Header().Get("Content-Type"); !strings.HasPrefix(got, "application/manifest+json") {
		t.Fatalf("content type %q", got)
	}
}

func TestSetTagsEndpointValidation(t *testing.T) {
	h := newTestServer(t)
	for name, body := range map[string]string{
		"empty":         `{}`,
		"unknown field": `{"sourceId":"x","tags":[],"admin":true}`,
		"bad project":   `{"projectUuid":"../../x","tags":[]}`,
		"reserved tag":  `{"sourceId":"x","tags":["echo:full"]}`,
	} {
		if w := do(h, "PUT", "/api/tags", body, js); w.Code != 400 {
			t.Errorf("%s: want 400, got %d %s", name, w.Code, w.Body)
		}
	}
	if w := do(h, "PUT", "/api/tags", `{"sourceId":"missing","tags":["a"]}`, js); w.Code != 404 {
		t.Errorf("unknown source: want 404, got %d", w.Code)
	}
	if w := do(h, "PUT", "/api/tags", `{"sourceId":"x","tags":[]}`, map[string]string{"Content-Type": "text/plain"}); w.Code != 415 {
		t.Errorf("non-JSON PUT must be refused, got %d", w.Code)
	}
	if w := do(h, "PUT", "/api/tags", `{"sourceId":"x","tags":[]}`, map[string]string{"Content-Type": "application/json", "Origin": "https://evil.example"}); w.Code != 403 {
		t.Errorf("cross-origin PUT must be refused, got %d", w.Code)
	}
}

// A fresh install has no sources or runs. The UI calls .map/.find on these, so they must be [] not null.
func TestEmptyCollectionsEncodeAsArrays(t *testing.T) {
	h := newTestServer(t)
	for _, path := range []string{"/api/sources", "/api/runs", "/api/generators", "/api/docs"} {
		w := do(h, "GET", path, "", nil)
		if w.Code != 200 || strings.TrimSpace(w.Body.String()) == "null" || !strings.HasPrefix(strings.TrimSpace(w.Body.String()), "[") {
			t.Errorf("%s: want a JSON array, got %d %q", path, w.Code, w.Body.String())
		}
	}
}
