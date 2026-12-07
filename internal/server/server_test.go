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
