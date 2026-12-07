package dtrack

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestUploadBOMPayloadAndAuth(t *testing.T) {
	var got map[string]any
	var key string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key = r.Header.Get("X-Api-Key")
		if r.Method != http.MethodPut || r.URL.Path != "/api/v1/bom" {
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
		}
		_ = json.NewDecoder(r.Body).Decode(&got)
		_, _ = w.Write([]byte(`{"token":"tok","projectUuid":"uuid-1"}`))
	}))
	defer srv.Close()
	c := New(srv.URL+"/", "secret")
	res, err := c.UploadBOM(context.Background(), Upload{ProjectName: "app", ProjectVersion: "1", ParentName: "Portfolio", ParentVersion: "1", Tags: []string{"team:x"}, BOM: []byte(`{"a":1}`)})
	if err != nil {
		t.Fatal(err)
	}
	if res.ProjectUUID != "uuid-1" || key != "secret" {
		t.Fatalf("res=%v key=%q", res, key)
	}
	if got["autoCreate"] != true || got["parentName"] != "Portfolio" {
		t.Fatalf("payload: %v", got)
	}
	if b, _ := base64.StdEncoding.DecodeString(got["bom"].(string)); string(b) != `{"a":1}` {
		t.Fatalf("bom not base64 of input: %q", b)
	}
	if tags := got["projectTags"].([]any); tags[0].(map[string]any)["name"] != "team:x" {
		t.Fatalf("tags: %v", tags)
	}
}

func TestEnsureParentCreatesOn404(t *testing.T) {
	created := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet:
			http.NotFound(w, r)
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/project":
			created = true
			_, _ = w.Write([]byte(`{}`))
		}
	}))
	defer srv.Close()
	if err := New(srv.URL, "k").EnsureParent(context.Background(), "P", "1"); err != nil || !created {
		t.Fatalf("err=%v created=%v", err, created)
	}
}

func TestErrorsSurfaceStatus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "nope", http.StatusUnauthorized) }))
	defer srv.Close()
	_, err := New(srv.URL, "bad").Version(context.Background())
	var he *HTTPError
	if !errors.As(err, &he) || he.Status != http.StatusUnauthorized {
		t.Fatalf("got %v", err)
	}
}

func TestHasAdvisory(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/vulnerability/source/GITHUB/vuln/GHSA-present":
			_, _ = w.Write([]byte(`{"vulnId":"GHSA-present"}`))
		case "/api/v1/vulnerability/source/GITHUB/vuln/GHSA-boom":
			http.Error(w, "x", http.StatusInternalServerError)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	c := New(srv.URL, "k")
	if ok, err := c.HasAdvisory(context.Background(), "GITHUB", "GHSA-present"); !ok || err != nil {
		t.Fatalf("present: %v %v", ok, err)
	}
	if ok, err := c.HasAdvisory(context.Background(), "GITHUB", "GHSA-absent"); ok || err != nil {
		t.Fatalf("a 404 means absent, not an error: %v %v", ok, err)
	}
	if _, err := c.HasAdvisory(context.Background(), "GITHUB", "GHSA-boom"); err == nil {
		t.Fatal("a server error must surface, not read as absent")
	}
}

func TestComponentsPaginatesAndFindingsSkipSuppressed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/component/project/p1":
			w.Header().Set("X-Total-Count", "250")
			n := 200
			if r.URL.Query().Get("pageNumber") == "2" {
				n = 50
			}
			items := make([]map[string]string, n)
			for i := range items {
				items[i] = map[string]string{"name": "c", "version": "1"}
			}
			_ = json.NewEncoder(w).Encode(items)
		case "/api/v1/finding/project/p1":
			_, _ = w.Write([]byte(`[{"analysis":{"isSuppressed":true}},{"analysis":{"isSuppressed":false}}]`))
		}
	}))
	defer srv.Close()
	c := New(srv.URL, "k")
	comps, err := c.Components(context.Background(), "p1")
	if err != nil || len(comps) != 250 {
		t.Fatalf("all pages must be fetched: %d %v", len(comps), err)
	}
	fs, err := c.Findings(context.Background(), "p1")
	if err != nil || len(fs) != 1 {
		t.Fatalf("suppressed findings must be dropped: %d %v", len(fs), err)
	}
}
