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
