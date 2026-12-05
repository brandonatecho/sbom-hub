package echoapi

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const dg = "sha256:0f325286b946ac2e3595a2681b0b673213127e7a97976a0732c2b9d8a68ddb8d"

func TestImageSBOMPicksCycloneDX(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/api/v2/auth/token":
			if u, p, ok := r.BasicAuth(); !ok || u != "name" || p != "secret" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(`{"token":"jwt"}`))
		case strings.HasSuffix(r.URL.Path, "/sboms"):
			if r.Header.Get("Authorization") != "Bearer jwt" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(`[{"sbomType":["application/vnd.trivy.spdx.v1+json"],"sbomDigest":"sha256:spdx"},{"sbomType":["application/vnd.trivy.cyclonedx.v1+json"],"sbomDigest":"sha256:cdx"}]`))
		case strings.HasSuffix(r.URL.Path, "/sbom/sha256:cdx/download"):
			_, _ = w.Write([]byte(`{"bomFormat":"CycloneDX"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	c := New("name", "secret")
	c.Base = srv.URL
	b, err := c.ImageSBOM(context.Background(), dg)
	if err != nil || !strings.Contains(string(b), "CycloneDX") {
		t.Fatalf("b=%s err=%v", b, err)
	}
}

func TestImageSBOMRejectsBadDigestAndBadKey(t *testing.T) {
	c := New("n", "k")
	if _, err := c.ImageSBOM(context.Background(), "../../etc/passwd"); err == nil {
		t.Fatal("bad digest must be rejected before any request")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusUnauthorized) }))
	defer srv.Close()
	c.Base = srv.URL
	if _, err := c.ImageSBOM(context.Background(), dg); err == nil {
		t.Fatal("401 must surface as an error")
	}
}

func TestPackageLookup(t *testing.T) {
	tokens := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/api/v2/auth/token":
			tokens++
			_, _ = w.Write([]byte(`{"token":"jwt` + strings.Repeat("x", tokens) + `"}`))
		case r.URL.EscapedPath() == "/api/v2/packages/maven/com.a:b":
			if r.Header.Get("Authorization") == "Bearer jwtx" { // first token is "expired"
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(`{"name":"com.a:b","source":"maven","isVetted":true,"isEchoBuilt":true,"latestPatchedVersion":"1.2+echo.1"}`))
		case r.URL.EscapedPath() == "/api/v2/packages/npm/@scope%2Fpkg":
			_, _ = w.Write([]byte(`{"isVetted":true,"isEchoBuilt":false,"latestPatchedVersion":["9.9"]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	c := New("n", "k")
	c.Base = srv.URL
	p, err := c.Package(context.Background(), "maven", "com.a:b")
	if err != nil || !p.Covered() || p.LatestPatchedVersion != "1.2+echo.1" {
		t.Fatalf("p=%+v err=%v", p, err)
	}
	if tokens != 2 {
		t.Fatalf("an expired JWT should trigger exactly one re-exchange, got %d exchanges", tokens)
	}
	if p, err = c.Package(context.Background(), "npm", "@scope/pkg"); err != nil || p.LatestPatchedVersion != "9.9" {
		t.Fatalf("array-form latestPatchedVersion: %+v %v", p, err)
	}
	if _, err = c.Package(context.Background(), "maven", "nope:nope"); !errors.Is(err, ErrNotInCatalog) {
		t.Fatalf("404 must be ErrNotInCatalog, got %v", err)
	}
	if _, err = c.Package(context.Background(), "deb", "curl"); err == nil {
		t.Fatal("unsupported source must be rejected")
	}
}
