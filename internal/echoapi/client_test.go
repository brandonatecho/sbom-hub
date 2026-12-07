package echoapi

import (
	"context"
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
