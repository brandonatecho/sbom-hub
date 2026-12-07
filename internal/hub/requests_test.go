package hub

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/brandonatecho/echo-requests/resolve"
)

// fakeRequestEcho carries Newtonsoft.Json 13.0.3 and has never heard of log4j-core.
func fakeRequestEcho(t *testing.T) (*httptest.Server, *[]string) {
	t.Helper()
	var mu sync.Mutex
	posted := []string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/api/v2/auth/token":
			_, _ = w.Write([]byte(`{"token":"j"}`))
		case r.URL.Path == "/api/v2/packages/nuget/Newtonsoft.Json/versions":
			_, _ = w.Write([]byte(`{"data":[{"version":"13.0.3+echo.1","isEchoBuilt":true,"isPatched":true}],"pagination":{"totalItems":1}}`))
		case strings.HasPrefix(r.URL.Path, "/api/v2/packages/"):
			http.NotFound(w, r)
		case r.URL.Path == "/api/v2/auth/me":
			_, _ = w.Write([]byte(`{"name":"Pat Example","email":"pat@example.com"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v2/requests":
			_, _ = w.Write([]byte(`[]`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/v2/requests":
			b, _ := io.ReadAll(r.Body)
			mu.Lock()
			posted = append(posted, string(b))
			mu.Unlock()
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":8}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &posted
}

// fakeMavenCentral publishes log4j-core 2.14.1 and nothing else.
func fakeMavenCentral(t *testing.T) {
	t.Helper()
	reg := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/org/apache/logging/log4j/log4j-core/2.14.1/log4j-core-2.14.1.pom" {
			_, _ = w.Write([]byte(`<project/>`))
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(reg.Close)
	old := resolve.Defaults["maven"]
	resolve.Defaults["maven"] = reg.URL
	t.Cleanup(func() { resolve.Defaults["maven"] = old })
}

func TestRequestUncoveredProjectPlansThenFiles(t *testing.T) {
	fakeMavenCentral(t)
	dt := fakeDT(200)
	defer dt.Close()
	echo, posted := fakeRequestEcho(t)
	h := New(Config{DataDir: t.TempDir(), DTrackURL: dt.URL, DTrackAPIKey: "k", EchoKeyName: "n", EchoKey: "k", EchoAPI: echo.URL}, nil)

	out, err := h.RequestUncoveredProject(context.Background(), projUUID, false)
	if err != nil || len(*posted) != 0 {
		t.Fatalf("a dry run must file nothing: err=%v posted=%v", err, *posted)
	}
	want := []string{"maven/org.apache.logging.log4j:log4j-core=2.14.1"}
	if !slices.Equal(out.Filing.ToFile, want) || out.Report.Counts["patched"] != 1 || len(out.Report.Entries) != 2 {
		t.Fatalf("the deb component is not a library and Newtonsoft is patched: %+v %+v", out.Filing, out.Report.Counts)
	}

	out, err = h.RequestUncoveredProject(context.Background(), projUUID, true)
	if err != nil || len(*posted) != 1 || !strings.Contains((*posted)[0], "log4j-core=2.14.1") || !slices.Equal(out.Filing.Filed, want) {
		t.Fatalf("out=%+v err=%v posted=%v", out, err, *posted)
	}
	if out.FilingAs != "Pat Example <pat@example.com>" {
		t.Fatalf("the outcome says who the request is filed for: %q", out.FilingAs)
	}
}

func TestPrivatePackagesAreNotRequested(t *testing.T) {
	fakeMavenCentral(t)
	echo, posted := fakeRequestEcho(t)
	h := New(Config{DataDir: t.TempDir(), EchoKeyName: "n", EchoKey: "k", EchoAPI: echo.URL}, nil)
	purls := []string{"pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1", "pkg:maven/com.acme.internal/billing-core@3.4.1"}

	out, err := h.RequestUncovered(context.Background(), purls, true)
	if err != nil || !slices.Equal(out.Filing.Filed, []string{"maven/org.apache.logging.log4j:log4j-core=2.14.1"}) || len(*posted) != 1 || strings.Contains((*posted)[0], "billing-core") {
		t.Fatalf("a private package must never be requested: out=%+v err=%v posted=%v", out, err, *posted)
	}
	if out.Report.Counts["not_public"] != 1 {
		t.Fatalf("it is reported as not public: %+v", out.Report.Counts)
	}

	// with the confirmation off, nothing is sent to the public registries and the private package is not told apart
	h = New(Config{DataDir: t.TempDir(), EchoKeyName: "n", EchoKey: "k", EchoAPI: echo.URL, NoRegistryCheck: true}, nil)
	out, err = h.RequestUncovered(context.Background(), purls, false)
	if err != nil || len(out.Filing.ToFile) != 2 || out.Report.Counts["not_public"] != 0 {
		t.Fatalf("NoRegistryCheck: %+v %v", out, err)
	}
}

func TestRequestUncoveredNeedsAnEchoKey(t *testing.T) {
	h := New(Config{DataDir: t.TempDir()}, nil)
	if _, err := h.RequestUncovered(context.Background(), []string{"pkg:npm/x@1"}, true); err == nil || !strings.Contains(err.Error(), "not configured") {
		t.Fatalf("got %v", err)
	}
	if _, err := h.RequestUncoveredProject(context.Background(), "not-a-uuid", false); err == nil || !strings.Contains(err.Error(), "invalid project id") {
		t.Fatalf("got %v", err)
	}
}
