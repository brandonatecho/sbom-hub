package hub

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const projUUID = "07138953-f685-42ed-be77-42ffdbac9a59"

func fakeDT(findingsStatus int) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/component/project/" + projUUID:
			w.Header().Set("X-Total-Count", "3")
			_, _ = w.Write([]byte(`[
			 {"uuid":"c1","group":"org.apache.logging.log4j","name":"log4j-core","version":"2.14.1","purl":"pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1?type=jar","resolvedLicense":{"licenseId":"Apache-2.0","name":"Apache License 2.0"}},
			 {"uuid":"c2","name":"Newtonsoft.Json","version":"13.0.3","purl":"pkg:nuget/Newtonsoft.Json@13.0.3","license":"Unknown - See URL"},
			 {"uuid":"c3","name":"curl","version":"7.0","purl":"pkg:deb/debian/curl@7.0"}]`))
		case "/api/v1/finding/project/" + projUUID:
			if findingsStatus != 200 {
				w.WriteHeader(findingsStatus)
				return
			}
			_, _ = w.Write([]byte(`[
			 {"component":{"uuid":"c1"},"vulnerability":{"vulnId":"GHSA-low","source":"GITHUB","severity":"LOW","cvssV3BaseScore":2.0},"analysis":{"isSuppressed":false}},
			 {"component":{"uuid":"c1"},"vulnerability":{"vulnId":"GHSA-jfh8-c2jp-5v3q","source":"GITHUB","severity":"CRITICAL","cvssV3BaseScore":10.0,"aliases":[{"cveId":"CVE-2021-44228"}]},"analysis":{"isSuppressed":false}},
			 {"component":{"uuid":"c1"},"vulnerability":{"vulnId":"GHSA-hidden","source":"GITHUB","severity":"HIGH"},"analysis":{"isSuppressed":true}}]`))
		default:
			http.NotFound(w, r)
		}
	}))
}

func fakeEcho() *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/api/v2/auth/token":
			_, _ = w.Write([]byte(`{"token":"j"}`))
		case strings.HasSuffix(r.URL.Path, "/nuget/Newtonsoft.Json"):
			_, _ = w.Write([]byte(`{"isVetted":true,"isEchoBuilt":true,"latestPatchedVersion":"13.0.4+echo.1"}`))
		default:
			http.NotFound(w, r)
		}
	}))
}

func TestProjectComponentsJoinsFindingsLicensesAndEcho(t *testing.T) {
	dt, echo := fakeDT(200), fakeEcho()
	defer dt.Close()
	defer echo.Close()
	h := New(Config{DataDir: t.TempDir(), DTrackURL: dt.URL, DTrackAPIKey: "k", EchoKeyName: "n", EchoKey: "k", EchoAPI: echo.URL}, nil)
	res, err := h.ProjectComponents(context.Background(), projUUID, true)
	if err != nil {
		t.Fatal(err)
	}
	if !res.VulnAccess || !res.EchoChecked || len(res.Components) != 3 {
		t.Fatalf("%+v", res)
	}
	first := res.Components[0]
	if first.Name != "log4j-core" || len(first.Vulns) != 2 {
		t.Fatalf("most severe component first, suppressed findings hidden: %+v", first)
	}
	if first.Vulns[0].Severity != "CRITICAL" || first.Vulns[0].CVE != "CVE-2021-44228" {
		t.Fatalf("worst vulnerability first, with its CVE alias: %+v", first.Vulns)
	}
	if first.License != "Apache-2.0" || first.Ecosystem != "maven" {
		t.Fatalf("license/ecosystem: %+v", first)
	}
	if first.Echo == nil || first.Echo.Status != "not-covered" {
		t.Fatalf("log4j is unknown to the fake Echo catalog: %+v", first.Echo)
	}
	var nj, deb *ComponentView
	for i := range res.Components {
		switch res.Components[i].Name {
		case "Newtonsoft.Json":
			nj = &res.Components[i]
		case "curl":
			deb = &res.Components[i]
		}
	}
	if nj.License != "" {
		t.Fatalf("\"Unknown - See URL\" must not be shown as a license: %q", nj.License)
	}
	if nj.Echo == nil || nj.Echo.Status != "covered" || nj.Echo.LatestPatched != "13.0.4+echo.1" {
		t.Fatalf("echo: %+v", nj.Echo)
	}
	if deb.Echo != nil || deb.Ecosystem != "deb" {
		t.Fatalf("OS packages are outside Echo's library catalog: %+v", deb)
	}
}

func TestProjectComponentsWithoutVulnPermission(t *testing.T) {
	dt := fakeDT(http.StatusForbidden)
	defer dt.Close()
	h := New(Config{DataDir: t.TempDir(), DTrackURL: dt.URL, DTrackAPIKey: "k"}, nil)
	res, err := h.ProjectComponents(context.Background(), projUUID, false)
	if err != nil {
		t.Fatal(err)
	}
	if res.VulnAccess || len(res.Warnings) == 0 || !strings.Contains(res.Warnings[0], "VIEW_VULNERABILITY") {
		t.Fatalf("a 403 means unknown vulnerabilities, with a hint, not 'none': %+v", res)
	}
	if len(res.Components) != 3 {
		t.Fatal("components must still be listed")
	}
}

func TestProjectComponentsRejectsBadIDs(t *testing.T) {
	h := New(Config{DataDir: t.TempDir(), DTrackURL: "http://x", DTrackAPIKey: "k"}, nil)
	for _, id := range []string{"", "../../etc", "abc", projUUID + "/x"} {
		if _, err := h.ProjectComponents(context.Background(), id, false); err == nil {
			t.Errorf("%q must be rejected", id)
		}
	}
}
