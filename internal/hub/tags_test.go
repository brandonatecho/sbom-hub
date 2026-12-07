package hub

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/brandonatecho/sbom-hub/internal/store"
)

func TestNormalizeTags(t *testing.T) {
	got, err := NormalizeTags([]string{" team:x ", "", "Team:X", "risk:high", "appid:APP-1"})
	if err != nil || !reflect.DeepEqual(got, []string{"team:x", "risk:high", "appid:APP-1"}) {
		t.Fatalf("trim, drop blanks and case-insensitive duplicates: %v %v", got, err)
	}
	for _, bad := range []string{"echo:full", "ECHO:none", "a,b", "bad\x00tag", strings.Repeat("x", 101)} {
		if _, err := NormalizeTags([]string{bad}); err == nil {
			t.Errorf("%q must be rejected", bad)
		}
	}
	many := make([]string, 51)
	for i := range many {
		many[i] = "t" + string(rune('a'+i%26)) + string(rune('a'+i/26))
	}
	if _, err := NormalizeTags(many); err == nil {
		t.Error("more than 50 tags must be rejected")
	}
}

type fakeProject struct {
	tags    []string
	patched []string
	patches int
}

func newTagFixture(t *testing.T) (*Hub, *store.Store, store.Source, *fakeProject, string) {
	t.Helper()
	const uuid = "07138953-f685-42ed-be77-42ffdbac9a59"
	fp := &fakeProject{tags: []string{"team:old", "echo:partial"}}
	dt := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		project := func() []byte {
			var ts []map[string]string
			for _, n := range fp.tags {
				ts = append(ts, map[string]string{"name": n})
			}
			b, _ := json.Marshal(map[string]any{"uuid": uuid, "name": "app", "version": "1", "tags": ts})
			return b
		}
		switch {
		case r.Method == http.MethodGet && (r.URL.Path == "/api/v1/project/"+uuid || r.URL.Path == "/api/v1/project/lookup"):
			if r.URL.Path == "/api/v1/project/lookup" && r.URL.Query().Get("name") != "app" {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write(project())
		case r.Method == http.MethodPatch && r.URL.Path == "/api/v1/project/"+uuid:
			var body struct {
				Tags []struct {
					Name string `json:"name"`
				} `json:"tags"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			fp.patched, fp.patches = nil, fp.patches+1
			for _, x := range body.Tags {
				fp.patched = append(fp.patched, x.Name)
			}
			_, _ = w.Write(project())
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(dt.Close)
	st, err := store.Open(filepath.Join(t.TempDir(), "s.json"))
	if err != nil {
		t.Fatal(err)
	}
	src, _ := st.AddSource(store.Source{Name: "app", Version: "1", Type: "maven", Path: "/x", Tags: []string{"team:old"}})
	return New(Config{DataDir: t.TempDir(), DTrackURL: dt.URL, DTrackAPIKey: "k"}, st), st, src, fp, uuid
}

func TestSetTagsFromSourceUpdatesProjectAndKeepsAutoTags(t *testing.T) {
	h, st, src, fp, uuid := newTagFixture(t)
	run := st.StartRun(src)
	st.FinishRun(run.ID, store.Result{Components: 1, ProjectUUID: uuid}, nil)

	res, err := h.SetTags(context.Background(), src.ID, "", []string{"team:payments", "risk:high"})
	if err != nil {
		t.Fatal(err)
	}
	if !res.SourceUpdated || !res.ProjectUpdated {
		t.Fatalf("both should update: %+v", res)
	}
	got, _ := st.Source(src.ID)
	if !reflect.DeepEqual(got.Tags, []string{"team:payments", "risk:high"}) {
		t.Fatalf("source tags: %v", got.Tags)
	}
	sort.Strings(fp.patched)
	if !reflect.DeepEqual(fp.patched, []string{"echo:partial", "risk:high", "team:payments"}) {
		t.Fatalf("the project must keep the automatic echo:* tag and lose the removed one: %v", fp.patched)
	}
}

func TestSetTagsFromProjectFindsTheSource(t *testing.T) {
	h, st, src, fp, uuid := newTagFixture(t)
	if _, err := h.SetTags(context.Background(), "", uuid, []string{"owner:jane"}); err != nil {
		t.Fatal(err)
	}
	got, _ := st.Source(src.ID) // matched by name and version: no run exists
	if !reflect.DeepEqual(got.Tags, []string{"owner:jane"}) || fp.patches != 1 {
		t.Fatalf("source %v patches %d", got.Tags, fp.patches)
	}
}

func TestSetTagsBeforeFirstUploadOnlyChangesTheSource(t *testing.T) {
	h, st, _, fp, _ := newTagFixture(t)
	other, _ := st.AddSource(store.Source{Name: "never-uploaded", Version: "1", Type: "maven", Path: "/y"})
	res, err := h.SetTags(context.Background(), other.ID, "", []string{"team:a"})
	if err != nil {
		t.Fatal(err)
	}
	if !res.SourceUpdated || res.ProjectUpdated || fp.patches != 0 || !strings.Contains(res.Note, "next run") {
		t.Fatalf("%+v patches=%d", res, fp.patches)
	}
}

func TestSetTagsRejectsBadInput(t *testing.T) {
	h, _, src, fp, uuid := newTagFixture(t)
	if _, err := h.SetTags(context.Background(), src.ID, "", []string{"echo:full"}); err == nil {
		t.Fatal("auto tags cannot be set by hand")
	}
	if _, err := h.SetTags(context.Background(), "nope", "", []string{"a"}); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("unknown source: %v", err)
	}
	if fp.patches != 0 {
		t.Fatalf("nothing may be sent to Dependency-Track on invalid input")
	}
	_ = uuid
}
