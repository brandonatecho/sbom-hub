package hub

import (
	"testing"

	"github.com/buildecho/sbom-hub/internal/store"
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
