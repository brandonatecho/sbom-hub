package store

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestPersistenceAndRuns(t *testing.T) {
	p := filepath.Join(t.TempDir(), "sub", "state.json")
	s, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	src, err := s.AddSource(Source{Name: "a", Version: "1", Type: TypeMaven, Path: "/x"})
	if err != nil || src.ID == "" {
		t.Fatalf("add: %v %v", src, err)
	}
	r := s.StartRun(src)
	s.FinishRun(r.ID, Result{Components: 7, ProjectUUID: "uuid"}, nil)
	r2 := s.StartRun(src)
	s.FinishRun(r2.ID, Result{}, errors.New("boom"))

	fi, err := os.Stat(p)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("state file must be 0600: %v %v", fi, err)
	}
	s2, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	runs := s2.Runs()
	if len(runs) != 2 || runs[0].ID != r2.ID || runs[0].Status != "failed" || runs[1].Components != 7 {
		t.Fatalf("runs: %+v", runs)
	}
	if !s2.DeleteSource(src.ID) || len(s2.Sources()) != 0 {
		t.Fatal("delete failed")
	}
}

func TestEmptyListsAreNeverNil(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	// json.Marshal(nil slice) is "null", which crashed the web UI on a fresh install
	if s.Sources() == nil || s.Runs() == nil {
		t.Fatalf("Sources() and Runs() must return empty, non-nil slices: %v %v", s.Sources(), s.Runs())
	}
}
