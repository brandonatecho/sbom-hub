// Package server exposes the JSON API and serves the embedded web UI.
package server

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"os"
	"strings"
	"time"

	sbomhub "github.com/buildecho/sbom-hub"
	"github.com/buildecho/sbom-hub/internal/generate"
	"github.com/buildecho/sbom-hub/internal/guides"
	"github.com/buildecho/sbom-hub/internal/hub"
	"github.com/buildecho/sbom-hub/internal/store"
	"github.com/buildecho/sbom-hub/internal/version"
)

//go:embed all:dist
var distFS embed.FS

// Server is the HTTP front end.
type Server struct {
	Hub *hub.Hub
	// Docs is the filesystem the Docs tab reads (README.md and docs/*.md); the binary's embedded guides by default.
	Docs fs.FS
	mux  *http.ServeMux
}

func New(h *hub.Hub) *Server {
	s := &Server{Hub: h, Docs: sbomhub.Docs, mux: http.NewServeMux()}
	s.routes()
	return s
}

func (s *Server) Handler() http.Handler { return s.guard(s.mux) }

func (s *Server) routes() {
	s.mux.HandleFunc("GET /api/healthz", func(w http.ResponseWriter, _ *http.Request) { writeJSON(w, 200, map[string]string{"status": "ok"}) })
	s.mux.HandleFunc("GET /api/version", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, 200, map[string]string{"version": version.Version, "commit": version.Commit, "date": version.Date})
	})
	s.mux.HandleFunc("GET /api/generators", func(w http.ResponseWriter, _ *http.Request) { writeJSON(w, 200, s.Hub.Gens.List()) })
	s.mux.HandleFunc("GET /api/status", s.status)
	s.mux.HandleFunc("GET /api/sources", func(w http.ResponseWriter, _ *http.Request) { writeJSON(w, 200, s.Hub.Store.Sources()) })
	s.mux.HandleFunc("POST /api/sources", s.addSource)
	s.mux.HandleFunc("DELETE /api/sources/{id}", func(w http.ResponseWriter, r *http.Request) {
		if !s.Hub.Store.DeleteSource(r.PathValue("id")) {
			writeErr(w, 404, "source not found")
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	s.mux.HandleFunc("POST /api/sources/{id}/run", s.runSource)
	s.mux.HandleFunc("GET /api/runs", func(w http.ResponseWriter, _ *http.Request) { writeJSON(w, 200, s.Hub.Store.Runs()) })
	s.mux.HandleFunc("GET /api/docs", s.docsList)
	s.mux.HandleFunc("GET /api/docs/{slug}", s.docsGet)
	s.mux.HandleFunc("GET /api/projects", s.projects)
	s.mux.HandleFunc("GET /api/projects/{id}/components", s.components)

	sub, _ := fs.Sub(distFS, "dist")
	files := http.FileServerFS(sub)
	s.mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
		if _, err := fs.Stat(sub, "index.html"); err != nil {
			http.Error(w, "web UI not built into this binary; run `make web` and rebuild (the API at /api is available)", http.StatusServiceUnavailable)
			return
		}
		// SPA fallback: unknown non-asset paths serve index.html.
		p := strings.TrimPrefix(r.URL.Path, "/")
		if p != "" {
			if _, err := fs.Stat(sub, p); err != nil {
				r.URL.Path = "/"
			}
		}
		files.ServeHTTP(w, r)
	})
}

// guard blocks cross-site requests against the API. The server is meant for
// localhost/internal use, so state-changing calls must be same-origin JSON.
func (s *Server) guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") && r.Method != http.MethodGet {
			if o := r.Header.Get("Origin"); o != "" && !strings.HasSuffix(o, "://"+r.Host) {
				writeErr(w, 403, "cross-origin request refused")
				return
			}
			if r.Method == http.MethodPost && r.ContentLength != 0 && !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
				writeErr(w, 415, "content-type must be application/json")
				return
			}
		}
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		next.ServeHTTP(w, r)
	})
}

func (s *Server) status(w http.ResponseWriter, r *http.Request) {
	out := map[string]any{"dtrackConfigured": s.Hub.Cfg.DTrackURL != "", "dtrackUrl": hub.SanitizeURL(s.Hub.Cfg.DTrackURL),
		"echoConfigured": s.Hub.Cfg.EchoKey != "", "echoRoutingConfigured": s.Hub.Cfg.EchoLibrariesKeyName != "" && os.Getenv(generate.LibrariesKeyEnv) != "", "githubTokenConfigured": s.Hub.Cfg.GitHubToken != ""}
	if dt, err := s.Hub.DT(); err == nil {
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		if v, err := dt.Version(ctx); err != nil {
			out["dtrackReachable"], out["dtrackError"] = false, err.Error()
		} else {
			out["dtrackReachable"], out["dtrackVersion"] = true, v
			out["vulnData"] = s.Hub.CheckVulnData(ctx)
		}
	}
	writeJSON(w, 200, out)
}

func (s *Server) addSource(w http.ResponseWriter, r *http.Request) {
	var in store.Source
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		writeErr(w, 400, "invalid JSON: "+err.Error())
		return
	}
	if in.Type == "" {
		in.Type = store.TypeAuto
	}
	if err := hub.ValidateSource(in); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	src, err := s.Hub.Store.AddSource(in)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 201, src)
}

func (s *Server) runSource(w http.ResponseWriter, r *http.Request) {
	src, ok := s.Hub.Store.Source(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "source not found")
		return
	}
	run := s.Hub.Store.StartRun(src)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
		defer cancel()
		res, err := s.Hub.Execute(ctx, src)
		s.Hub.Store.FinishRun(run.ID, res, err)
	}()
	writeJSON(w, 202, run)
}

func (s *Server) docsList(w http.ResponseWriter, _ *http.Request) {
	gs, err := guides.List(s.Docs)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, gs)
}

func (s *Server) docsGet(w http.ResponseWriter, r *http.Request) {
	b, err := guides.Read(s.Docs, r.PathValue("slug")) // slugs are matched against the list, never used as paths
	switch {
	case errors.Is(err, guides.ErrNotFound):
		writeErr(w, 404, "guide not found")
	case err != nil:
		writeErr(w, 500, err.Error())
	default:
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		_, _ = w.Write(b) //nolint:gosec // embedded guides, served as text/markdown with X-Content-Type-Options: nosniff
	}
}

func (s *Server) components(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	res, err := s.Hub.ProjectComponents(ctx, r.PathValue("id"), r.URL.Query().Get("echo") == "1")
	switch {
	case err == nil:
		writeJSON(w, 200, res)
	case strings.Contains(err.Error(), "invalid project id"):
		writeErr(w, 400, err.Error())
	case strings.Contains(err.Error(), "not configured"):
		writeErr(w, 409, err.Error())
	default:
		writeErr(w, 502, err.Error())
	}
}

func (s *Server) projects(w http.ResponseWriter, r *http.Request) {
	dt, err := s.Hub.DT()
	if err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	ps, err := dt.Projects(r.Context())
	if err != nil {
		writeErr(w, 502, err.Error())
		return
	}
	writeJSON(w, 200, ps)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}
