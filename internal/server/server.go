// Package server exposes the JSON API and serves the embedded web UI.
package server

import (
	"bytes"
	"context"
	"embed"
	"encoding/json"
	"errors"
	"io/fs"
	"mime"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/brandonatecho/echo-requests/update"
	sbomhub "github.com/brandonatecho/sbom-hub"
	"github.com/brandonatecho/sbom-hub/internal/generate"
	"github.com/brandonatecho/sbom-hub/internal/guides"
	"github.com/brandonatecho/sbom-hub/internal/hub"
	"github.com/brandonatecho/sbom-hub/internal/settings"
	"github.com/brandonatecho/sbom-hub/internal/store"
	"github.com/brandonatecho/sbom-hub/internal/version"
)

//go:embed all:dist
var distFS embed.FS

// Server is the HTTP front end.
type Server struct {
	Hub *hub.Hub
	// Docs is the filesystem the Docs tab reads (README.md and docs/*.md); the binary's embedded guides by default.
	Docs fs.FS
	// UI is the built web UI (index.html and assets); the embedded build by default.
	UI fs.FS
	// Settings holds the values saved from the web UI; nil disables the Settings API.
	Settings *settings.Store
	// AllowedHosts, when set, restricts the API to requests whose Host header names one of these
	// hosts (no port). It blocks DNS-rebinding attacks against a loopback-only server. Leave nil
	// when running behind a proxy that forwards other host names.
	AllowedHosts []string
	// Update, when set, adds the update API (see the update package in echo-requests): the web UI prompts
	// for a newer release and can install it. Restart is what "restart now" does after an install.
	Update  *update.Updater
	Restart func()

	mux              *http.ServeMux
	updateRegistered bool
}

func init() {
	// Not in every platform's MIME table; browsers want this type for the install manifest.
	_ = mime.AddExtensionType(".webmanifest", "application/manifest+json")
}

func New(h *hub.Hub) *Server {
	ui, _ := fs.Sub(distFS, "dist")
	s := &Server{Hub: h, Docs: sbomhub.Docs, UI: ui, mux: http.NewServeMux()}
	s.routes()
	return s
}

func (s *Server) Handler() http.Handler {
	if s.Update != nil && !s.updateRegistered {
		update.Register(s.mux, s.Update, s.Restart)
		s.updateRegistered = true
	}
	return s.guard(s.mux)
}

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
	s.mux.HandleFunc("GET /api/settings", s.getSettings)
	s.mux.HandleFunc("PUT /api/settings", s.putSettings)
	s.mux.HandleFunc("PUT /api/tags", s.setTags)
	s.mux.HandleFunc("GET /api/projects", s.projects)
	s.mux.HandleFunc("GET /api/projects/{id}/components", s.components)
	s.mux.HandleFunc("POST /api/projects/{id}/echo-requests", s.echoRequests)

	s.mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
		if _, err := fs.Stat(s.UI, "index.html"); err != nil {
			http.Error(w, "web UI not built into this binary; run `make web` and rebuild (the API at /api is available)", http.StatusServiceUnavailable)
			return
		}
		// The page itself, and the SPA fallback for unknown non-asset paths, is index.html with
		// its link-preview URLs made absolute; everything else is a static file.
		p := strings.TrimPrefix(r.URL.Path, "/")
		if p == "" || p == "index.html" {
			s.serveIndex(w, r)
			return
		}
		if _, err := fs.Stat(s.UI, p); err != nil {
			s.serveIndex(w, r)
			return
		}
		http.FileServerFS(s.UI).ServeHTTP(w, r)
	})
}

// hostRe accepts a host name, IPv4 address or bracketed IPv6 address with an optional port.
var hostRe = regexp.MustCompile(`^(?:[A-Za-z0-9.-]+|\[[0-9A-Fa-f:.]+\])(?::[0-9]{1,5})?$`)

// origin is the scheme and host the page was reached on, for absolute link-preview URLs.
// Behind a TLS-terminating proxy it honors X-Forwarded-Proto. A Host header that is not a plain
// host[:port] is replaced, so it can never inject markup into the page.
func origin(r *http.Request) string {
	scheme := "http"
	if r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
		scheme = "https"
	}
	host := r.Host
	if !hostRe.MatchString(host) {
		host = "localhost"
	}
	return scheme + "://" + host
}

// serveIndex serves index.html, filling in the __ORIGIN__ placeholder used by the Open Graph and
// Twitter card tags (crawlers need absolute URLs).
func (s *Server) serveIndex(w http.ResponseWriter, r *http.Request) {
	b, err := fs.ReadFile(s.UI, "index.html")
	if err != nil {
		http.Error(w, "web UI not available", http.StatusServiceUnavailable)
		return
	}
	b = bytes.ReplaceAll(b, []byte("__ORIGIN__"), []byte(origin(r)))
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	_, _ = w.Write(b) //nolint:gosec // our own index.html; the only substitution is a validated host
}

// guard blocks cross-site requests against the API. The server is meant for
// localhost/internal use, so state-changing calls must be same-origin JSON.
func (s *Server) guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.AllowedHosts != nil && strings.HasPrefix(r.URL.Path, "/api/") && !s.hostAllowed(r.Host) {
			writeErr(w, 403, "host not allowed")
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/") && r.Method != http.MethodGet {
			if o := r.Header.Get("Origin"); o != "" && !strings.HasSuffix(o, "://"+r.Host) {
				writeErr(w, 403, "cross-origin request refused")
				return
			}
			if (r.Method == http.MethodPost || r.Method == http.MethodPut) && r.ContentLength != 0 && !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
				writeErr(w, 415, "content-type must be application/json")
				return
			}
		}
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		next.ServeHTTP(w, r)
	})
}

// hostAllowed reports whether a Host header (with or without port) names an allowed host.
func (s *Server) hostAllowed(hostport string) bool {
	h := hostport
	if i := strings.LastIndex(h, ":"); i >= 0 && !strings.HasSuffix(h, "]") {
		h = h[:i]
	}
	h = strings.ToLower(strings.Trim(h, "[]"))
	for _, a := range s.AllowedHosts {
		if h == strings.ToLower(a) {
			return true
		}
	}
	return false
}

func (s *Server) getSettings(w http.ResponseWriter, _ *http.Request) {
	if s.Settings == nil {
		writeJSON(w, 200, []settings.Status{})
		return
	}
	writeJSON(w, 200, s.Settings.Status())
}

// putSettings saves or clears values: {"values": {"SBOMHUB_X": "value", "SBOMHUB_Y": null}}.
func (s *Server) putSettings(w http.ResponseWriter, r *http.Request) {
	if s.Settings == nil {
		writeErr(w, 404, "settings are not enabled")
		return
	}
	var in struct {
		Values map[string]*string `json:"values"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil || len(in.Values) == 0 {
		writeErr(w, 400, "send {\"values\": {\"SBOMHUB_...\": \"value\" or null}}")
		return
	}
	if err := s.Settings.Set(in.Values); err != nil {
		code := 400
		if errors.Is(err, settings.ErrEnvOwned) {
			code = 409
		}
		writeErr(w, code, err.Error())
		return
	}
	s.Hub.ResetCaches()
	writeJSON(w, 200, s.Settings.Status())
}

func (s *Server) status(w http.ResponseWriter, r *http.Request) {
	cfg := s.Hub.Config()
	out := map[string]any{"dtrackConfigured": cfg.DTrackURL != "", "dtrackUrl": hub.SanitizeURL(cfg.DTrackURL),
		"echoConfigured": cfg.EchoKey != "", "echoRoutingConfigured": cfg.EchoLibrariesKeyName != "" && os.Getenv(generate.LibrariesKeyEnv) != "", "githubTokenConfigured": cfg.GitHubToken != ""}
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

func (s *Server) setTags(w http.ResponseWriter, r *http.Request) {
	var in struct {
		SourceID    string   `json:"sourceId"`
		ProjectUUID string   `json:"projectUuid"`
		Tags        []string `json:"tags"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		writeErr(w, 400, "invalid JSON: "+err.Error())
		return
	}
	if in.SourceID == "" && in.ProjectUUID == "" {
		writeErr(w, 400, "sourceId or projectUuid is required")
		return
	}
	if in.ProjectUUID != "" && !hub.ValidUUID(in.ProjectUUID) {
		writeErr(w, 400, "invalid project id")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	res, err := s.Hub.SetTags(ctx, in.SourceID, in.ProjectUUID, in.Tags)
	switch {
	case err == nil:
		writeJSON(w, 200, res)
	case res != nil: // saved on the source but Dependency-Track refused the update
		writeJSON(w, 502, map[string]any{"error": err.Error(), "tags": res.Tags, "sourceUpdated": res.SourceUpdated})
	case strings.Contains(err.Error(), "not found"):
		writeErr(w, 404, err.Error())
	default:
		writeErr(w, 400, err.Error())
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

// echoRequests checks a project's libraries against Echo and, only when the body says
// {"submit": true}, files requests for the ones Echo does not have.
func (s *Server) echoRequests(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Submit bool `json:"submit"`
	}
	if r.ContentLength != 0 {
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<10))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&in); err != nil {
			writeErr(w, 400, "invalid JSON: "+err.Error())
			return
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
	defer cancel()
	out, err := s.Hub.RequestUncoveredProject(ctx, r.PathValue("id"), in.Submit)
	switch {
	case err == nil:
		writeJSON(w, 200, out)
	case strings.Contains(err.Error(), "invalid project id"):
		writeErr(w, 400, err.Error())
	case strings.Contains(err.Error(), "not configured"):
		writeErr(w, 409, err.Error())
	case out != nil: // some requests were filed before the failure
		writeJSON(w, 502, map[string]any{"error": err.Error(), "outcome": out})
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
