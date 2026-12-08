// Command sbom-hub generates SBOMs for first-party code and feeds them, with
// Echo's image SBOMs, into one OWASP Dependency-Track inventory.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/brandonatecho/echo-requests/check"
	"github.com/brandonatecho/echo-requests/cover"
	"github.com/brandonatecho/echo-requests/update"
	sbomhub "github.com/brandonatecho/sbom-hub"
	"github.com/brandonatecho/sbom-hub/internal/dtrack"
	"github.com/brandonatecho/sbom-hub/internal/generate"
	"github.com/brandonatecho/sbom-hub/internal/guides"
	"github.com/brandonatecho/sbom-hub/internal/hub"
	"github.com/brandonatecho/sbom-hub/internal/runner"
	"github.com/brandonatecho/sbom-hub/internal/server"
	"github.com/brandonatecho/sbom-hub/internal/settings"
	"github.com/brandonatecho/sbom-hub/internal/store"
	"github.com/brandonatecho/sbom-hub/internal/version"
)

const usage = `sbom-hub — one SBOM inventory for everything, including what Echo doesn't serve.

Usage:
  sbom-hub serve    [--addr 127.0.0.1:8088] [--data DIR] [--no-update-check]   run the API and web UI
  sbom-hub generate [--type auto|maven|dotnet|syft] [--prefer-echo] [-o FILE] DIR|FILE   write a CycloneDX BOM
  sbom-hub generate --image REF [-o FILE]                  scan a container image with Syft
  sbom-hub echo-coverage [--json] BOM.json                 which components Echo serves
  sbom-hub echo-request [--submit] [--json] [--no-registry-check] BOM.json   ask Echo for the libraries it does not have (a dry run unless --submit)
  sbom-hub echo-config maven|nuget                         print config that points a build at Echo
  sbom-hub convert  SPDX.json [-o FILE]                    SPDX -> CycloneDX
  sbom-hub upload   --name N --version V [--parent P] [--tag T]... BOM.json
  sbom-hub docs [GUIDE]                                    list the built-in guides, or print one
  sbom-hub version

Environment (a real environment variable always wins over a value saved in the web UI's Settings):
  SBOMHUB_NO_UPDATE_CHECK                      set to anything to stop the web UI looking for a newer release (same as serve --no-update-check)
  SBOMHUB_DTRACK_URL, SBOMHUB_DTRACK_API_KEY   Dependency-Track API server and key
  SBOMHUB_GITHUB_TOKEN, SBOMHUB_GITHUB_API     GitHub (or GHES, https://HOST/api/v3)
  SBOMHUB_ECHO_KEY_NAME, SBOMHUB_ECHO_KEY      Echo access key (image SBOMs, coverage lookups)
  SBOMHUB_ECHO_LIBRARIES_KEY_NAME, SBOMHUB_ECHO_LIBRARIES_KEY   Echo Libraries key (--prefer-echo builds)
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "generate", "convert", "upload", "echo-coverage", "echo-request", "echo-config":
		// values saved in the web UI apply to the command line too (the environment still wins)
		applySettings(defaultDataDir())
	}
	switch os.Args[1] {
	case "serve":
		err = cmdServe(os.Args[2:])
	case "generate":
		err = cmdGenerate(os.Args[2:])
	case "convert":
		err = cmdConvert(os.Args[2:])
	case "echo-coverage":
		err = cmdEchoCoverage(os.Args[2:])
	case "echo-request":
		err = cmdEchoRequest(os.Args[2:])
	case "echo-config":
		err = cmdEchoConfig(os.Args[2:])
	case "docs":
		err = cmdDocs(os.Args[2:])
	case "upload":
		err = cmdUpload(os.Args[2:])
	case "version", "--version":
		fmt.Printf("sbom-hub %s (%s, %s)\n", version.Version, version.Commit, version.Date)
	case "help", "-h", "--help":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n%s", os.Args[1], usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func defaultDataDir() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".sbom-hub")
}

// applySettings loads settings saved from the web UI and applies them to the environment for
// every variable the real environment does not set. A damaged file is reported, not fatal.
func applySettings(dir string) *settings.Store {
	s, err := settings.Load(dir)
	if err != nil {
		fmt.Fprintln(os.Stderr, "warning: ignoring saved settings:", err)
	}
	s.Apply()
	return s
}

// loopbackHosts are the Host header values accepted when the server listens only on loopback.
func loopbackHosts(addr string) []string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil
	}
	if host == "localhost" || net.ParseIP(host).IsLoopback() {
		return []string{"localhost", "127.0.0.1", "::1"}
	}
	return nil
}

func cfgFromEnv(dataDir string) hub.Config {
	return hub.Config{
		DataDir: dataDir, DTrackURL: os.Getenv("SBOMHUB_DTRACK_URL"), DTrackAPIKey: os.Getenv("SBOMHUB_DTRACK_API_KEY"),
		GitHubAPI: os.Getenv("SBOMHUB_GITHUB_API"), GitHubToken: os.Getenv("SBOMHUB_GITHUB_TOKEN"),
		EchoKeyName: os.Getenv("SBOMHUB_ECHO_KEY_NAME"), EchoKey: os.Getenv("SBOMHUB_ECHO_KEY"),
		EchoLibrariesKeyName: os.Getenv("SBOMHUB_ECHO_LIBRARIES_KEY_NAME"),
	}
}

func cmdServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	addr := fs.String("addr", "127.0.0.1:8088", "listen address (keep on loopback unless behind authentication)")
	home, _ := os.UserHomeDir()
	data := fs.String("data", filepath.Join(home, ".sbom-hub"), "data directory")
	noUpdateCheck := fs.Bool("no-update-check", false, "do not look for a newer release on GitHub (also: SBOMHUB_NO_UPDATE_CHECK=1)")
	_ = fs.Parse(args)
	if err := os.MkdirAll(*data, 0o700); err != nil {
		return err
	}
	st, err := store.Open(filepath.Join(*data, "state.json"))
	if err != nil {
		return err
	}
	cfgStore := applySettings(*data)
	h := hub.New(hub.Config{DataDir: *data}, st)
	h.CfgFn = func() hub.Config { return cfgFromEnv(*data) } // read live, so Settings changes apply at once
	api := server.New(h)
	api.Settings = cfgStore
	api.AllowedHosts = loopbackHosts(*addr)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// The web UI can prompt for a newer release and install it. "Restart" asks this function to shut the
	// server down cleanly and start the new binary in its place.
	restart := make(chan struct{}, 1)
	api.Update = newUpdater(*data, *noUpdateCheck)
	api.Restart = func() {
		select {
		case restart <- struct{}{}:
		default:
		}
	}
	api.Update.Start(ctx)

	srv := &http.Server{Addr: *addr, Handler: api.Handler(), ReadHeaderTimeout: 10 * time.Second}
	var restarting atomic.Bool
	go func() {
		select {
		case <-ctx.Done():
		case <-restart:
			restarting.Store(true)
		}
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
	fmt.Printf("sbom-hub %s listening on http://%s\n", version.Version, *addr)
	if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	if restarting.Load() {
		fmt.Println("restarting into the updated version")
		if err := api.Update.Restart(); err != nil {
			return fmt.Errorf("the update is installed, but the program could not restart itself (%w); start it again", err)
		}
	}
	return nil
}

// newUpdater is the self-updater for this program: releases of brandonatecho/sbom-hub on GitHub. What it
// remembers (a skipped version, the last answer) lives in the data directory.
func newUpdater(dataDir string, disable bool) *update.Updater {
	cfg := update.Config{Repo: "brandonatecho/sbom-hub", Binary: "sbom-hub", Current: version.Version,
		StatePath: filepath.Join(dataDir, "update.json"),
		APIBase:   os.Getenv("SBOMHUB_UPDATE_API")} // the override is for testing the updater against a fake GitHub
	if disable || os.Getenv("SBOMHUB_NO_UPDATE_CHECK") != "" {
		cfg.Disabled, cfg.DisabledReason = true, "update checks are turned off"
	}
	return update.New(cfg)
}

func cmdGenerate(args []string) error {
	fs := flag.NewFlagSet("generate", flag.ExitOnError)
	typ := fs.String("type", "auto", "auto, maven, dotnet or syft (deployed folders and archives)")
	image := fs.String("image", "", "scan this container image with Syft instead of a directory")
	out := fs.String("o", "", "output file (default stdout)")
	preferEcho := fs.Bool("prefer-echo", false, "resolve dependencies through Echo and report Echo coverage on stderr")
	pos, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	if *image != "" {
		bom, err := (&generate.Syft{Run: runner.Exec}).ScanImage(context.Background(), *image)
		if err != nil {
			return err
		}
		return write(*out, bom)
	}
	if len(pos) != 1 {
		return errors.New("generate needs exactly one directory or file, or --image")
	}
	dir, err := filepath.Abs(pos[0])
	if err != nil {
		return err
	}
	reg := generate.NewRegistry()
	var g generate.Generator
	if *typ == "auto" {
		g, err = reg.Detect(dir)
	} else {
		g, err = reg.Get(*typ)
	}
	if err != nil {
		return err
	}
	ctx := context.Background()
	cfg := cfgFromEnv(os.TempDir())
	if *preferEcho {
		if cfg.EchoLibrariesKeyName == "" {
			fmt.Fprintln(os.Stderr, "warning: SBOMHUB_ECHO_LIBRARIES_KEY_NAME is not set; the build is not routed through Echo")
		} else {
			ctx = generate.WithEchoRouting(ctx, generate.EchoRouting{Username: cfg.EchoLibrariesKeyName})
		}
		ctx = generate.WithWarn(ctx, func(m string) { fmt.Fprintln(os.Stderr, "warning:", m) })
	}
	bom, err := g.Generate(ctx, dir)
	if err != nil {
		return err
	}
	var probe struct {
		Components []json.RawMessage `json:"components"`
	}
	if json.Unmarshal(bom, &probe) == nil && len(probe.Components) == 0 {
		fmt.Fprintln(os.Stderr, "warning: the generated SBOM has no components; if the project has dependencies, its restore probably failed")
	}
	if *preferEcho {
		rep, err := hub.New(cfg, nil).Coverage(ctx, bom)
		if err != nil {
			fmt.Fprintln(os.Stderr, "warning: coverage not checked:", err)
		} else {
			printCoverage(os.Stderr, rep, false)
		}
	}
	return write(*out, bom)
}

func cmdConvert(args []string) error {
	fs := flag.NewFlagSet("convert", flag.ExitOnError)
	out := fs.String("o", "", "output file (default stdout)")
	name := fs.String("name", "converted-app", "application name for the BOM")
	pos, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("convert needs one SPDX JSON file")
	}
	in, err := os.ReadFile(pos[0]) //nolint:gosec // the path is the CLI argument
	if err != nil {
		return err
	}
	bom, n, skipped, err := generate.SPDXToCycloneDX(in, *name)
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "%d components, %d skipped (no purl)\n", n, skipped)
	return write(*out, bom)
}

// parseArgs parses flags that may appear before or after positional arguments, so both
// "generate --type dotnet ./app -o bom.json" and "generate ./app --type dotnet -o bom.json"
// work. (The standard flag package stops at the first positional argument.)
func parseArgs(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		args = fs.Args()
		if len(args) == 0 {
			return pos, nil
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
}

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }

func cmdUpload(args []string) error {
	fs := flag.NewFlagSet("upload", flag.ExitOnError)
	name := fs.String("name", "", "Dependency-Track project name")
	ver := fs.String("version", "", "project version")
	parent := fs.String("parent", "", "parent portfolio project (created if missing)")
	var tags multi
	fs.Var(&tags, "tag", "project tag, repeatable (e.g. team:payments)")
	pos, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 || *name == "" || *ver == "" {
		return errors.New("upload needs --name, --version and one BOM file")
	}
	bom, err := os.ReadFile(pos[0]) //nolint:gosec // the path is the CLI argument
	if err != nil {
		return err
	}
	h := hub.New(cfgFromEnv(os.TempDir()), nil)
	dt, err := h.DT()
	if err != nil {
		return err
	}
	ctx := context.Background()
	if *parent != "" {
		if err := dt.EnsureParent(ctx, *parent, "1"); err != nil {
			return err
		}
	}
	res, err := dt.UploadBOM(ctx, dtUpload(*name, *ver, *parent, tags, bom))
	if err != nil {
		return err
	}
	fmt.Printf("uploaded; project %s, processing token %s\n", res.ProjectUUID, res.Token)
	return nil
}

func write(path string, b []byte) error {
	if path == "" {
		_, err := os.Stdout.Write(append(b, '\n'))
		return err
	}
	return os.WriteFile(path, b, 0o644) //nolint:gosec // SBOMs are not secret; user-chosen path
}

func dtUpload(name, ver, parent string, tags []string, bom []byte) dtrack.Upload {
	return dtrack.Upload{ProjectName: name, ProjectVersion: ver, ParentName: parent, ParentVersion: "1", Tags: tags, BOM: bom}
}

func cmdEchoCoverage(args []string) error {
	fs := flag.NewFlagSet("echo-coverage", flag.ExitOnError)
	asJSON := fs.Bool("json", false, "print the full report as JSON")
	pos, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("echo-coverage needs one CycloneDX BOM file")
	}
	bom, err := os.ReadFile(pos[0]) //nolint:gosec // the path is the CLI argument
	if err != nil {
		return err
	}
	rep, err := hub.New(cfgFromEnv(os.TempDir()), nil).Coverage(context.Background(), bom)
	if err != nil {
		return err
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(rep)
	}
	printCoverage(os.Stdout, rep, true)
	return nil
}

// printCoverage is best-effort terminal output; write errors are not actionable.
func printCoverage(w io.Writer, r *cover.Report, verbose bool) {
	p := func(format string, a ...any) { _, _ = fmt.Fprintf(w, format, a...) }
	p("Echo coverage: %s. %d of %d distinct library packages are vetted or built by Echo", r.Status(), r.Covered, r.Eligible)
	if r.Unknown > 0 {
		p(" (%d lookups failed and are not counted)", r.Unknown)
	}
	p("; %d components in other ecosystems were not checked.\n", r.Ineligible)
	for _, it := range r.Items {
		switch {
		case it.Error != "":
			p("  ? %s:%s@%s  lookup failed: %s\n", it.Source, it.Name, it.Version, it.Error)
		case !it.Covered:
			p("  - %s:%s@%s  not vetted or built by Echo\n", it.Source, it.Name, it.Version)
		case verbose:
			extra := ""
			if it.LatestPatched != "" {
				extra = "  latest patched build (any version line): " + it.LatestPatched
			}
			if it.Malicious {
				extra += "  (has malicious-release history)"
			}
			p("  + %s:%s@%s%s\n", it.Source, it.Name, it.Version, extra)
		}
	}
}

func cmdEchoRequest(args []string) error {
	fs := flag.NewFlagSet("echo-request", flag.ExitOnError)
	submit := fs.Bool("submit", false, "file the requests with Echo (without it, only show what would be requested)")
	asJSON := fs.Bool("json", false, "print the outcome as JSON")
	noRegistry := fs.Bool("no-registry-check", false, "do not confirm on the public registries that missing versions exist (nothing about them is sent there; private packages are then not told apart)")
	pos, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("echo-request needs one CycloneDX BOM file")
	}
	bom, err := os.ReadFile(pos[0]) //nolint:gosec // the path is the CLI argument
	if err != nil {
		return err
	}
	purls, err := cover.BOMPurls(bom)
	if err != nil {
		return err
	}
	cfg := cfgFromEnv(os.TempDir())
	cfg.NoRegistryCheck = *noRegistry
	out, err := hub.New(cfg, nil).RequestUncovered(context.Background(), purls, *submit)
	if out != nil {
		if *asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			if jerr := enc.Encode(out); jerr != nil && err == nil {
				err = jerr
			}
		} else {
			printRequestOutcome(os.Stdout, out)
		}
	}
	return err
}

// printRequestOutcome is best-effort terminal output; write errors are not actionable.
func printRequestOutcome(w io.Writer, o *hub.RequestOutcome) {
	p := func(format string, a ...any) { _, _ = fmt.Fprintf(w, format, a...) }
	c := o.Report.Counts
	p("%d library versions checked against Echo: %d have it (%d patched), %d under review, %d blocked, %d missing, %d not on a public registry, %d could not be checked.\n",
		len(o.Report.Entries), c[check.Available]+c[check.Patched], c[check.Patched], c[check.UnderReview], c[check.Restricted], c[check.Missing], c[check.NotPublic], c[check.Unknown])
	for _, e := range o.Report.Entries {
		if e.Status == check.NotPublic {
			p("  not requested (not on the public registry): %s/%s %s\n", e.Source, e.Name, e.Checked)
		}
	}
	f := o.Filing
	for _, a := range f.AlreadyDetail {
		line := fmt.Sprintf("  already requested, left out: %s (request %d", a.Value, a.RequestID)
		if a.Status != "" {
			line += ", " + a.Status
		}
		if a.FailureReason != "" {
			line += ": " + a.FailureReason
		}
		p("%s)\n", line)
	}
	if o.FilingAs != "" {
		p("Requests are filed for: %s\n", o.FilingAs)
	}
	switch {
	case f.Submitted && len(f.Filed) > 0:
		p("Requested from Echo (%d): %s\n", len(f.Filed), strings.Join(f.Filed, ", "))
	case !f.Submitted && len(f.ToFile) > 0:
		p("Would request from Echo (%d): %s\nNothing was filed. Add --submit to file these.\n", len(f.ToFile), strings.Join(f.ToFile, ", "))
	default:
		p("Nothing to request.\n")
	}
	for _, r := range f.Refused {
		p("  ! refused by Echo: %s: %s\n", r.Value, r.Reason)
	}
}

func cmdEchoConfig(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: sbom-hub echo-config maven|nuget")
	}
	name := cfgFromEnv(os.TempDir()).EchoLibrariesKeyName
	if name == "" {
		name = "et-X"
	}
	switch args[0] {
	case "maven":
		fmt.Printf("# ~/.m2/settings.xml (or pass with mvn -s). Export %s with your Libraries key.\n%s", generate.LibrariesKeyEnv, generate.MavenSettings(name))
	case "nuget":
		fmt.Printf("# nuget.config next to your solution. Export %s with your Libraries key.\n%s", generate.LibrariesKeyEnv, generate.NuGetConfig(name))
	default:
		return fmt.Errorf("no generated config for %q; see https://docs.echohq.com/api/libraries-repository for npm, PyPI and Go", args[0])
	}
	return nil
}

// cmdDocs lists the guides built into the binary, or prints one as Markdown.
func cmdDocs(args []string) error {
	gs, err := guides.List(sbomhub.Docs)
	if err != nil {
		return err
	}
	if len(args) == 0 {
		fmt.Println("Built-in guides (print one with: sbom-hub docs <name>):")
		for _, g := range gs {
			fmt.Printf("  %-16s %s\n", g.Slug, g.Title)
		}
		return nil
	}
	if len(args) > 1 {
		return errors.New("docs takes at most one guide name")
	}
	name := strings.TrimSuffix(strings.ToLower(args[0]), ".md")
	if name == "readme" {
		name = "overview"
	}
	b, err := guides.Read(sbomhub.Docs, name)
	if errors.Is(err, guides.ErrNotFound) {
		return fmt.Errorf("no guide named %q; run `sbom-hub docs` to list them", args[0])
	}
	if err != nil {
		return err
	}
	_, err = os.Stdout.Write(b)
	return err
}
