// Package generate turns source trees into CycloneDX BOMs by driving
// ecosystem-specific open source generators.
package generate

import (
	"context"
	"errors"
	"fmt"
	"os/exec"

	"github.com/brandonatecho/sbom-hub/internal/runner"
)

// ErrNotApplicable means the generator does not recognise the directory.
var ErrNotApplicable = errors.New("generator does not apply to this directory")

// Generator produces a CycloneDX JSON document for a source directory.
type Generator interface {
	// Name is the stable identifier used in API requests ("maven", "dotnet").
	Name() string
	// Tool is the external binary the generator needs on PATH.
	Tool() string
	// Detect reports whether dir looks like a project this generator handles.
	Detect(dir string) bool
	// Generate returns CycloneDX JSON bytes.
	Generate(ctx context.Context, dir string) ([]byte, error)
}

// Info describes a generator for the API/UI.
type Info struct {
	Name      string `json:"name"`
	Tool      string `json:"tool"`
	Available bool   `json:"available"`
}

// Registry holds the generators sbom-hub knows about.
type Registry struct{ gens []Generator }

// NewRegistry builds the default registry using the real command runner.
func NewRegistry() *Registry { return NewRegistryWith(runner.Exec) }

// NewRegistryWith lets tests inject a fake runner.
func NewRegistryWith(run runner.Func) *Registry {
	return &Registry{gens: []Generator{
		&Maven{Run: run},
		&Dotnet{Run: run},
		&Syft{Run: run}, // last: Detect is a catch-all for directories
	}}
}

// Gens returns all registered generators.
func (r *Registry) Gens() []Generator { return r.gens }

// Get returns the generator with the given name.
func (r *Registry) Get(name string) (Generator, error) {
	for _, g := range r.gens {
		if g.Name() == name {
			return g, nil
		}
	}
	return nil, fmt.Errorf("unknown generator %q", name)
}

// Detect returns the first generator that recognises dir.
func (r *Registry) Detect(dir string) (Generator, error) {
	for _, g := range r.gens {
		if g.Detect(dir) {
			return g, nil
		}
	}
	return nil, ErrNotApplicable
}

// List reports every generator and whether its tool is installed.
func (r *Registry) List() []Info {
	out := make([]Info, 0, len(r.gens))
	for _, g := range r.gens {
		_, err := exec.LookPath(g.Tool())
		out = append(out, Info{Name: g.Name(), Tool: g.Tool(), Available: err == nil})
	}
	return out
}
