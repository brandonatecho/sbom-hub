package generate

import (
	"context"
	"encoding/xml"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// LibrariesKeyEnv is the environment variable the generated Maven/NuGet config
// reads the Echo Libraries key from. The key itself is never written to disk.
const LibrariesKeyEnv = "SBOMHUB_ECHO_LIBRARIES_KEY"

// EchoRouting asks a generator to resolve dependencies through Echo's library
// indexes instead of the public ones.
type EchoRouting struct {
	Username string // Libraries key token username, e.g. et-1
}

type (
	routingKey struct{}
	warnKey    struct{}
)

// WithEchoRouting enables Echo-first dependency resolution for generators using ctx.
func WithEchoRouting(ctx context.Context, r EchoRouting) context.Context {
	return context.WithValue(ctx, routingKey{}, r)
}

func echoRouting(ctx context.Context) (EchoRouting, bool) {
	r, ok := ctx.Value(routingKey{}).(EchoRouting)
	return r, ok
}

// WithWarn registers a sink for non-fatal warnings (such as falling back to upstream).
func WithWarn(ctx context.Context, fn func(string)) context.Context {
	return context.WithValue(ctx, warnKey{}, fn)
}

func warn(ctx context.Context, format string, a ...any) {
	if fn, ok := ctx.Value(warnKey{}).(func(string)); ok {
		fn(fmt.Sprintf(format, a...))
	}
}

func xmlEscape(s string) string {
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

// MavenSettings returns a settings.xml that mirrors every repository to Echo.
func MavenSettings(username string) string {
	return `<settings>
  <mirrors><mirror><id>echohq</id><url>https://maven.echohq.com</url><mirrorOf>*</mirrorOf></mirror></mirrors>
  <servers><server><id>echohq</id><username>` + xmlEscape(username) + `</username><password>${env.` + LibrariesKeyEnv + `}</password></server></servers>
</settings>
`
}

// NuGetConfig returns a NuGet.Config that makes Echo the only package source.
func NuGetConfig(username string) string {
	return `<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <packageSources>
    <clear />
    <add key="echohq" value="https://nuget.echohq.com/index.json" protocolVersion="3" />
  </packageSources>
  <packageSourceCredentials>
    <echohq>
      <add key="Username" value="` + xmlEscape(username) + `" />
      <add key="ClearTextPassword" value="%` + LibrariesKeyEnv + `%" />
    </echohq>
  </packageSourceCredentials>
  <packageSourceMapping>
    <clear />
    <packageSource key="echohq"><package pattern="*" /></packageSource>
  </packageSourceMapping>
</configuration>
`
}

// writeTemp writes content into a private temp dir and returns the file path and a cleanup func.
func writeTemp(name, content string) (string, func(), error) {
	dir, err := os.MkdirTemp("", "sbomhub-echo-")
	if err != nil {
		return "", nil, err
	}
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		_ = os.RemoveAll(dir)
		return "", nil, err
	}
	return p, func() { _ = os.RemoveAll(dir) }, nil
}

func requireKeyEnv() error {
	if os.Getenv(LibrariesKeyEnv) == "" {
		return fmt.Errorf("%s is not set; it is needed to resolve through Echo", LibrariesKeyEnv)
	}
	return nil
}
