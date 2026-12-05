// Package runner abstracts external command execution so generators can be
// tested without the real toolchains installed.
package runner

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
)

// Func runs name with args in dir and returns combined stdout/stderr.
type Func func(ctx context.Context, dir, name string, args ...string) ([]byte, error)

// Exec is the real implementation backed by os/exec.
func Exec(ctx context.Context, dir, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...) //nolint:gosec // callers pass fixed tool names; args are validated upstream
	cmd.Dir = dir
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	if err := cmd.Run(); err != nil {
		return buf.Bytes(), fmt.Errorf("%s: %w: %s", name, err, tail(buf.Bytes(), 2000))
	}
	return buf.Bytes(), nil
}

func tail(b []byte, n int) string {
	if len(b) > n {
		b = b[len(b)-n:]
	}
	return string(b)
}
