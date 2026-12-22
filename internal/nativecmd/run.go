// Package nativecmd runs fixed platform utilities with bounded output.
package nativecmd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// Unix runs an absolute system path with a fixed locale and search path.
func Unix(ctx context.Context, path string, args ...string) ([]byte, bool, error) {
	return run(ctx, path, unixEnvironment(), nil, false, args...)
}

// UnixInput passes bounded input to an absolute system utility.
func UnixInput(ctx context.Context, input io.Reader, path string, args ...string) ([]byte, bool, error) {
	return run(ctx, path, unixEnvironment(), input, false, args...)
}

// UnixCombined is for tools that report results on both output streams.
func UnixCombined(ctx context.Context, path string, args ...string) ([]byte, error) {
	output, _, err := run(ctx, path, unixEnvironment(), nil, true, args...)
	return output, err
}

func unixEnvironment() []string {
	return []string{"LC_ALL=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
}

// TrustedDirs are the only directories searched for a bare tool name. A
// caller-controlled PATH is never searched for a privileged helper: a
// directory the attacker can write to plants an `nft` that runs as root.
var TrustedDirs = []string{"/usr/sbin", "/usr/bin", "/sbin", "/bin"}

// FixedEnv is the environment a resolved tool runs with: a fixed search
// path (never the caller's) and a fixed locale.
func FixedEnv() []string {
	return unixEnvironment()
}

func isExecutableRegular(path string) bool {
	fi, err := os.Stat(path)
	if err != nil || !fi.Mode().IsRegular() {
		return false
	}
	if runtime.GOOS == "windows" {
		switch strings.ToLower(filepath.Ext(path)) {
		case ".exe", ".com", ".bat", ".cmd":
			return true
		default:
			return false
		}
	}
	return fi.Mode().Perm()&0o111 != 0
}

func hasPathSeparator(name string) bool {
	if runtime.GOOS == "windows" {
		return strings.ContainsAny(name, `/\`)
	}
	return strings.ContainsRune(name, filepath.Separator)
}

// ResolveInDirs resolves name to an absolute executable path searching only
// dirs (in order), never PATH. A name containing a path separator is taken
// as the operator's explicit relative/absolute path, made absolute and
// required to be an executable regular file. Resolution fails visibly —
// there is no PATH fallback.
func ResolveInDirs(name string, dirs []string) (string, error) {
	if hasPathSeparator(name) {
		abs, err := filepath.Abs(name)
		if err != nil {
			return "", err
		}
		if !isExecutableRegular(abs) {
			return "", fmt.Errorf("%s: not an executable regular file", abs)
		}
		return abs, nil
	}
	for _, dir := range dirs {
		candidate := filepath.Join(dir, name)
		if runtime.GOOS == "windows" && filepath.Ext(candidate) == "" {
			if _, err := os.Stat(candidate + ".exe"); err == nil {
				candidate += ".exe"
			}
		}
		if isExecutableRegular(candidate) {
			return candidate, nil
		}
	}
	return "", fmt.Errorf("%s: not found in trusted directories %v", name, dirs)
}

// ResolveTrusted resolves name in TrustedDirs. See ResolveInDirs.
func ResolveTrusted(name string) (string, error) {
	return ResolveInDirs(name, TrustedDirs)
}

func run(ctx context.Context, path string, env []string, input io.Reader, combined bool, args ...string) ([]byte, bool, error) {
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = env
	cmd.Stdin = input
	cmd.WaitDelay = time.Second
	stdout, stderr := limitedBuffer{limit: 4 << 20}, limitedBuffer{limit: 4 << 10}
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if combined {
		cmd.Stderr = &stdout
	}
	err := cmd.Run()
	if stdout.truncated || stderr.truncated {
		return nil, true, errors.New("native output exceeded collection limit")
	}
	return stdout.buffer.Bytes(), len(bytes.TrimSpace(stderr.buffer.Bytes())) != 0, err
}

type limitedBuffer struct {
	buffer    bytes.Buffer
	limit     int
	truncated bool
}

func (b *limitedBuffer) Write(data []byte) (int, error) {
	n := len(data)
	if remaining := b.limit - b.buffer.Len(); n > remaining {
		b.truncated = true
		data = data[:remaining]
	}
	_, err := b.buffer.Write(data)
	return n, err
}
