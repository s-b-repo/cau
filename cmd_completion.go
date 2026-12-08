package main

import (
	"embed"
	"flag"
	"fmt"
	"io"

	"github.com/s-b-repo/cau/internal/report"
)

// completions holds the shell-completion scripts shipped with the binary. They
// are embedded rather than read from the share directory so that "cau
// completion" works next to the binary, inside a container, and in a source
// checkout alike — the same resource-independence rule the rules directory and
// signature database follow.
//
//go:embed completions/cau.bash
//go:embed completions/cau.zsh
//go:embed completions/cau.fish
//go:embed completions/cau.ps1
var completions embed.FS

// completionShells are the shells "cau completion" can emit a script for, in a
// fixed order so "cau completion" with no argument lists them predictably.
var completionShells = []string{"bash", "zsh", "fish", "powershell"}

func completionFile(shell string) string {
	if shell == "powershell" {
		return "completions/cau.ps1"
	}
	return "completions/cau." + shell
}

// cmdCompletion implements `cau completion <shell>`: it writes the
// completion script for a shell to stdout, ready to be installed by hand or by
// the package (make install, the Debian package and the PKGBUILD all install
// these same files).
func cmdCompletion(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("completion", flag.ContinueOnError)
	fs.SetOutput(stderr)
	if err := fs.Parse(interspersed(fs, args)); err != nil {
		return report.ExitUsage
	}

	rest := fs.Args()
	if len(rest) != 1 {
		fmt.Fprintf(stderr, "[ERROR] give exactly one shell, one of: %v\n", completionShells)
		fmt.Fprintf(stderr, "usage: cau completion <bash|zsh|fish|powershell>\n")
		return report.ExitUsage
	}

	shell := rest[0]
	switch shell {
	case "bash", "zsh", "fish", "powershell":
		src, err := completions.ReadFile(completionFile(shell))
		if err != nil {
			return fail(stderr, report.ExitRunFailed, "read %s completion: %v", shell, err)
		}
		if _, err := stdout.Write(src); err != nil {
			return fail(stderr, report.ExitRunFailed, "write %s completion: %v", shell, err)
		}
		return report.ExitOK
	default:
		return fail(stderr, report.ExitUsage, "unknown shell %q; expected bash, zsh, fish or powershell", shell)
	}
}
