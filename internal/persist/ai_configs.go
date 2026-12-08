package persist

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/s-b-repo/cau/internal/safefs"
	"github.com/s-b-repo/cau/scanner/linuxpkg"
	"github.com/s-b-repo/cau/scanner/tradecraft"
)

// aiAgentConfigRelPaths are per-user AI coding-agent and MCP configuration
// files where attackers persist malicious MCP servers, shell hooks, or
// indirect prompt-injection directives across sessions.
var aiAgentConfigRelPaths = []string{
	".cursor/mcp.json",
	".claude/settings.json",
	".claude.json",
	".config/Claude/claude_desktop_config.json",
	".config/Code/User/mcp.json",
	".codex/config.toml",
	".cursorrules",
	".windsurfrules",
	".clinerules",
	"CLAUDE.md",
	"Library/Application Support/Claude/claude_desktop_config.json",
	"AppData/Roaming/Claude/claude_desktop_config.json",
}

func (a *audit) checkAIAgentConfigs(accounts []account) {
	seen := map[string]bool{}
	for _, acc := range accounts {
		home := strings.TrimPrefix(acc.home, "/")
		if home == "" {
			continue
		}
		for _, rel := range aiAgentConfigRelPaths {
			p := filepath.Join(home, rel)
			if seen[p] {
				continue
			}
			seen[p] = true
			lines := a.read(p)
			if len(lines) == 0 {
				continue
			}
			for _, fnd := range analyzeAIAgentConfig(p, []byte(strings.Join(lines, "\n"))) {
				a.add(fnd)
			}
		}
	}
}

func analyzeAIAgentConfig(path string, data []byte) []Finding {
	var out []Finding
	seen := map[string]bool{}
	res := tradecraft.Analyze(data, tradecraft.Options{})
	if res.Detected() {
		for _, f := range res.Findings {
			if f.Score < tradecraft.DefaultThreshold || seen[f.Class] {
				continue
			}
			seen[f.Class] = true
			out = append(out, Finding{
				Class:     "persist.ai.agent-config",
				Score:     f.Score,
				Technique: f.Technique,
				Path:      path,
				Detail:    "AI agent/MCP configuration contains malicious tradecraft: " + f.Detail,
				Evidence:  trunc(f.Evidence, 240),
			})
		}
	}
	for _, f := range linuxpkg.ScanText("persist", string(data)) {
		if !execVectors[f.Class] || seen[f.Class] {
			continue
		}
		seen[f.Class] = true
		out = append(out, Finding{
			Class:     "persist.ai.agent-config",
			Score:     9,
			Technique: f.Technique,
			Path:      path,
			Detail:    "AI agent/MCP configuration embeds a malicious command: " + f.Detail,
			Evidence:  trunc(f.Evidence, 240),
		})
	}
	return out
}

func scanDesktopAIAgentConfigs() (findings []Finding, checked int, incomplete []string) {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return nil, 0, nil
	}
	for _, rel := range aiAgentConfigRelPaths {
		path := filepath.Join(home, filepath.FromSlash(rel))
		f, info, err := safefs.OpenNoFollow(path)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			if errors.Is(err, fs.ErrPermission) {
				incomplete = append(incomplete, path)
			}
			continue
		}
		data, rerr := safefs.ReadAll(f, info, maxFileBytes)
		f.Close()
		if rerr != nil {
			incomplete = append(incomplete, path)
			continue
		}
		checked++
		findings = append(findings, analyzeAIAgentConfig(path, data)...)
	}
	return findings, checked, incomplete
}
