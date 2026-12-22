package persist

import (
	"context"
	"encoding/json"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/s-b-repo/cau/internal/desktop"
	"github.com/s-b-repo/cau/scanner/tradecraft"
)

const (
	nativeStartupLimit        = 8192
	nativeStartupCommandLimit = 16384
)

type nativeStartup struct {
	Path        string `json:"path"`
	Technique   string `json:"technique"`
	Command     string `json:"command"`
	Executable  string `json:"executable"`
	DyldInsert  string `json:"dyld_insert,omitempty"`
	InjectEnv   string `json:"inject_env,omitempty"`
	Triggers    string `json:"triggers,omitempty"`
}

type startupSnapshot struct {
	source     string
	entries    []nativeStartup
	incomplete []string
}

func scanDesktop(opts Options, threshold int) *Result {
	parent := opts.Context
	if parent == nil {
		parent = context.Background() // audit:ok compatibility for callers without a context, bounded below
	}
	ctx, cancel := context.WithTimeout(parent, desktop.QueryTimeout())
	defer cancel()
	snapshot := readNativeStartup(ctx)
	result := &Result{Root: "host", Source: snapshot.source, Threshold: threshold, Incomplete: snapshot.incomplete}
	for _, row := range snapshot.entries {
		if len(row.Command) > nativeStartupCommandLimit || row.Path == "" {
			result.Incomplete = append(result.Incomplete, snapshot.source+" entry")
			continue
		}
		result.Checked++
		if runtime.GOOS == "windows" && row.Executable == "" {
			row.Executable = windowsStartupImage(row.Command)
		}
		if f, ok := startupFinding(row); ok {
			result.Findings = append(result.Findings, f)
		}
	}
	aiFindings, aiChecked, aiIncomplete := scanDesktopAIAgentConfigs()
	result.Checked += aiChecked
	result.Findings = append(result.Findings, aiFindings...)
	result.Incomplete = append(result.Incomplete, aiIncomplete...)
	sortFindings(result.Findings)
	slices.Sort(result.Incomplete)
	result.Incomplete = slices.Compact(result.Incomplete)
	return result
}

func windowsStartupImage(command string) string {
	command = strings.TrimSpace(command)
	if after, quoted := strings.CutPrefix(command, `"`); quoted {
		path, _, closed := strings.Cut(after, `"`)
		if closed {
			return path
		}
		return ""
	}
	path, _, _ := strings.Cut(command, " ")
	if strings.EqualFold(filepath.Ext(path), ".exe") {
		return path
	}
	return ""
}

func startupFinding(row nativeStartup) (Finding, bool) {
	if row.DyldInsert != "" {
		return Finding{
			Path:       row.Path,
			Technique:  "T1574.006",
			Class:      "persist.native.dyld-insert",
			Score:      8,
			Executable: cleanAbsPath(row.Executable),
			Detail:     "a launch job sets DYLD_INSERT_LIBRARIES to inject a library at startup",
			Evidence:   trunc("DYLD_INSERT_LIBRARIES="+row.DyldInsert, 240),
		}, true
	}
	if row.InjectEnv != "" {
		return Finding{
			Path:       row.Path,
			Technique:  "T1574.006",
			Class:      "persist.native.dyld-env",
			Score:      7,
			Executable: cleanAbsPath(row.Executable),
			Detail:     "a launch job overrides dynamic loader search paths or preload variables",
			Evidence:   trunc(row.InjectEnv, 240),
		}, true
	}
	if row.Command == "" {
		return Finding{}, false
	}
	result := Finding{Path: row.Path, Technique: row.Technique, Evidence: trunc(row.Command, 240)}
	if filepath.IsAbs(row.Executable) {
		result.Executable = filepath.Clean(row.Executable)
	}
	for _, finding := range tradecraft.Analyze([]byte(row.Command), tradecraft.Options{}).Findings {
		if finding.Score >= tradecraft.DefaultThreshold && finding.Score > result.Score {
			result.Score, result.Detail = finding.Score, finding.Detail
			result.Class = "persist.native." + strings.TrimPrefix(finding.Class, "tradecraft.")
		}
	}
	if result.Score == 0 {
		if isNativeTempExecutable(row.Executable) {
			result.Class, result.Score = "persist.native.temporary-executable", 6
			result.Detail = "a startup job points to an executable in a shared temporary directory"
		}
	}
	return result, result.Score > 0
}

func cleanAbsPath(p string) string {
	if filepath.IsAbs(p) {
		return filepath.Clean(p)
	}
	return ""
}

func isNativeTempExecutable(exe string) bool {
	if exe == "" {
		return false
	}
	lower := strings.ToLower(strings.ReplaceAll(exe, `\`, "/"))
	const macDataPrefix = "/system/volumes/data"
	if strings.HasPrefix(lower, macDataPrefix+"/") {
		lower = lower[len(macDataPrefix):]
	}
	for _, temp := range []string{"/tmp/", "/var/tmp/", "/private/tmp/", "/private/var/tmp/", "/users/shared/"} {
		if strings.HasPrefix(lower, temp) {
			return true
		}
	}
	if strings.HasPrefix(lower, "/private/var/folders/") && !strings.Contains(lower, "/apptranslocation/") {
		return true
	}
	for _, marker := range []string{"/appdata/local/temp/", "/windows/temp/", "/users/public/"} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func parseLaunchJob(data []byte) (nativeStartup, error) {
	var job struct {
		Program              string
		ProgramArguments     []string
		EnvironmentVariables map[string]string
		RunAtLoad            bool
		KeepAlive            json.RawMessage
		StartInterval        int64
		WatchPaths           []string
		QueueDirectories     []string
	}
	if err := json.Unmarshal(data, &job); err != nil {
		return nativeStartup{}, err
	}
	exe := job.Program
	if exe == "" && len(job.ProgramArguments) > 0 {
		exe = job.ProgramArguments[0]
	}
	command := strings.Join(job.ProgramArguments, " ")
	if job.Program != "" {
		command = strings.TrimSpace(job.Program + " " + command)
	}
	var inject []string
	for _, key := range []string{"DYLD_LIBRARY_PATH", "DYLD_FRAMEWORK_PATH", "DYLD_FALLBACK_LIBRARY_PATH", "LD_PRELOAD"} {
		if val := strings.TrimSpace(job.EnvironmentVariables[key]); val != "" {
			inject = append(inject, key+"="+val)
		}
	}
	var triggers []string
	if job.RunAtLoad {
		triggers = append(triggers, "RunAtLoad")
	}
	if len(job.KeepAlive) > 0 && strings.TrimSpace(string(job.KeepAlive)) != "false" && strings.TrimSpace(string(job.KeepAlive)) != "null" {
		triggers = append(triggers, "KeepAlive")
	}
	if job.StartInterval > 0 {
		triggers = append(triggers, "StartInterval")
	}
	if len(job.WatchPaths) > 0 {
		triggers = append(triggers, "WatchPaths")
	}
	if len(job.QueueDirectories) > 0 {
		triggers = append(triggers, "QueueDirectories")
	}
	return nativeStartup{
		Technique:  "T1543.001",
		Executable: exe,
		Command:    command,
		DyldInsert: strings.TrimSpace(job.EnvironmentVariables["DYLD_INSERT_LIBRARIES"]),
		InjectEnv:  strings.Join(inject, "; "),
		Triggers:   strings.Join(triggers, ","),
	}, nil
}
