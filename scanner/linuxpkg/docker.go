package linuxpkg

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"sort"
	"strings"
)

// dockerImageBudget is the total budget one docker image may spend on
// slurped member bytes plus decompressed layer bytes. Past it the walk
// stops and says so in the result warning instead of reading as complete.
// A variable (like the package Threshold) so a test can shrink it.
var dockerImageBudget = int64(256 << 20)

// Docker / OCI image tarballs (`docker save`, `podman save`, an OCI layout) are
// plain tar archives. The highest-signal build-time tradecraft does not need the
// layers unpacked at all: the image *config* JSON records, in its history, the
// exact shell commands each layer was built from (`created_by`), plus the
// runtime Cmd / Entrypoint / Env. A `RUN curl … | sh`, a reverse-shell
// ENTRYPOINT, or a credential-stuffed ENV is all readable there. We additionally
// walk the (bounded) layer tars for well-known entrypoint scripts.

func isDockerTar(body []byte) bool {
	return tarHasMember(body, func(n string) bool {
		n = strings.TrimPrefix(n, "./")
		return n == "manifest.json" || n == "oci-layout" || n == "index.json"
	})
}

// dockerManifestEntry is one entry of a `docker save` manifest.json.
type dockerManifestEntry struct {
	Config string   `json:"Config"`
	Layers []string `json:"Layers"`
}

// dockerConfig is the subset of an image config JSON we score.
type dockerConfig struct {
	Config struct {
		Cmd        []string `json:"Cmd"`
		Entrypoint []string `json:"Entrypoint"`
		Env        []string `json:"Env"`
		User       string   `json:"User"`
	} `json:"config"`
	History []struct {
		CreatedBy  string `json:"created_by"`
		EmptyLayer bool   `json:"empty_layer"`
	} `json:"history"`
}

// entrypointNames are layer paths that commonly hold the container's launch
// script; worth pulling out of the (bounded) layer walk.
func isEntrypointScript(name string) bool {
	base := name[strings.LastIndexByte(name, '/')+1:]
	switch base {
	case "entrypoint.sh", "docker-entrypoint.sh", "run.sh", "start.sh", "init.sh":
		return true
	}
	return strings.Contains(name, "docker-entrypoint.d/")
}

func parseDocker(data, have []byte) *container {
	c := &container{format: FormatDocker}
	body, warn := have, ""
	if body == nil {
		body, warn = decompressAny(data)
	}
	if body == nil {
		body = data
	}
	if warn != "" {
		c.warning = warn
	}

	budget := int64(dockerImageBudget)
	members, slurpTruncated := slurpTarBudget(body, &budget)
	if members == nil {
		c.warning = joinWarn(c.warning, "could not read image tar")
		return c
	}
	if slurpTruncated {
		c.warning = joinWarn(c.warning, "docker image member budget exhausted: later members were not inspected")
	}

	// 1) Image config: history created_by lines + runtime Cmd/Entrypoint/Env.
	for _, cfgName := range dockerConfigNames(members) {
		var cfg dockerConfig
		if err := json.Unmarshal(members[cfgName], &cfg); err != nil {
			continue
		}
		for i, h := range cfg.History {
			if cmd := dockerStripShellPrefix(h.CreatedBy); cmd != "" {
				c.scripts = append(c.scripts, scriptSource{name: "layer#" + itoa(i), body: capStr(cmd)})
			}
		}
		if s := strings.Join(cfg.Config.Entrypoint, " "); s != "" {
			c.scripts = append(c.scripts, scriptSource{name: "ENTRYPOINT", body: capStr(s)})
		}
		if s := strings.Join(cfg.Config.Cmd, " "); s != "" {
			c.scripts = append(c.scripts, scriptSource{name: "CMD", body: capStr(s)})
		}
		if len(cfg.Config.Env) > 0 {
			c.scripts = append(c.scripts, scriptSource{name: "ENV", body: capStr(strings.Join(cfg.Config.Env, "\n"))})
		}
		c.scriptNames = append(c.scriptNames, "image-config")
	}

	// 2) Layer tars: pull out well-known entrypoint scripts (bounded).
	// Iteration is sorted for determinism (map order must not change which
	// layers fit the budget or the script order), and every decompressed
	// layer is charged to the one global budget; when it runs out the walk
	// stops with a visible truncation warning.
	names := make([]string, 0, len(members))
	for name := range members {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		blob := members[name]
		if len(c.scripts) >= maxScripts {
			break
		}
		if !strings.HasSuffix(name, "layer.tar") && !strings.HasPrefix(strings.TrimPrefix(name, "./"), "blobs/") {
			continue
		}
		if budget <= 0 {
			c.warning = joinWarn(c.warning, "docker layer decompression budget exhausted: later layers were not inspected")
			break
		}
		layerLimit := int64(maxDecompressBytes)
		if budget < layerLimit {
			layerLimit = budget
		}
		layer, lwarn := decompressAnyLimit(blob, layerLimit)
		if lwarn != "" {
			c.warning = joinWarn(c.warning, "layer "+name+": "+lwarn)
		}
		if layer == nil {
			continue
		}
		budget -= int64(len(layer))
		c.extractTarScripts(layer, func(n string) (string, bool) {
			if isEntrypointScript(n) {
				return "layer:" + n, true
			}
			return "", false
		})
	}

	if len(c.scripts) == 0 && c.warning == "" {
		c.warning = "no build history or entrypoint scripts found in image"
	}
	return c
}

// dockerConfigNames returns the image-config member names: those referenced by
// manifest.json, falling back to any top-level sha256-looking .json blob.
func dockerConfigNames(members map[string][]byte) []string {
	var out []string
	if mj, ok := members["manifest.json"]; ok {
		var entries []dockerManifestEntry
		if json.Unmarshal(mj, &entries) == nil {
			for _, e := range entries {
				if e.Config != "" && members[e.Config] != nil {
					out = append(out, e.Config)
				}
			}
		}
	}
	if len(out) == 0 {
		// OCI / fallback: any .json that parses as an image config (has history).
		names := make([]string, 0, len(members))
		for name := range members {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			blob := members[name]
			if !strings.HasSuffix(name, ".json") || name == "manifest.json" || name == "index.json" {
				continue
			}
			if bytes.Contains(blob, []byte("\"history\"")) || bytes.Contains(blob, []byte("\"config\"")) {
				out = append(out, name)
			}
		}
	}
	return out
}

// dockerStripShellPrefix normalises a layer's created_by into the command it
// actually ran, dropping the common "/bin/sh -c " and BuildKit "RUN " prefixes
// so the script heuristic sees the payload, not the wrapper.
func dockerStripShellPrefix(s string) string {
	s = strings.TrimSpace(s)
	for _, p := range []string{"|", "/bin/sh -c ", "/bin/bash -c ", "RUN ", "CMD ", "ENTRYPOINT ", "#(nop) "} {
		if strings.HasPrefix(s, p) {
			s = strings.TrimSpace(strings.TrimPrefix(s, p))
		}
	}
	// BuildKit records as `RUN /bin/sh -c <cmd> # buildkit`; trim trailing marker.
	if i := strings.Index(s, " # buildkit"); i >= 0 {
		s = s[:i]
	}
	return s
}

// slurpTarBudget reads a tar into a bounded name→bytes map for random
// access, charging every stored byte to the shared budget. A member that
// would take the total over budget is not stored (its bytes are not
// silently cut in half and handed to the JSON/layer parsers as if whole);
// the walk stops there and truncated reports the coverage gap. The
// per-member cap remains maxDecompressBytes, charged the same way.
func slurpTarBudget(tarData []byte, budget *int64) (map[string][]byte, bool) {
	tr := tar.NewReader(bytes.NewReader(tarData))
	out := make(map[string][]byte)
	for i := 0; i < maxMembers; i++ {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return out, false
		}
		if err != nil {
			if len(out) == 0 {
				return nil, false
			}
			return out, true
		}
		if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA {
			continue
		}
		if *budget <= 0 {
			return out, true
		}
		limit := int64(maxDecompressBytes)
		if *budget < limit {
			limit = *budget
		}
		b, err := io.ReadAll(io.LimitReader(tr, limit+1))
		if err != nil {
			// A corrupted or truncated member stream must not be stored as
			// complete content; mark the tar read truncated so callers warn.
			return out, true
		}
		if int64(len(b)) > limit {
			// This member alone crosses the per-member cap or the shared
			// budget: not stored whole, so not stored at all.
			return out, true
		}
		*budget -= int64(len(b))
		out[strings.TrimPrefix(hdr.Name, "./")] = b
	}
	return out, true
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
