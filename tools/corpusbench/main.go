// Command corpusbench runs high-throughput continuous benchmarks of the CAU
// detection engine against large enterprise benign directories and/or wild
// malware corpora (including hash-blind zero-day recall mode).
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/s-b-repo/cau/internal/eval"
	"github.com/s-b-repo/cau/internal/safefs"
	"github.com/s-b-repo/cau/scanner"
)

type targetFile struct {
	path   string
	label  string
	family string
	size   int64
}

func main() {
	var (
		mode            = flag.String("mode", "enterprise-benign", "benchmark label: enterprise-benign, wild-malware, or combined")
		benignDirs      = flag.String("benign-dirs", "", "comma-separated directories of real benign enterprise files")
		malwareDir      = flag.String("malware-dir", "", "directory of isolated malware samples (parent dir name = family)")
		malwareManifest = flag.String("malware-manifest", "", "eval manifest.json from scripts/fetch-heldout.sh")
		dbPath          = flag.String("db", "signatures/hashes.txt", "hash signature database (skipped when --no-hash)")
		rulesPath       = flag.String("rules", "rules", "YARA rules directory or file")
		noHash          = flag.Bool("no-hash", false, "disable hash signatures to measure zero-day/behavioral/YARA recall")
		maxBenign       = flag.Int("max-benign", 5000, "maximum benign files to scan (0 = unlimited)")
		maxMalware      = flag.Int("max-malware", 0, "maximum malware files to scan (0 = unlimited)")
		maxFileSizeMB   = flag.Int64("max-file-mb", 25, "skip individual files larger than this MiB cap")
		workers         = flag.Int("workers", runtime.NumCPU(), "parallel scanner worker count")
		maxMalFPR       = flag.Float64("max-malicious-fpr", 0.0, "fail if benign malicious FPR exceeds this ratio")
		maxSuspFPR      = flag.Float64("max-suspicious-fpr", 0.005, "fail if total benign FPR exceeds this ratio (0.005 = 0.5%)")
		minRecall       = flag.Float64("min-recall", 0.0, "fail if malware recall falls below this ratio")
		maxTputDrop     = flag.Float64("max-throughput-drop", 0.30, "fail if MB/s drops more than this ratio vs --baseline")
		baselinePath    = flag.String("baseline", "", "optional previous benchmark JSON to check for regressions")
		outJSON         = flag.String("out-json", "", "write JSON report to this path")
		outMD           = flag.String("out-md", "", "write Markdown summary to this path")
		historyJSONL    = flag.String("history-jsonl", "", "append one summary JSON line to this trend ledger")
		engineVersion   = flag.String("version", "dev", "engine version label to record in report")
	)
	flag.Parse()

	if *benignDirs == "" && *malwareDir == "" && *malwareManifest == "" {
		fmt.Fprintln(os.Stderr, "corpusbench: pass at least one of --benign-dirs, --malware-dir, or --malware-manifest")
		os.Exit(2)
	}

	maxBytes := *maxFileSizeMB * 1024 * 1024
	var targets []targetFile

	if *benignDirs != "" {
		for _, dir := range strings.Split(*benignDirs, ",") {
			dir = strings.TrimSpace(dir)
			if dir == "" {
				continue
			}
			collectDir(dir, "benign", "", maxBytes, *maxBenign, &targets)
		}
	}
	if *malwareManifest != "" {
		collectManifest(*malwareManifest, maxBytes, *maxMalware, &targets)
	}
	if *malwareDir != "" {
		collectDir(*malwareDir, "malicious", "", maxBytes, *maxMalware, &targets)
	}
	if len(targets) == 0 {
		fmt.Fprintln(os.Stderr, "corpusbench: no scannable files found")
		os.Exit(1)
	}

	var db *scanner.SignatureDB
	if !*noHash && *dbPath != "" {
		loaded, err := scanner.LoadSignatures(*dbPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "corpusbench: load signatures %s: %v\n", *dbPath, err)
			os.Exit(1)
		}
		db = loaded
	}

	var ys *scanner.YaraScanner
	if *rulesPath != "" {
		loaded, _, err := scanner.LoadYaraRules(*rulesPath, scanner.WithWarnFunc(func(string, ...interface{}) {}))
		if err != nil {
			fmt.Fprintf(os.Stderr, "corpusbench: load yara rules %s: %v\n", *rulesPath, err)
			os.Exit(1)
		}
		ys = loaded
		defer ys.Close()
	}

	wCount := *workers
	if wCount < 1 {
		wCount = 1
	}

	eng := &scanner.Engine{
		DB:              db,
		Yara:            ys,
		Heuristics:      true,
		Static:          true,
		StaticNoFuzzy:   true,
		Stego:           true,
		EncChain:        true,
		LNK:             true,
		OLE:             true,
		PDF:             true,
		ISO:             true,
		LinuxPkg:        true,
		Peel:            true,
		PeelIndicators:  true,
		Archive:         true,
		CHM:             true,
		Tradecraft:      true,
		MaxInMemory:     maxBytes,
		Jobs:            wCount,
		SerialDetectors: true,
	}

	start := time.Now()
	jobs := make(chan targetFile, wCount*4)
	results := make([]eval.BenchmarkSample, 0, len(targets))
	var resMu sync.Mutex
	var wg sync.WaitGroup

	for i := 0; i < wCount; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for tf := range jobs {
				t0 := time.Now()
				res, h := eng.ScanFile(tf.path)
				dur := time.Since(t0)

				hdr := readHeader8(tf.path)
				verdict, maxScore, dets := summarizeResult(res, h)
				sample := eval.BenchmarkSample{
					Path:      tf.path,
					Label:     tf.label,
					Family:    tf.family,
					Format:    eval.ClassifyFormat(tf.path, hdr),
					SizeBytes: tf.size,
					Verdict:   verdict,
					Score:     maxScore,
					Detectors: dets,
					Duration:  dur,
				}
				resMu.Lock()
				results = append(results, sample)
				resMu.Unlock()
			}
		}()
	}

	for _, tf := range targets {
		jobs <- tf
	}
	close(jobs)
	wg.Wait()
	elapsed := time.Since(start)

	var ru syscall.Rusage
	peakRSSMiB := 0.0
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err == nil {
		// On Linux Maxrss is reported in KiB.
		peakRSSMiB = float64(ru.Maxrss) / 1024.0
	}

	rep := eval.ComputeBenchmark(*mode, *noHash, *engineVersion, elapsed, peakRSSMiB, results)

	var baseline *eval.BenchmarkReport
	if *baselinePath != "" {
		if raw, err := safefs.ReadFile(*baselinePath, 16<<20); err == nil {
			var b eval.BenchmarkReport
			if json.Unmarshal(raw, &b) == nil {
				baseline = &b
			}
		} else {
			fmt.Fprintf(os.Stderr, "corpusbench: read baseline %s: %v\n", *baselinePath, err)
		}
	}

	failures := eval.CheckBenchmarkBudget(rep, eval.BenchmarkBudget{
		MaxMaliciousFPR:   *maxMalFPR,
		MaxSuspiciousFPR:  *maxSuspFPR,
		MinRecall:         *minRecall,
		MaxThroughputDrop: *maxTputDrop,
	}, baseline)

	md := eval.RenderBenchmarkMarkdown(rep, failures)
	fmt.Print(md)

	if *outJSON != "" {
		if err := os.MkdirAll(filepath.Dir(*outJSON), 0o755); err != nil {
			fmt.Fprintf(os.Stderr, "corpusbench: mkdir out-json: %v\n", err)
			os.Exit(1)
		}
		raw, err := json.MarshalIndent(rep, "", "  ")
		if err != nil {
			fmt.Fprintf(os.Stderr, "corpusbench: marshal json: %v\n", err)
			os.Exit(1)
		}
		if err := os.WriteFile(*outJSON, append(raw, '\n'), 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "corpusbench: write json: %v\n", err)
			os.Exit(1)
		}
	}
	if *outMD != "" {
		if err := os.MkdirAll(filepath.Dir(*outMD), 0o755); err != nil {
			fmt.Fprintf(os.Stderr, "corpusbench: mkdir out-md: %v\n", err)
			os.Exit(1)
		}
		if err := os.WriteFile(*outMD, []byte(md), 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "corpusbench: write md: %v\n", err)
			os.Exit(1)
		}
	}
	if *historyJSONL != "" {
		if err := appendHistoryAtomic(*historyJSONL, rep); err != nil {
			fmt.Fprintf(os.Stderr, "corpusbench: write history %s: %v\n", *historyJSONL, err)
		}
	}
	if len(failures) > 0 {
		os.Exit(1)
	}
}

func summarizeResult(res scanner.ScanResult, h *scanner.HeuristicResult) (string, int, []string) {
	var dets []string
	verdict := "clean"
	maxScore := 0

	if res.Detected {
		verdict = "malicious"
		dets = append(dets, "hash:"+res.ThreatName)
	}
	for _, y := range res.YaraMatches {
		verdict = "malicious"
		dets = append(dets, "yara:"+y.RuleName)
	}
	if res.Verdict == scanner.VerdictMalicious {
		verdict = "malicious"
	}

	markSusp := func(name string, score int, susp bool) {
		if score > maxScore {
			maxScore = score
		}
		if susp {
			if verdict == "clean" {
				verdict = "suspicious"
			}
			dets = append(dets, name)
		}
	}
	if h != nil {
		markSusp("heuristic", h.Score, h.Detected())
	}
	if res.Static != nil {
		markSusp("static", res.Static.Score, res.Static.Detected())
	}
	if res.Stego != nil {
		markSusp("stego", res.Stego.Score, res.Stego.Detected())
	}
	if res.EncChain != nil {
		markSusp("encchain", res.EncChain.Score, res.EncChain.Detected())
	}
	if res.LNK != nil {
		markSusp("lnk", res.LNK.Score, res.LNK.Detected())
	}
	if res.OLE != nil {
		markSusp("ole", res.OLE.Score, res.OLE.Detected())
	}
	if res.PDF != nil {
		markSusp("pdf", res.PDF.Score, res.PDF.Detected())
	}
	if res.ISO != nil {
		markSusp("iso", res.ISO.Score, res.ISO.Detected())
	}
	if res.LinuxPkg != nil {
		markSusp("linuxpkg", res.LinuxPkg.Score, res.LinuxPkg.Detected())
	}
	if res.Peel != nil {
		markSusp("peeler", res.Peel.Score, res.Peel.Detected())
	}
	if res.Archive != nil {
		markSusp("archive", res.Archive.Score, res.Archive.Detected())
	}
	if res.CHM != nil {
		markSusp("chm", res.CHM.Score, res.CHM.Detected())
	}
	if res.Tradecraft != nil {
		markSusp("tradecraft", res.Tradecraft.Score, res.Tradecraft.Detected())
	}
	if res.Fusion != nil && res.Fusion.Corroborated {
		if verdict == "clean" {
			verdict = "suspicious"
		}
		dets = append(dets, "fusion")
	}
	return verdict, maxScore, dets
}

func appendHistoryAtomic(path string, rep eval.BenchmarkReport) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	if fi, err := os.Lstat(path); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing symlink history path %s", path)
	}
	var existing []byte
	if raw, err := safefs.ReadFile(path, 16<<20); err == nil {
		existing = raw
	}
	line, err := json.Marshal(rep)
	if err != nil {
		return err
	}
	out := append(existing, append(line, '\n')...)
	tmp, err := os.CreateTemp(filepath.Dir(path), ".bench-hist-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	if _, err := tmp.Write(out); err != nil {
		if cerr := tmp.Close(); cerr != nil {
			fmt.Fprintf(os.Stderr, "corpusbench: close temp %s: %v\n", tmpPath, cerr)
		}
		if rerr := os.Remove(tmpPath); rerr != nil {
			fmt.Fprintf(os.Stderr, "corpusbench: remove temp %s: %v\n", tmpPath, rerr)
		}
		return err
	}
	if err := tmp.Close(); err != nil {
		if rerr := os.Remove(tmpPath); rerr != nil {
			fmt.Fprintf(os.Stderr, "corpusbench: remove temp %s: %v\n", tmpPath, rerr)
		}
		return err
	}
	return os.Rename(tmpPath, path)
}

func collectDir(root, label, defaultFamily string, maxBytes int64, limit int, out *[]targetFile) {
	resolvedRoot := root
	if r, err := filepath.EvalSymlinks(root); err == nil {
		resolvedRoot = r
	}
	count := 0
	for _, t := range *out {
		if t.label == label {
			count++
		}
	}
	walkErr := filepath.WalkDir(resolvedRoot, func(p string, d fs.DirEntry, err error) error { // audit:ok resolvedRoot already resolved via EvalSymlinks above
		if err != nil {
			fmt.Fprintf(os.Stderr, "corpusbench: skip unreadable %s: %v\n", p, err)
			return nil // audit:ok unreadable file logged to stderr rather than aborting full-tree benchmark
		}
		if d.IsDir() {
			return nil
		}
		if limit > 0 && count >= limit {
			return filepath.SkipAll
		}
		info, lerr := os.Lstat(p)
		if lerr != nil || !info.Mode().IsRegular() {
			return nil
		}
		if info.Size() == 0 || (maxBytes > 0 && info.Size() > maxBytes) {
			return nil
		}
		fam := defaultFamily
		if label == "malicious" && fam == "" {
			fam = filepath.Base(filepath.Dir(p))
		}
		*out = append(*out, targetFile{path: p, label: label, family: fam, size: info.Size()})
		count++
		return nil
	})
	if walkErr != nil {
		fmt.Fprintf(os.Stderr, "corpusbench: walk %s: %v\n", resolvedRoot, walkErr)
	}
}

func collectManifest(manifestPath string, maxBytes int64, limit int, out *[]targetFile) {
	raw, err := safefs.ReadFile(manifestPath, 32<<20)
	if err != nil {
		fmt.Fprintf(os.Stderr, "corpusbench: read manifest %s: %v\n", manifestPath, err)
		return
	}
	var doc struct {
		Samples []struct {
			Path   string `json:"path"`
			Label  string `json:"label"`
			Family string `json:"family"`
		} `json:"samples"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		fmt.Fprintf(os.Stderr, "corpusbench: parse manifest %s: %v\n", manifestPath, err)
		return
	}
	baseDir := filepath.Dir(manifestPath)
	n := 0
	for _, s := range doc.Samples {
		if limit > 0 && n >= limit {
			break
		}
		full := s.Path
		if !filepath.IsAbs(full) {
			full = filepath.Join(baseDir, "samples", full)
		}
		info, err := os.Stat(full)
		if err != nil || !info.Mode().IsRegular() || info.Size() == 0 || (maxBytes > 0 && info.Size() > maxBytes) {
			continue
		}
		lbl := "malicious"
		if strings.EqualFold(s.Label, "benign") {
			lbl = "benign"
		}
		*out = append(*out, targetFile{path: full, label: lbl, family: s.Family, size: info.Size()})
		n++
	}
}

func readHeader8(path string) []byte {
	f, err := os.Open(path)
	if err != nil { // audit:ok unreadable header falls back to extension-based format classification
		return nil
	}
	defer func() {
		if cerr := f.Close(); cerr != nil {
			return
		}
	}()
	var buf [8]byte
	k, rerr := f.Read(buf[:])
	if rerr != nil && k == 0 {
		return nil
	}
	return buf[:k]
}
