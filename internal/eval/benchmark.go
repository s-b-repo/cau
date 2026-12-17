package eval

import (
	"fmt"
	"math"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// BenchmarkSample is one evaluated file observation from an enterprise benign
// or wild malware benchmark run.
type BenchmarkSample struct {
	Path      string        `json:"path"`
	Label     string        `json:"label"` // "benign" or "malicious"
	Family    string        `json:"family,omitempty"`
	Format    string        `json:"format"`
	SizeBytes int64         `json:"size_bytes"`
	Verdict   string        `json:"verdict"` // "clean", "suspicious", "malicious"
	Score     int           `json:"score"`
	Detectors []string      `json:"detectors,omitempty"`
	Duration  time.Duration `json:"duration_ns"`
}

// BenchFamilyStat summarizes recall for one malware family.
type BenchFamilyStat struct {
	Total      int     `json:"total"`
	Detected   int     `json:"detected"`
	Malicious  int     `json:"malicious"`
	Suspicious int     `json:"suspicious"`
	Missed     int     `json:"missed"`
	Recall     float64 `json:"recall"`
}

// BenchFormatStat summarizes detection and FP counts by file format class.
type BenchFormatStat struct {
	Total     int `json:"total"`
	Malicious int `json:"malicious"`
	Benign    int `json:"benign"`
	TP        int `json:"tp"`
	FP        int `json:"fp"`
}

// BenchNearMiss records a benign file that scanned clean but approached the
// suspicious score threshold, surfacing creeping FP risk before rules trip.
type BenchNearMiss struct {
	Path      string   `json:"path"`
	Score     int      `json:"score"`
	Detectors []string `json:"detectors,omitempty"`
}

// BenchmarkReport aggregates throughput, latency, memory, confusion matrix,
// per-family recall, and detector FP attribution for large corpus benchmarks.
type BenchmarkReport struct {
	Mode          string    `json:"mode"`
	HashBlind     bool      `json:"hash_blind"`
	EngineVersion string    `json:"engine_version,omitempty"`
	Timestamp     time.Time `json:"timestamp"`

	FilesScanned   int     `json:"files_scanned"`
	TotalBytes     int64   `json:"total_bytes"`
	ElapsedSeconds float64 `json:"elapsed_seconds"`
	FilesPerSecond float64 `json:"files_per_second"`
	MBPerSecond    float64 `json:"mb_per_second"`
	P50Micros      float64 `json:"p50_us"`
	P95Micros      float64 `json:"p95_us"`
	P99Micros      float64 `json:"p99_us"`
	PeakRSSMiB     float64 `json:"peak_rss_mib"`

	TP           int     `json:"tp"`
	FP           int     `json:"fp"`
	TN           int     `json:"tn"`
	FN           int     `json:"fn"`
	MaliciousFP  int     `json:"malicious_fp"`
	SuspiciousFP int     `json:"suspicious_fp"`
	Recall       float64 `json:"recall"`
	Precision    float64 `json:"precision"`
	F1           float64 `json:"f1"`
	FPR          float64 `json:"fpr"`
	MaliciousFPR float64 `json:"malicious_fpr"`

	NearMissCount         int                        `json:"near_miss_count"`
	NearMisses            []BenchNearMiss            `json:"near_misses,omitempty"`
	FalsePositives        []BenchmarkSample          `json:"false_positives,omitempty"`
	DetectorFPAttribution map[string]int             `json:"detector_fp_attribution,omitempty"`
	ByFamily              map[string]BenchFamilyStat `json:"by_family,omitempty"`
	ByFormat              map[string]BenchFormatStat `json:"by_format,omitempty"`
}

// BenchmarkBudget defines pass/fail regression limits for continuous CI gates.
type BenchmarkBudget struct {
	MaxMaliciousFPR   float64
	MaxSuspiciousFPR  float64
	MinRecall         float64
	MaxThroughputDrop float64 // fractional drop vs baseline, e.g. 0.25 = 25%
}

// ClassifyFormat groups a file by its magic header or extension for stratified reporting.
func ClassifyFormat(path string, header []byte) string {
	if len(header) >= 4 {
		switch {
		case header[0] == 0x7f && header[1] == 'E' && header[2] == 'L' && header[3] == 'F':
			return "elf"
		case header[0] == 'M' && header[1] == 'Z':
			return "pe"
		case (header[0] == 0xcf && header[1] == 0xfa && header[2] == 0xed && header[3] == 0xfe) ||
			(header[0] == 0xfe && header[1] == 0xed && header[2] == 0xfa && header[3] == 0xcf) ||
			(header[0] == 0xca && header[1] == 0xfe && header[2] == 0xba && header[3] == 0xbe):
			return "macho"
		case header[0] == '%' && header[1] == 'P' && header[2] == 'D' && header[3] == 'F':
			return "document"
		case header[0] == 0xd0 && header[1] == 0xcf && header[2] == 0x11 && header[3] == 0xe0:
			return "document"
		case (header[0] == 'P' && header[1] == 'K' && header[2] == 0x03 && header[3] == 0x04) ||
			(header[0] == 0x1f && header[1] == 0x8b) ||
			(header[0] == 0xfd && header[1] == '7' && header[2] == 'z' && header[3] == 'X'):
			return "archive"
		case header[0] == '#' && header[1] == '!':
			return "script"
		}
	}
	ext := strings.ToLower(filepath.Ext(path))
	switch ext {
	case ".sh", ".bash", ".zsh", ".py", ".pl", ".rb", ".js", ".ts", ".ps1", ".vbs", ".bat", ".php":
		return "script"
	case ".zip", ".tar", ".gz", ".xz", ".zst", ".bz2", ".deb", ".rpm", ".apk", ".iso", ".jar":
		return "archive"
	case ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".rtf", ".lnk", ".chm":
		return "document"
	case ".so", ".o":
		return "elf"
	case ".exe", ".dll", ".sys":
		return "pe"
	default:
		return "other"
	}
}

// ComputeBenchmark aggregates sample observations into a BenchmarkReport.
func ComputeBenchmark(mode string, hashBlind bool, version string, elapsed time.Duration, peakRSSMiB float64, samples []BenchmarkSample) BenchmarkReport {
	rep := BenchmarkReport{
		Mode:                  mode,
		HashBlind:             hashBlind,
		EngineVersion:         version,
		Timestamp:             time.Now().UTC(),
		FilesScanned:          len(samples),
		ElapsedSeconds:        elapsed.Seconds(),
		PeakRSSMiB:            round2(peakRSSMiB),
		DetectorFPAttribution: map[string]int{},
		ByFamily:              map[string]BenchFamilyStat{},
		ByFormat:              map[string]BenchFormatStat{},
	}
	durs := make([]float64, 0, len(samples))
	for _, s := range samples {
		rep.TotalBytes += s.SizeBytes
		durs = append(durs, float64(s.Duration.Microseconds()))
		fmtKey := s.Format
		if fmtKey == "" {
			fmtKey = "other"
		}
		fs := rep.ByFormat[fmtKey]
		fs.Total++

		detected := s.Verdict == "malicious" || s.Verdict == "suspicious"
		if s.Label == "malicious" {
			fs.Malicious++
			fam := s.Family
			if fam == "" {
				fam = "unknown"
			}
			st := rep.ByFamily[fam]
			st.Total++
			if detected {
				rep.TP++
				fs.TP++
				st.Detected++
				if s.Verdict == "malicious" {
					st.Malicious++
				} else {
					st.Suspicious++
				}
			} else {
				rep.FN++
				st.Missed++
			}
			rep.ByFamily[fam] = st
		} else {
			fs.Benign++
			if detected {
				rep.FP++
				fs.FP++
				if s.Verdict == "malicious" {
					rep.MaliciousFP++
				} else {
					rep.SuspiciousFP++
				}
				if len(rep.FalsePositives) < 50 {
					rep.FalsePositives = append(rep.FalsePositives, s)
				}
				for _, det := range s.Detectors {
					rep.DetectorFPAttribution[det]++
				}
			} else {
				rep.TN++
				if s.Score >= 3 {
					rep.NearMissCount++
					if len(rep.NearMisses) < 25 {
						rep.NearMisses = append(rep.NearMisses, BenchNearMiss{
							Path: s.Path, Score: s.Score, Detectors: s.Detectors,
						})
					}
				}
			}
		}
		rep.ByFormat[fmtKey] = fs
	}

	if rep.ElapsedSeconds > 0 {
		rep.FilesPerSecond = round2(float64(rep.FilesScanned) / rep.ElapsedSeconds)
		rep.MBPerSecond = round2((float64(rep.TotalBytes) / (1024 * 1024)) / rep.ElapsedSeconds)
	}
	if len(durs) > 0 {
		sort.Float64s(durs)
		rep.P50Micros = round2(benchPercentile(durs, 0.50))
		rep.P95Micros = round2(benchPercentile(durs, 0.95))
		rep.P99Micros = round2(benchPercentile(durs, 0.99))
	}
	if rep.TP+rep.FN > 0 {
		rep.Recall = float64(rep.TP) / float64(rep.TP+rep.FN)
	}
	if rep.TP+rep.FP > 0 {
		rep.Precision = float64(rep.TP) / float64(rep.TP+rep.FP)
	}
	if rep.Precision+rep.Recall > 0 {
		rep.F1 = 2 * rep.Precision * rep.Recall / (rep.Precision + rep.Recall)
	}
	benignTotal := rep.FP + rep.TN
	if benignTotal > 0 {
		rep.FPR = float64(rep.FP) / float64(benignTotal)
		rep.MaliciousFPR = float64(rep.MaliciousFP) / float64(benignTotal)
	}
	for fam, st := range rep.ByFamily {
		if st.Total > 0 {
			st.Recall = float64(st.Detected) / float64(st.Total)
		}
		rep.ByFamily[fam] = st
	}
	return rep
}

// CheckBenchmarkBudget evaluates pass/fail quality and regression criteria.
func CheckBenchmarkBudget(rep BenchmarkReport, b BenchmarkBudget, baseline *BenchmarkReport) []string {
	var errs []string
	if rep.FP+rep.TN > 0 {
		if rep.MaliciousFPR > b.MaxMaliciousFPR {
			errs = append(errs, fmt.Sprintf("malicious FPR %.4f%% exceeds budget %.4f%% (%d malicious FP(s))",
				rep.MaliciousFPR*100, b.MaxMaliciousFPR*100, rep.MaliciousFP))
		}
		if b.MaxSuspiciousFPR > 0 && rep.FPR > b.MaxSuspiciousFPR {
			errs = append(errs, fmt.Sprintf("total FPR %.4f%% exceeds budget %.4f%% (%d FP(s))",
				rep.FPR*100, b.MaxSuspiciousFPR*100, rep.FP))
		}
	}
	if rep.TP+rep.FN > 0 && b.MinRecall > 0 && rep.Recall < b.MinRecall {
		errs = append(errs, fmt.Sprintf("recall %.2f%% below budget %.2f%% (%d/%d detected)",
			rep.Recall*100, b.MinRecall*100, rep.TP, rep.TP+rep.FN))
	}
	if baseline != nil {
		if b.MaxThroughputDrop > 0 && baseline.MBPerSecond > 0 && rep.MBPerSecond > 0 {
			drop := (baseline.MBPerSecond - rep.MBPerSecond) / baseline.MBPerSecond
			if drop > b.MaxThroughputDrop {
				errs = append(errs, fmt.Sprintf("throughput regressed by %.1f%% (%.2f -> %.2f MB/s; limit %.1f%%)",
					drop*100, baseline.MBPerSecond, rep.MBPerSecond, b.MaxThroughputDrop*100))
			}
		}
		if baseline.TP+baseline.FN > 0 && rep.TP+rep.FN > 0 && rep.Recall+0.005 < baseline.Recall {
			errs = append(errs, fmt.Sprintf("recall regressed vs baseline (%.2f%% -> %.2f%%)",
				baseline.Recall*100, rep.Recall*100))
		}
	}
	return errs
}

// RenderBenchmarkMarkdown formats a concise Markdown summary suitable for
// GitHub Actions step summaries and CI artifacts.
func RenderBenchmarkMarkdown(rep BenchmarkReport, failures []string) string {
	var b strings.Builder
	title := "CAU Corpus Benchmark (" + rep.Mode + ")"
	if rep.HashBlind {
		title += " [hash-blind]"
	}
	fmt.Fprintf(&b, "## %s\n\n", title)
	fmt.Fprintf(&b, "| Metric | Value |\n|---|---|\n")
	fmt.Fprintf(&b, "| Files scanned | %d (%.2f MiB) |\n", rep.FilesScanned, float64(rep.TotalBytes)/(1024*1024))
	fmt.Fprintf(&b, "| Throughput | %.2f files/s · %.2f MB/s |\n", rep.FilesPerSecond, rep.MBPerSecond)
	fmt.Fprintf(&b, "| Latency (p50 / p95 / p99) | %.0f µs / %.0f µs / %.0f µs |\n", rep.P50Micros, rep.P95Micros, rep.P99Micros)
	fmt.Fprintf(&b, "| Peak RSS | %.2f MiB |\n", rep.PeakRSSMiB)
	if rep.FP+rep.TN > 0 {
		fmt.Fprintf(&b, "| Benign FPR (total / malicious) | %.4f%% (%d) / %.4f%% (%d) |\n",
			rep.FPR*100, rep.FP, rep.MaliciousFPR*100, rep.MaliciousFP)
		fmt.Fprintf(&b, "| Near-misses (clean, score >= 3) | %d |\n", rep.NearMissCount)
	}
	if rep.TP+rep.FN > 0 {
		fmt.Fprintf(&b, "| Malware Recall | %.2f%% (%d / %d) |\n", rep.Recall*100, rep.TP, rep.TP+rep.FN)
		fmt.Fprintf(&b, "| Precision / F1 | %.2f%% / %.2f%% |\n", rep.Precision*100, rep.F1*100)
	}
	b.WriteByte('\n')

	if len(rep.ByFamily) > 0 {
		fams := make([]string, 0, len(rep.ByFamily))
		for f := range rep.ByFamily {
			fams = append(fams, f)
		}
		sort.Strings(fams)
		b.WriteString("### Per-Family Recall\n\n| Family | Detected | Missed | Recall |\n|---|---:|---:|---:|\n")
		for _, f := range fams {
			st := rep.ByFamily[f]
			fmt.Fprintf(&b, "| %s | %d | %d | %.1f%% |\n", f, st.Detected, st.Missed, st.Recall*100)
		}
		b.WriteByte('\n')
	}

	if len(rep.DetectorFPAttribution) > 0 {
		dets := make([]string, 0, len(rep.DetectorFPAttribution))
		for d := range rep.DetectorFPAttribution {
			dets = append(dets, d)
		}
		sort.Strings(dets)
		b.WriteString("### False-Positive Detector Attribution\n\n| Detector / Rule | FP Count |\n|---|---:|\n")
		for _, d := range dets {
			fmt.Fprintf(&b, "| `%s` | %d |\n", d, rep.DetectorFPAttribution[d])
		}
		b.WriteByte('\n')
	}

	if len(failures) == 0 {
		b.WriteString("**Gate status:** PASS\n")
	} else {
		b.WriteString("**Gate status:** FAIL\n")
		for _, f := range failures {
			fmt.Fprintf(&b, "- %s\n", f)
		}
	}
	return b.String()
}

func benchPercentile(sorted []float64, p float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	idx := int(math.Ceil(p*float64(len(sorted)))) - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= len(sorted) {
		idx = len(sorted) - 1
	}
	return sorted[idx]
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}
