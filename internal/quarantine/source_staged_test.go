//go:build (linux || darwin) && cgo

package quarantine

import (
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestStagedReplacementIsRestoredOrPreserved(t *testing.T) {
	for _, occupy := range []bool{false, true} {
		name := "restore"
		if occupy {
			name = "preserve"
		}
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := writeSample(t, dir, "source", []byte("scanned"), 0o600)
			source, info, data := readSourceForTest(t, path)

			var stagedPath string
			err := source.removeWithRename(info, int64(len(data)), sha256.Sum256(data),
				func(from *os.File, base string, to *os.File, slot string) error {
					if err := os.Rename(path, filepath.Join(dir, "first")); err != nil {
						t.Fatal(err)
					}
					writeSample(t, dir, base, []byte("replacement"), 0o600)
					if err := renameNoReplace(from, base, to, slot); err != nil {
						return err
					}
					if occupy {
						stagedPath = filepath.Join(stagePath(to), slot)
						writeSample(t, dir, base, []byte("new occupant"), 0o600)
					}
					return nil
				})
			if !errors.Is(err, ErrPathChanged) {
				t.Fatalf("error = %v, want ErrPathChanged", err)
			}
			want := "replacement"
			if occupy {
				want = "new occupant"
				if !errors.Is(err, syscall.EEXIST) {
					t.Fatalf("rollback did not report the occupied path: %v", err)
				}
				if staged, err := os.ReadFile(stagedPath); err != nil || string(staged) != "replacement" {
					t.Fatalf("staged replacement = %q, err = %v", staged, err)
				}
			}
			if got, err := os.ReadFile(path); err != nil || string(got) != want {
				t.Fatalf("source path = %q, err = %v, want %q", got, err, want)
			}
		})
	}
}

func TestResolveQuarantinePathChecksParentSymlinkTarget(t *testing.T) {
	if _, err := os.Stat("/etc/passwd"); err != nil {
		t.Skip("no /etc/passwd")
	}
	dir := t.TempDir()
	link := filepath.Join(dir, "parent")
	if err := os.Symlink("/etc", link); err != nil {
		t.Fatal(err)
	}
	if _, err := resolveQuarantinePath(filepath.Join(link, "passwd")); err == nil {
		t.Fatal("a symlinked parent bypassed protected-path validation")
	}
}

// Anyone who can write to a detected file's directory could plant the staging
// name in advance. Removal must neither adopt nor be blocked by the plant, and
// must leave no staging directory of its own behind.
func TestPlantedStagingNameDoesNotBlockRemoval(t *testing.T) {
	plants := map[string]func(t *testing.T, at string){
		"file":           func(t *testing.T, at string) { writeSample(t, filepath.Dir(at), filepath.Base(at), []byte("x"), 0o600) },
		"symlink":        func(t *testing.T, at string) { must(t, os.Symlink("/", at)) },
		"open directory": func(t *testing.T, at string) { must(t, os.Mkdir(at, 0o755)) },
		"dangling link":  func(t *testing.T, at string) { must(t, os.Symlink(filepath.Join(filepath.Dir(at), "nowhere"), at)) },
	}
	for name, plant := range plants {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := writeSample(t, dir, "evil", []byte("detected"), 0o600)
			planted := filepath.Join(dir, stageDirName())
			plant(t, planted)
			before, err := os.Lstat(planted)
			must(t, err)
			for _, suffix := range []string{"-0", "-00000000"} {
				must(t, os.Mkdir(planted+suffix, 0o755))
			}

			source, info, data := readSourceForTest(t, path)
			if err := source.remove(info, int64(len(data)), sha256.Sum256(data)); err != nil {
				t.Fatalf("planted %s blocked removal: %v", name, err)
			}
			if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("detected file still present: %v", err)
			}
			after, err := os.Lstat(planted)
			if err != nil || after.Mode() != before.Mode() {
				t.Fatalf("plant was disturbed: %v %v", after, err)
			}
			entries, err := os.ReadDir(dir)
			must(t, err)
			if len(entries) != 3 {
				var names []string
				for _, e := range entries {
					names = append(names, e.Name())
				}
				t.Fatalf("staging directory left behind: %v", names)
			}
		})
	}
}

func TestIsStagingDirRequiresOwnPrivateDirectory(t *testing.T) {
	dir := t.TempDir()
	parent, err := os.Open(dir)
	must(t, err)
	defer parent.Close()
	stage, name, err := openStage(parent)
	must(t, err)
	defer stage.Close()
	if !IsStagingDir(filepath.Join(dir, name)) {
		t.Fatalf("own staging directory %s not recognised", name)
	}
	if !IsStagingFile(filepath.Join(dir, name, "slot")) {
		t.Fatal("entry inside own staging directory not recognised")
	}
	lookalike := filepath.Join(dir, stageDirName()+"-lookalike")
	must(t, os.Mkdir(lookalike, 0o755))
	if IsStagingDir(lookalike) || IsStagingFile(filepath.Join(lookalike, "x")) {
		t.Fatal("a directory that is not private was treated as staging, so its files would go unscanned")
	}
	removeStage(parent, name)
	if _, err := os.Lstat(filepath.Join(dir, name)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("empty staging directory not removed: %v", err)
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
