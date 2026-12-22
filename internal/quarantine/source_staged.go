//go:build (linux || darwin) && cgo

package quarantine

/*
#define _GNU_SOURCE
#include <fcntl.h>
#include <unistd.h>
#ifdef __linux__
#include <sys/syscall.h>
#endif
#include <sys/stat.h>
#include <limits.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>

#ifdef __APPLE__
#define CAU_DIRECTORY_FLAGS (O_RDONLY | O_DIRECTORY)
#define CAU_INSPECT_FLAGS (O_EVTONLY | O_NONBLOCK)
#else
#define CAU_DIRECTORY_FLAGS (O_PATH | O_DIRECTORY)
#define CAU_INSPECT_FLAGS O_PATH
#endif

static int cau_openat(int fd, const char *name, int flags) {
	return openat(fd, name, flags);
}

static int cau_rename_noreplace(int src, const char *name, int dst, const char *slot) {
#ifdef __APPLE__
	return renameatx_np(src, name, dst, slot, RENAME_EXCL);
#elif defined(SYS_renameat2)
	return syscall(SYS_renameat2, src, name, dst, slot, RENAME_NOREPLACE);
#else
	errno = ENOSYS;
	return -1;
#endif
}

static int cau_rename(int src, const char *name, int dst, const char *slot) {
	return renameat(src, name, dst, slot);
}

static int cau_openat_create(int fd, const char *name, int mode) {
	return openat(fd, name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, (mode_t)mode);
}

static int cau_is_symlink_at(int fd, const char *name) {
	struct stat st;
	if (fstatat(fd, name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
		return 0;
	}
	return S_ISLNK(st.st_mode) ? 1 : 0;
}
*/
import "C"

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"unsafe"

	"github.com/s-b-repo/cau/internal/safefs"
)

type quarantineSource struct {
	path   string
	parent *os.File
	file   *os.File
}

func openQuarantineSource(path string, _ bool) (*quarantineSource, error) {
	// The path has been resolved and checked against the protected path
	// policy. Refuse any symlink that appeared since that resolution.
	parent, err := os.OpenFile("/", C.CAU_DIRECTORY_FLAGS, 0)
	if err != nil {
		return nil, err
	}
	for component := range strings.SplitSeq(strings.Trim(filepath.Dir(path), "/"), "/") {
		if component == "" {
			continue
		}
		next, err := openRelative(parent, component, C.CAU_DIRECTORY_FLAGS)
		parent.Close()
		if err != nil {
			return nil, err
		}
		parent = next
	}
	file, err := openRelative(parent, filepath.Base(path), syscall.O_RDONLY|syscall.O_NONBLOCK)
	if err != nil {
		parent.Close()
		return nil, err
	}
	return &quarantineSource{path: path, parent: parent, file: file}, nil
}

func (s *quarantineSource) close() {
	s.file.Close()
	s.parent.Close()
}

func openRelative(dir *os.File, name string, flags int) (*os.File, error) {
	leaf := C.CString(name)
	defer C.free(unsafe.Pointer(leaf)) // audit:ok frees the allocation returned by C.CString
	fd, err := C.cau_openat(C.int(dir.Fd()), leaf, C.int(flags|syscall.O_NOFOLLOW|syscall.O_CLOEXEC))
	if fd < 0 {
		if errors.Is(err, syscall.ELOOP) {
			return nil, fmt.Errorf("%w: %s", safefs.ErrNotRegular, name)
		}
		return nil, err
	}
	return os.NewFile(uintptr(fd), name), nil
}

// The parent may be on another filesystem than the vault. Keep a private
// staging directory on that filesystem. Its descriptor stays valid even if
// someone moves or replaces the directory's name.
//
// Each removal creates a fresh, unpredictable directory and never adopts one
// that already exists: a fixed name could be planted in advance (as a file, a
// link, or a directory someone else owns) by anyone who can write to the
// parent, and every removal from that directory would then fail and leave the
// detected file in place.
func openStage(parent *os.File) (*os.File, string, error) {
	const attempts = 8
	for range attempts {
		suffix, err := randomHex(8)
		if err != nil {
			return nil, "", err
		}
		name := stageDirName() + "-" + suffix
		leaf := C.CString(name)
		rc, err := C.mkdirat(C.int(parent.Fd()), leaf, 0o700)
		C.free(unsafe.Pointer(leaf)) // audit:ok frees the allocation returned by C.CString
		if rc != 0 {
			if errors.Is(err, syscall.EEXIST) {
				continue
			}
			return nil, "", err
		}
		stage, err := openRelative(parent, name, C.CAU_DIRECTORY_FLAGS)
		if err != nil {
			return nil, "", err
		}
		info, err := stage.Stat()
		if err != nil {
			stage.Close()
			return nil, "", err
		}
		// Someone able to rename entries in the parent could swap the new
		// directory between mkdirat and openat; what was opened must still be
		// this process's own private directory.
		if !ownsPrivateDir(info) {
			stage.Close()
			return nil, "", fmt.Errorf("quarantine: %s must be private and owned by the vault process", name)
		}
		return stage, name, nil
	}
	return nil, "", fmt.Errorf("quarantine: no free staging directory name after %d attempts", attempts)
}

// removeStage deletes a staging directory once it is empty again. A directory
// still holding a preserved entry is left for recovery: rmdir refuses it.
func removeStage(parent *os.File, name string) {
	leaf := C.CString(name)
	defer C.free(unsafe.Pointer(leaf))                   // audit:ok frees the allocation returned by C.CString
	C.unlinkat(C.int(parent.Fd()), leaf, C.AT_REMOVEDIR) // audit:ok best-effort cleanup of an empty directory; a failure leaves an empty private directory
}

// stageDirName is the per-user prefix of staging directories. Earlier builds
// used it alone as a fixed name, and such a directory is still recognised.
func stageDirName() string { return ".cau-quarantine-" + strconv.Itoa(os.Geteuid()) }

func isStageName(base string) bool {
	prefix := stageDirName()
	return base == prefix || strings.HasPrefix(base, prefix+"-")
}

func ownsPrivateDir(info os.FileInfo) bool {
	return info.IsDir() && info.Mode().Perm() == 0o700 && info.Sys().(*syscall.Stat_t).Uid == uint32(os.Geteuid())
}

// IsStagingDir identifies only a staging directory accessible to this process's
// owner. A lookalike directory controlled by another user is still scanned.
func IsStagingDir(path string) bool {
	if !isStageName(filepath.Base(path)) {
		return false
	}
	info, err := os.Lstat(path)
	return err == nil && ownsPrivateDir(info)
}

// IsStagingFile reports whether path is a staged entry emitted by a file watch.
func IsStagingFile(path string) bool {
	if !strings.Contains(path, string(os.PathSeparator)+stageDirName()) {
		return false
	}
	for dir := filepath.Dir(path); ; dir = filepath.Dir(dir) {
		if IsStagingDir(dir) {
			return true
		}
		if filepath.Dir(dir) == dir {
			return false
		}
	}
}

func renameNoReplace(from *os.File, name string, to *os.File, slot string) error {
	src, dst := C.CString(name), C.CString(slot)
	defer C.free(unsafe.Pointer(src)) // audit:ok frees the allocation returned by C.CString
	defer C.free(unsafe.Pointer(dst)) // audit:ok frees the allocation returned by C.CString
	if rc, err := C.cau_rename_noreplace(C.int(from.Fd()), src, C.int(to.Fd()), dst); rc != 0 {
		return err
	}
	return nil
}

func (s *quarantineSource) remove(info os.FileInfo, size int64, digest [sha256.Size]byte) error {
	return s.removeWithRename(info, size, digest, renameNoReplace)
}

// A rename atomically takes custody of whatever currently owns the source
// name. Verify that object inside the private directory before unlinking it.
func (s *quarantineSource) removeWithRename(info os.FileInfo, size int64, digest [sha256.Size]byte, rename func(*os.File, string, *os.File, string) error) error {
	base := filepath.Base(s.path)
	current, err := s.file.Stat()
	if err != nil {
		return err
	}
	if !sameFile(current, info, size) || sourceChanged(current, info) {
		return fmt.Errorf("%w: %s changed after it was read", ErrPathChanged, s.path)
	}

	stage, stageName, err := openStage(s.parent)
	if err != nil {
		return fmt.Errorf("quarantine: open staging directory: %w", err)
	}
	defer stage.Close()
	// Runs after every outcome; a stage still holding a preserved entry
	// survives it, so recovery material is never deleted.
	defer removeStage(s.parent, stageName)
	slot, err := randomHex(16)
	if err != nil {
		return err
	}
	if err := rename(s.parent, base, stage, slot); err != nil {
		return fmt.Errorf("quarantine: stage source: %w", err)
	}
	if err = s.verifyStaged(stage, slot, info, size, digest); err == nil {
		err = unlinkStaged(stage, slot)
		if err == nil {
			return nil
		}
	}
	// Rollback never replaces an entry that appeared at the source name. If
	// rollback fails, the staged object stays intact for manual recovery.
	if restoreErr := renameNoReplace(stage, slot, s.parent, base); restoreErr != nil {
		dir := stagePath(stage)
		if dir == "" {
			dir = filepath.Join(filepath.Dir(s.path), stage.Name())
		}
		return errors.Join(err, fmt.Errorf("could not restore %s: %w (preserved at %s)", s.path, restoreErr, filepath.Join(dir, slot)))
	}
	return err
}

func (s *quarantineSource) verifyStaged(stage *os.File, slot string, info os.FileInfo, size int64, digest [sha256.Size]byte) error {
	staged, err := openRelative(stage, slot, C.CAU_INSPECT_FLAGS)
	if err != nil {
		return fmt.Errorf("%w: could not verify staged name for %s: %w", ErrPathChanged, s.path, err)
	}
	defer staged.Close()
	stat, err := staged.Stat()
	if err != nil {
		return err
	}
	if !sameFile(stat, info, size) {
		return fmt.Errorf("%w: %s was replaced before staging", ErrPathChanged, s.path)
	}
	return verifySourceBytes(s.file, s.path, size, digest)
}

func unlinkStaged(stage *os.File, slot string) error {
	leaf := C.CString(slot)
	defer C.free(unsafe.Pointer(leaf)) // audit:ok frees the allocation returned by C.CString
	if rc, err := C.unlinkat(C.int(stage.Fd()), leaf, 0); rc != 0 {
		return err
	}
	return nil
}

// resolveRestoreOSSymlinkPrefix resolves a single OS-level symlink prefix
// (such as /var/run -> /run on Linux or /tmp -> /private/tmp on macOS) so the
// subsequent component-by-component O_NOFOLLOW walk does not fail on stock OS
// layout links while still rejecting attacker-planted symlinks everywhere else.
func resolveRestoreOSSymlinkPrefix(cleanDir string) (string, error) {
	prefixes := []string{"/var/run", "/var", "/tmp", "/etc", "/bin", "/sbin", "/lib", "/lib64"}
	for _, pre := range prefixes {
		if cleanDir != pre && !strings.HasPrefix(cleanDir, pre+"/") {
			continue
		}
		fi, err := os.Lstat(pre)
		if err != nil || fi.Mode()&os.ModeSymlink == 0 {
			continue
		}
		resolved, err := filepath.EvalSymlinks(pre)
		if err != nil {
			return "", err
		}
		rest := strings.TrimPrefix(cleanDir, pre)
		joined := filepath.Clean(resolved + rest)
		if isProtectedQuarantinePathForOS(joined, runtime.GOOS) {
			return "", fmt.Errorf("restore destination resolves into protected system path %s", joined)
		}
		return joined, nil
	}
	return cleanDir, nil
}

// platformRestoreFile creates missing destination directories and publishes
// the restored file via directory descriptors opened with O_NOFOLLOW, closing
// the TOCTOU window between checkRestoreDestination and writing the file.
func platformRestoreFile(abs string, data []byte, mode os.FileMode, overwrite bool) (bool, error) {
	cleanDir, err := resolveRestoreOSSymlinkPrefix(filepath.Clean(filepath.Dir(abs)))
	if err != nil {
		return true, err
	}
	if isProtectedQuarantinePathForOS(cleanDir, runtime.GOOS) {
		return true, fmt.Errorf("restore destination resolves into protected system path %s", cleanDir)
	}
	parent, err := os.OpenFile("/", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return true, err
	}
	defer func() {
		if parent != nil {
			parent.Close()
		}
	}()
	for component := range strings.SplitSeq(strings.Trim(cleanDir, "/"), "/") {
		if component == "" || component == "." {
			continue
		}
		next, err := openRelative(parent, component, syscall.O_RDONLY|syscall.O_DIRECTORY)
		if errors.Is(err, syscall.ENOENT) {
			leaf := C.CString(component)
			rc, merr := C.mkdirat(C.int(parent.Fd()), leaf, 0o755)
			C.free(unsafe.Pointer(leaf)) // audit:ok frees the allocation returned by C.CString
			if rc != 0 && !errors.Is(merr, syscall.EEXIST) {
				return true, merr
			}
			next, err = openRelative(parent, component, syscall.O_RDONLY|syscall.O_DIRECTORY)
		}
		parent.Close()
		parent = nil
		if err != nil {
			return true, err
		}
		parent = next
	}

	base := filepath.Base(abs)
	baseC := C.CString(base)
	defer C.free(unsafe.Pointer(baseC)) // audit:ok frees the allocation returned by C.CString
	if C.cau_is_symlink_at(C.int(parent.Fd()), baseC) != 0 {
		return true, fmt.Errorf("restore destination %s is a symbolic link", abs)
	}

	suffix, err := randomHex(12)
	if err != nil {
		return true, err
	}
	tmpName := ".tmp-" + suffix
	tmpC := C.CString(tmpName)
	defer C.free(unsafe.Pointer(tmpC)) // audit:ok frees the allocation returned by C.CString
	fd, err := C.cau_openat_create(C.int(parent.Fd()), tmpC, C.int(mode.Perm()))
	if fd < 0 {
		return true, err
	}
	tmp := os.NewFile(uintptr(fd), tmpName)
	cleaned := false
	defer func() {
		if !cleaned {
			C.unlinkat(C.int(parent.Fd()), tmpC, 0) // audit:ok best-effort cleanup of unpublished temp file
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return true, err
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return true, err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return true, err
	}
	if err := tmp.Close(); err != nil {
		return true, err
	}
	if C.cau_is_symlink_at(C.int(parent.Fd()), baseC) != 0 {
		return true, fmt.Errorf("restore destination %s is a symbolic link", abs)
	}
	if overwrite {
		if rc, rerr := C.cau_rename(C.int(parent.Fd()), tmpC, C.int(parent.Fd()), baseC); rc != 0 {
			return true, rerr
		}
	} else {
		if err := renameNoReplace(parent, tmpName, parent, base); err != nil {
			if errors.Is(err, syscall.EEXIST) || errors.Is(err, os.ErrExist) {
				return true, ErrExists
			}
			return true, err
		}
	}
	cleaned = true
	_ = parent.Sync() // audit:ok best-effort directory fsync after rename; matches quarantine.go durability contract
	return true, nil
}
