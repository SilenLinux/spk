package main

import (
	"archive/tar"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
)

const (
	stateDir = "var/lib/spk"
	txDir    = stateDir + "/transaction"
	dbPath   = stateDir + "/installed.json"
)

type installedPackage struct {
	Metadata metadata
	Branch   string `json:",omitempty"`
	SHA256   string `json:",omitempty"`
	Files    map[string]installedFile
}

type installedFile struct {
	Mode uint32
	Hash string
}

type database struct {
	Generation uint64
	Packages   map[string]installedPackage
}

type transaction struct {
	Generation uint64
	Install    bool
	Files      []string
	Dirs       []string
	Replaced   map[int]bool `json:",omitempty"`
	Keep       map[int]bool `json:",omitempty"`

	splitLegacyAudio bool
	trusted          map[string]error
}

func trustedDir(root *os.Root, name string) error {
	return trustedDirOwned(root, name, uint32(os.Geteuid()))
}

func trustedDirOwned(root *os.Root, name string, owner uint32) error {
	info, err := root.Lstat(name)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode().Perm()&0022 != 0 || info.Sys().(*syscall.Stat_t).Uid != owner {
		return fmt.Errorf("%q must be a directory owned by UID %d without group or public write access", name, owner)
	}
	return nil
}

func openTarget(name string) (*os.Root, error) {
	if !filepath.IsAbs(name) || filepath.Clean(name) != name || name == "/" {
		return nil, errors.New("--root needs an absolute, canonical path to an isolated Silen root")
	}
	canonical, err := filepath.EvalSymlinks(name)
	if err != nil {
		return nil, err
	}
	if canonical != name {
		return nil, errors.New("--root must not traverse symlinks")
	}
	mounts, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return nil, err
	}
	for line := range strings.SplitSeq(string(mounts), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 6 {
			continue
		}
		mount, err := strconv.Unquote("\"" + fields[4] + "\"")
		if err != nil {
			return nil, fmt.Errorf("invalid mount table entry: %w", err)
		}
		if mount == name || strings.HasPrefix(mount, name+"/") {
			return nil, errors.New("SPK currently requires a disposable root directory without mount points")
		}
	}
	return openMarkedRoot(name, uint32(os.Geteuid()))
}

func openMarkedRoot(name string, owner uint32) (*os.Root, error) {
	root, err := os.OpenRoot(name)
	if err != nil {
		return nil, err
	}
	dirs := []string{".", "etc", "etc/spk", "var", "var/lib"}
	for _, dir := range dirs {
		if err := trustedDirOwned(root, dir, owner); err != nil {
			root.Close()
			return nil, err
		}
	}
	marker, err := root.Lstat("etc/spk/root")
	if err != nil || !marker.Mode().IsRegular() || marker.Size() != 19 ||
		marker.Mode().Perm()&0022 != 0 || marker.Sys().(*syscall.Stat_t).Uid != owner {
		root.Close()
		return nil, errors.New("missing or unsafe etc/spk/root marker")
	}
	data, err := root.ReadFile("etc/spk/root")
	if err != nil || string(data) != "silen-independent1\n" {
		root.Close()
		return nil, errors.New("invalid Silen root marker")
	}
	return root, nil
}

func independentRelease(root *os.Root, owner uint32) error {
	for _, dir := range []string{"usr", "usr/lib"} {
		if err := trustedDirOwned(root, dir, owner); err != nil {
			return err
		}
	}
	info, err := root.Lstat("usr/lib/os-release")
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 ||
		info.Sys().(*syscall.Stat_t).Uid != owner {
		return errors.New("unsafe usr/lib/os-release")
	}
	f, err := root.OpenFile("usr/lib/os-release", os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	raw, err := readLimited(f, maxMetadata)
	if err != nil {
		return err
	}
	silen := false
	for line := range strings.SplitSeq(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "ID_LIKE=") {
			return errors.New("usr/lib/os-release has an ID_LIKE entry")
		}
		if value, ok := strings.CutPrefix(line, "ID="); ok {
			if silen || (value != "silen" && value != "\"silen\"") {
				return errors.New("usr/lib/os-release has an invalid ID")
			}
			silen = true
		}
	}
	if !silen {
		return errors.New("usr/lib/os-release does not identify Silen")
	}
	return nil
}

func openNativeTarget() (*os.Root, error) {
	if os.Geteuid() != 0 {
		return nil, errors.New("live package changes and installed state require root on independent Silen")
	}
	return openIndependentRoot()
}

func openIndependentRoot() (*os.Root, error) {
	root, err := openMarkedRoot("/", 0)
	if err != nil {
		return nil, fmt.Errorf("live root is not configured for SPK: %w", err)
	}
	if err := independentRelease(root, 0); err != nil {
		root.Close()
		return nil, fmt.Errorf("live root must be independent Silen: %w", err)
	}
	return root, nil
}

func readState(root *os.Root, name string, value any) error {
	info, err := root.Lstat(name)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 ||
		info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return fmt.Errorf("unsafe state file %q", name)
	}
	f, err := root.Open(name)
	if err != nil {
		return err
	}
	defer f.Close()
	data, err := readLimited(f, 64<<20)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, value)
}

func writeState(root *os.Root, name string, value any) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	if len(raw) > 64<<20 {
		return errors.New("SPK state exceeds size limit")
	}
	f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, writeErr := f.Write(raw)
	return errors.Join(writeErr, f.Sync(), f.Close())
}

func syncDir(root *os.Root, name string) error {
	dir, err := root.Open(name)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

// syncFilesystem flushes all dirty data and metadata on the target filesystem
// with a single journal commit. Per-file fsync on packages with thousands of
// files otherwise serializes every file on the ext4 journal.
func syncFilesystem(root *os.Root) error {
	dir, err := root.Open(stateDir)
	if err != nil {
		return err
	}
	defer dir.Close()
	// SYS_SYNCFS is 306 on Linux amd64; the Go syscall package omits the name.
	const sysSyncfs = 306
	_, _, errno := syscall.Syscall(sysSyncfs, dir.Fd(), 0, 0)
	if errno != 0 {
		return errno
	}
	return nil
}

func syncUnsupported(err error) bool {
	return err == syscall.ENOSYS || err == syscall.EINVAL
}

// syncStaged makes every staged transaction entry durable before the commit
// journal is written. It prefers one syncfs call and falls back to a bounded
// parallel fdatasync pass on filesystems without syncfs.
func syncStaged(root *os.Root, tx *transaction, progress *progressCount) error {
	if err := syncFilesystem(root); err == nil {
		if progress != nil {
			progress.read.Store(progress.total.Load())
		}
		return nil
	} else if !syncUnsupported(err) {
		return err
	}
	sem := make(chan struct{}, min(runtime.GOMAXPROCS(0), 8))
	var wg sync.WaitGroup
	var mu sync.Mutex
	var firstErr error
	record := func(err error) {
		if err == nil {
			return
		}
		mu.Lock()
		if firstErr == nil {
			firstErr = err
		}
		mu.Unlock()
	}
	for i := range tx.Files {
		if tx.Keep[i] {
			continue
		}
		entry := txEntry(i)
		info, err := root.Lstat(entry)
		if errors.Is(err, os.ErrNotExist) {
			if progress != nil {
				progress.read.Add(1)
			}
			continue
		}
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			if progress != nil {
				progress.read.Add(1)
			}
			continue
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(name string) {
			defer wg.Done()
			defer func() { <-sem }()
			f, err := root.OpenFile(name, syscall.O_NOFOLLOW|os.O_RDONLY|syscall.O_NONBLOCK, 0)
			if err != nil {
				record(err)
				return
			}
			record(errors.Join(f.Sync(), f.Close()))
			if progress != nil {
				progress.read.Add(1)
			}
		}(entry)
	}
	wg.Wait()
	return firstErr
}

// syncTransaction flushes directory and file metadata after the commit moves
// entries into place. syncfs batches the work; the fallback syncs each unique
// parent directory once.
func syncTransaction(root *os.Root, dirs map[string]bool) error {
	if err := syncFilesystem(root); err == nil {
		return nil
	} else if !syncUnsupported(err) {
		return err
	}
	for dir := range dirs {
		if err := syncDir(root, dir); err != nil {
			return err
		}
	}
	return nil
}

func ownedPath(name string) bool {
	return validPath(name) && (strings.HasPrefix(name, "usr/") || strings.HasPrefix(name, "etc/") ||
		strings.HasPrefix(name, "boot/")) && name != "etc/spk" && !strings.HasPrefix(name, "etc/spk/")
}

func targetCommand(ctx context.Context, target, command string, args []string, ui *terminal, overrides ...string) error {
	var argument string
	if len(args) > 0 {
		argument = args[0]
	}
	if command == "get" && (len(args) != 1 || !strings.Contains(argument, "/")) {
		for _, name := range args {
			if !packageName.MatchString(name) {
				return fmt.Errorf("invalid repository package name %q", name)
			}
		}
	}
	if command != "ls" {
		ui.start()
		defer ui.finish()
		ui.step("Opening transaction", "", nil)
	}
	var root *os.Root
	var err error
	native := target == ""
	if native {
		root, err = openNativeTarget()
	} else {
		root, err = openTarget(target)
	}
	if err != nil {
		return err
	}
	defer root.Close()
	if err := root.Mkdir(stateDir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	if err := trustedDir(root, stateDir); err != nil {
		return err
	}
	lock, err := root.OpenFile(stateDir+"/lock", syscall.O_NOFOLLOW|os.O_RDWR|os.O_CREATE, 0600)
	if err != nil {
		return err
	}
	defer lock.Close()
	info, err := lock.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 ||
		info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return errors.New("unsafe SPK lock file")
	}
	if err := lockExclusive(ctx, lock); err != nil {
		return err
	}

	db := database{Packages: map[string]installedPackage{}}
	if err := readState(root, dbPath, &db); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if db.Packages == nil {
		return errors.New("invalid installed package database")
	}
	if err := recoverTransaction(root, db.Generation); err != nil {
		return fmt.Errorf("transaction recovery: %w", err)
	}
	if command == "ls" {
		var names []string
		for name := range db.Packages {
			names = append(names, name)
		}
		slices.Sort(names)
		for _, name := range names {
			m := db.Packages[name].Metadata
			if _, err := fmt.Fprintf(ui.out, "%s %s-%d\n", ui.paint("94", m.Name), m.Version, m.Release); err != nil {
				return err
			}
		}
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := root.Mkdir(txDir, 0700); err != nil {
		return err
	}
	tx := transaction{Generation: db.Generation + 1, Install: command == "get" || command == "update"}
	var operationErr error
	var installed int
	var size int64
	if tx.Install {
		if strings.Contains(argument, "/") {
			progress := &progressCount{files: true}
			ui.step("Validating package contents", filepath.Base(argument), progress)
			var m metadata
			m, operationErr = planInstall(ctx, root, &db, &tx, argument, nil, "", progress)
			if operationErr == nil {
				ui.packageLine(m, false)
				installed, size = 1, m.InstalledSize
			}
		} else {
			installed, size, operationErr = installFromRepository(ctx, root, &db, &tx, args, native, ui, overrides...)
		}
	} else {
		ui.step("Checking removal", argument, nil)
		operationErr = planRemove(ctx, root, &db, &tx, argument)
	}
	if operationErr == nil {
		operationErr = ctx.Err()
	}
	committing := operationErr == nil && (command != "update" || installed > 0)
	if committing && tx.Install {
		staging := &progressCount{files: true}
		staging.total.Store(int64(len(tx.Files) - len(tx.Keep)))
		ui.step("Staging files", "", staging)
		operationErr = syncStaged(root, &tx, staging)
	}
	if operationErr == nil && committing {
		progress := &progressCount{files: true}
		progress.total.Store(int64(len(tx.Files) - len(tx.Keep)))
		if tx.Install {
			ui.line("Installed size  " + byteSize(size))
			ui.step("Committing transaction", "", progress)
		} else {
			ui.step("Removing files", argument, progress)
		}
		operationErr = commitTransaction(root, &db, tx, progress)
	}
	var saved database
	err = readState(root, dbPath, &saved)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return errors.Join(operationErr, err)
	}
	if operationErr == nil {
		ui.step("Installation complete", "", nil)
	}
	if err := errors.Join(operationErr, recoverTransaction(root, saved.Generation)); err != nil {
		return err
	}
	ui.clear()
	switch {
	case command == "update" && installed == 0:
		ui.completion("No upgrades available.")
	case tx.Install && installed == 1:
		ui.completion("Installation complete: 1 package (" + byteSize(size) + ")")
	case tx.Install:
		ui.completion(fmt.Sprintf("Installation complete: %d packages (%s)", installed, byteSize(size)))
	default:
		ui.completion("Removed " + argument)
	}
	return nil
}

var copyBuffers = sync.Pool{New: func() any {
	buf := make([]byte, 1<<20)
	return &buf
}}

func planInstall(ctx context.Context, root *os.Root, db *database, tx *transaction, archive string, expected *record, branch string, progress *progressCount) (metadata, error) {
	if !strings.HasSuffix(archive, ".spk") {
		return metadata{}, errors.New("expected a local .spk package")
	}
	input, err := os.OpenFile(archive, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return metadata{}, err
	}
	defer input.Close()
	inputInfo, err := input.Stat()
	if err != nil {
		return metadata{}, err
	}
	if !inputInfo.Mode().IsRegular() {
		return metadata{}, errors.New("local package must be a regular file")
	}
	start := len(tx.Files)
	if tx.trusted == nil {
		tx.trusted = map[string]error{}
	}
	members := map[string]installedFile{}
	dirs := map[string]bool{}
	hash := sha256.New()
	m, err := scanPackage(io.TeeReader(contextReader{ctx, input}, hash), func(h *tar.Header, name string, content io.Reader) (string, error) {
		if name == "usr" || name == "etc" || name == "boot" {
			if h.Typeflag != tar.TypeDir {
				return "", fmt.Errorf("top-level path %q must be a directory", name)
			}
		} else if !ownedPath(name) {
			return "", fmt.Errorf("package path %q is reserved or outside usr, etc and boot", name)
		}
		for dir := path.Dir(name); dir != "."; dir = path.Dir(dir) {
			dirs[dir] = true
		}
		if h.Typeflag == tar.TypeDir {
			if h.Mode != 0755 {
				return "", fmt.Errorf("package directory %q must have mode 0755", name)
			}
			dirs[name] = true
			return "", nil
		}
		staged := txEntry(len(tx.Files))
		var file installedFile
		var digest string
		if h.Typeflag == tar.TypeSymlink {
			if err := root.Symlink(h.Linkname, staged); err != nil {
				return "", err
			}
			digest = fmt.Sprintf("%x", sha256.Sum256([]byte(h.Linkname)))
			file = installedFile{Mode: uint32(os.ModeSymlink), Hash: digest}
		} else {
			f, err := root.OpenFile(staged, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
			if err != nil {
				return "", err
			}
			fileHash := sha256.New()
			buf := copyBuffers.Get().(*[]byte)
			_, copyErr := io.CopyBuffer(io.MultiWriter(f, fileHash), content, *buf)
			copyBuffers.Put(buf)
			if err := errors.Join(copyErr, f.Chmod(os.FileMode(h.Mode)), f.Close()); err != nil {
				return "", err
			}
			digest = fmt.Sprintf("%x", fileHash.Sum(nil))
			file = installedFile{Mode: uint32(h.Mode), Hash: digest}
		}
		members[name] = file
		tx.Files = append(tx.Files, name)
		if progress != nil {
			progress.total.Add(1)
			progress.read.Add(1)
		}
		return digest, nil
	})
	if err != nil {
		return metadata{}, err
	}
	if expected == nil {
		if filepath.Base(archive) != m.filename() {
			return metadata{}, fmt.Errorf("package filename must be %q", m.filename())
		}
	} else if m.Name != expected.Name || m.Version != expected.Version || m.Release != expected.Release ||
		m.Architecture != expected.Architecture || !slices.Equal(m.Depends, expected.Depends) ||
		fmt.Sprintf("%x", hash.Sum(nil)) != expected.SHA256 {
		return metadata{}, fmt.Errorf("package %q does not match the signed index", expected.Name)
	}
	old, upgrading := db.Packages[m.Name]
	if upgrading && (expected == nil || comparePackage(m, old.Metadata) <= 0) {
		return metadata{}, fmt.Errorf("%s is already installed", m.Name)
	}
	if tx.splitLegacyAudio && m.Name == legacyAudio && len(members) != 0 {
		return metadata{}, errors.New("the split audio metapackage must have an empty payload")
	}
	for _, dep := range m.Depends {
		if _, exists := db.Packages[dep]; !exists {
			return metadata{}, fmt.Errorf("missing dependency %q (install it from the repository first)", dep)
		}
	}
	for _, dir := range tx.Dirs {
		if _, conflict := members[dir]; conflict {
			return metadata{}, fmt.Errorf("%q conflicts with a planned directory", dir)
		}
	}
	var parents []string
	for dir := range dirs {
		parents = append(parents, dir)
	}
	slices.Sort(parents)
	missing := map[string]bool{}
	for _, dir := range parents {
		if missing[path.Dir(dir)] {
			missing[dir] = true
		} else if err := trustedDir(root, dir); errors.Is(err, os.ErrNotExist) {
			missing[dir] = true
		} else if err != nil {
			return metadata{}, err
		}
		if missing[dir] && !slices.Contains(tx.Dirs, dir) {
			tx.Dirs = append(tx.Dirs, dir)
		}
	}
	slices.Sort(tx.Dirs)
	legacy := db.Packages[legacyAudio]
	transfer := tx.splitLegacyAudio && expected != nil && legacyAudioReceiver(m.Name)
	legacySPK := m.Name == "spk"
	for other, p := range db.Packages {
		for name := range p.Files {
			_, conflict := members[name]
			transferOwner := (transfer && other == legacyAudio) ||
				(legacySPK && name == "usr/bin/spk" && other == "silen-base-files")
			if dirs[name] || (conflict && other != m.Name && !transferOwner) {
				return metadata{}, fmt.Errorf("%q is owned by %s", name, other)
			}
		}
	}
	for i := start; i < len(tx.Files); i++ {
		name := tx.Files[i]
		oldFile, owned := old.Files[name]
		if !owned && transfer {
			oldFile, owned = legacy.Files[name]
			delete(legacy.Files, name)
		}
		if !owned && legacySPK && name == "usr/bin/spk" {
			if base, exists := db.Packages["silen-base-files"]; exists {
				if file, ownedByBase := base.Files[name]; ownedByBase {
					oldFile, owned = file, true
					delete(base.Files, name)
				}
			}
			if !owned {
				owned = true
			}
		}
		if err := prepareReplacement(root, tx, i, name, owned, oldFile, members[name], false); err != nil {
			return metadata{}, err
		}
	}
	for name, oldFile := range old.Files {
		if _, retained := members[name]; retained {
			continue
		}
		if err := prepareReplacement(root, tx, len(tx.Files), name, true, oldFile, installedFile{}, true); err != nil {
			return metadata{}, err
		}
	}
	db.Packages[m.Name] = installedPackage{Metadata: m, Branch: branch, Files: members, SHA256: fmt.Sprintf("%x", hash.Sum(nil))}
	return m, nil
}

func prepareReplacement(root *os.Root, tx *transaction, i int, name string, owned bool, old, next installedFile, remove bool) error {
	if !ownedPath(name) {
		return fmt.Errorf("invalid owned path %q", name)
	}
	if err := trustedParentsCached(root, name, tx.trusted); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	info, err := root.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !owned || (!info.Mode().IsRegular() && info.Mode()&os.ModeSymlink == 0) {
		return fmt.Errorf("existing file at %q", name)
	}
	if strings.HasPrefix(name, "etc/") {
		current, err := fingerprint(root, name, info.Mode())
		if err != nil {
			return err
		}
		if current != old {
			if remove {
				return nil
			}
			if old == next {
				if tx.Keep == nil {
					tx.Keep = map[int]bool{}
				}
				tx.Keep[i] = true
				return nil
			}
			return fmt.Errorf("local configuration %q has changed; back it up and reconcile it before upgrading", name)
		}
	}
	if !remove && info.Mode().IsRegular() && next.Mode&uint32(os.ModeSymlink) == 0 {
		privileged := info.Mode() & (os.ModeSetuid | os.ModeSetgid)
		if privileged != 0 && info.Sys().(*syscall.Stat_t).Uid == 0 && os.Geteuid() == 0 {
			if err := root.Chmod(txEntry(i), os.FileMode(next.Mode)|privileged); err != nil {
				return err
			}
		}
	}
	if err := root.Link(name, txBackup(i)); err != nil {
		return err
	}
	if tx.Replaced == nil {
		tx.Replaced = map[int]bool{}
	}
	tx.Replaced[i] = remove
	if remove {
		tx.Files = append(tx.Files, name)
	}
	return nil
}

func txBackup(i int) string {
	return fmt.Sprintf("%s/old-%d", txDir, i)
}

func replaceFile(root *os.Root, source, target string) error {
	tmp := txDir + "/replacement"
	if err := root.Remove(tmp); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := root.Link(source, tmp); err != nil {
		return err
	}
	return root.Rename(tmp, target)
}

func recoverReplacement(root *os.Root, i int, name string, removed bool) error {
	old, err := root.Lstat(txBackup(i))
	if err != nil {
		return err
	}
	current, err := root.Lstat(name)
	switch {
	case errors.Is(err, os.ErrNotExist) && removed:
		return root.Link(txBackup(i), name)
	case err != nil:
		return err
	case os.SameFile(old, current):
		return nil
	case !removed:
		next, err := root.Lstat(txEntry(i))
		if err != nil {
			return err
		}
		if os.SameFile(next, current) {
			return replaceFile(root, txBackup(i), name)
		}
	}
	return fmt.Errorf("conflicting file at %q during upgrade recovery", name)
}

func planRemove(ctx context.Context, root *os.Root, db *database, tx *transaction, name string) error {
	p, exists := db.Packages[name]
	if !exists {
		return fmt.Errorf("package %q is not installed", name)
	}
	switch name {
	case "linux", "glibc", "systemd", "bash", "filesystem", "silen-base-files", "spk", "grub", "dracut":
		return fmt.Errorf("cannot remove essential package %q", name)
	}
	for _, other := range db.Packages {
		if slices.Contains(other.Metadata.Depends, name) {
			return fmt.Errorf("%s depends on %s", other.Metadata.Name, name)
		}
	}
	cache := map[string]error{}
	for name, file := range p.Files {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !ownedPath(name) {
			return fmt.Errorf("invalid owned path %q", name)
		}
		if err := trustedParentsCached(root, name, cache); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return err
		}
		info, err := root.Lstat(name)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() && info.Mode()&os.ModeSymlink == 0 {
			return fmt.Errorf("unsupported replacement at %q", name)
		}
		if strings.HasPrefix(name, "etc/") {
			current, err := fingerprint(root, name, info.Mode())
			if err != nil {
				return err
			}
			if current != file {
				continue
			}
		}
		tx.Files = append(tx.Files, name)
	}
	slices.Sort(tx.Files)
	delete(db.Packages, name)
	return nil
}

func trustedParents(root *os.Root, name string) error {
	return trustedParentsCached(root, name, nil)
}

func trustedParentsCached(root *os.Root, name string, cache map[string]error) error {
	parent := path.Dir(name)
	if parent == "." {
		return nil
	}
	var prefix string
	for component := range strings.SplitSeq(parent, "/") {
		prefix = path.Join(prefix, component)
		if cache != nil {
			if err, ok := cache[prefix]; ok {
				if err != nil {
					return err
				}
				continue
			}
			err := trustedDir(root, prefix)
			cache[prefix] = err
			if err != nil {
				return err
			}
			continue
		}
		if err := trustedDir(root, prefix); err != nil {
			return err
		}
	}
	return nil
}

func fingerprint(root *os.Root, name string, mode os.FileMode) (installedFile, error) {
	if mode&os.ModeSymlink != 0 {
		target, err := root.Readlink(name)
		return installedFile{uint32(os.ModeSymlink), fmt.Sprintf("%x", sha256.Sum256([]byte(target)))}, err
	}
	f, err := root.OpenFile(name, syscall.O_NOFOLLOW|os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return installedFile{}, err
	}
	defer f.Close()
	hash := sha256.New()
	_, err = io.Copy(hash, f)
	return installedFile{uint32(mode.Perm()), fmt.Sprintf("%x", hash.Sum(nil))}, err
}

func txEntry(i int) string {
	return fmt.Sprintf("%s/%d", txDir, i)
}

func commitTransaction(root *os.Root, db *database, tx transaction, progress *progressCount) error {
	if tx.Generation == 0 {
		return errors.New("installed database generation overflow")
	}
	db.Generation = tx.Generation
	if err := writeState(root, txDir+"/next", db); err != nil {
		return err
	}
	if err := writeState(root, txDir+"/plan", tx); err != nil {
		return err
	}
	if err := root.Rename(txDir+"/plan", txDir+"/journal"); err != nil {
		return err
	}
	for _, dir := range []string{txDir, stateDir, "var/lib"} {
		if err := syncDir(root, dir); err != nil {
			return err
		}
	}
	dirs := map[string]bool{}
	for _, dir := range tx.Dirs {
		if err := root.Mkdir(dir, 0755); err != nil {
			return err
		}
		dirs[path.Dir(dir)] = true
	}
	var removeAfter []string
	for i, name := range tx.Files {
		if tx.Keep[i] {
			continue
		}
		entry := txEntry(i)
		if remove, replaced := tx.Replaced[i]; replaced {
			current, err := root.Lstat(name)
			if err != nil {
				return err
			}
			old, err := root.Lstat(txBackup(i))
			if err != nil {
				return err
			}
			if !os.SameFile(current, old) {
				return fmt.Errorf("%q changed during upgrade", name)
			}
			if remove {
				removeAfter = append(removeAfter, name)
			} else if err := replaceFile(root, entry, name); err != nil {
				return err
			}
			dirs[path.Dir(name)] = true
		} else if tx.Install {
			if err := root.Link(entry, name); err != nil {
				return err
			}
			dirs[path.Dir(name)] = true
		} else {
			if err := root.Link(name, entry); err != nil {
				return err
			}
			removeAfter = append(removeAfter, name)
			dirs[path.Dir(name)] = true
		}
		progress.read.Add(1)
	}
	if len(removeAfter) > 0 {
		// The backup links in txDir must be durable before originals are unlinked.
		if err := syncDir(root, txDir); err != nil {
			return err
		}
		for _, name := range removeAfter {
			if err := root.Remove(name); err != nil {
				return err
			}
		}
	}
	if err := syncTransaction(root, dirs); err != nil {
		return err
	}
	if err := root.Rename(txDir+"/next", dbPath); err != nil {
		return err
	}
	return syncDir(root, stateDir)
}

func recoverTransaction(root *os.Root, generation uint64) error {
	if err := trustedDir(root, txDir); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	var tx transaction
	err := readState(root, txDir+"/journal", &tx)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err == nil && generation != tx.Generation {
		if generation+1 != tx.Generation || tx.Generation == 0 {
			return errors.New("transaction does not match installed database generation")
		}
		for i, name := range tx.Files {
			if tx.Keep[i] {
				continue
			}
			if !ownedPath(name) {
				return fmt.Errorf("invalid transaction path %q", name)
			}
			if removed, replaced := tx.Replaced[i]; replaced {
				if err := trustedParents(root, name); err != nil {
					return err
				}
				if err := recoverReplacement(root, i, name, removed); err != nil {
					return err
				}
				if err := syncDir(root, path.Dir(name)); err != nil {
					return err
				}
				continue
			}
			entry := txEntry(i)
			staged, err := root.Lstat(entry)
			if errors.Is(err, os.ErrNotExist) && !tx.Install {
				continue
			}
			if err != nil {
				return err
			}
			if err := trustedParents(root, name); err != nil {
				if tx.Install && errors.Is(err, os.ErrNotExist) {
					continue
				}
				return err
			}
			// A live entry must still be the same inode before recovery can remove it.
			current, err := root.Lstat(name)
			switch {
			case tx.Install && errors.Is(err, os.ErrNotExist):
				continue
			case !tx.Install && errors.Is(err, os.ErrNotExist):
				if err := root.Link(entry, name); err != nil {
					return err
				}
			case err != nil:
				return err
			case !os.SameFile(staged, current):
				return fmt.Errorf("conflicting file at %q during recovery", name)
			case tx.Install:
				if err := root.Remove(name); err != nil {
					return err
				}
			}
			if err := syncDir(root, path.Dir(name)); err != nil {
				return err
			}
		}
		for i := len(tx.Dirs) - 1; i >= 0; i-- {
			dir := tx.Dirs[i]
			if dir != "usr" && dir != "etc" && dir != "boot" && !ownedPath(dir) {
				return fmt.Errorf("invalid transaction directory %q", dir)
			}
			if err := trustedParents(root, dir); err != nil {
				if errors.Is(err, os.ErrNotExist) {
					continue
				}
				return err
			}
			if err := trustedDir(root, dir); err != nil {
				if errors.Is(err, os.ErrNotExist) {
					continue
				}
				return err
			}
			if err := root.Remove(dir); err != nil {
				return err
			}
			if err := syncDir(root, path.Dir(dir)); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
	}
	if err := syncDir(root, stateDir); err != nil {
		return err
	}
	// Remove the journal before the staged files so an interrupted cleanup is repeatable.
	if err := root.Remove(txDir + "/journal"); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := syncDir(root, txDir); err != nil {
		return err
	}
	if err := root.RemoveAll(txDir); err != nil {
		return err
	}
	return syncDir(root, stateDir)
}
