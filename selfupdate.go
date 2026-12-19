package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
)

const (
	releaseAPIURL       = "https://api.github.com/repos/SilenLinux/spk/releases/latest"
	releaseDownloadBase = "https://github.com/SilenLinux/spk/releases/download/"
	releaseManifestName = "spk-update.json"
	releaseSignature    = "spk-update.json.sig"
	releaseBinaryName   = "spk-linux-x86_64"
	releaseKeyID        = "silen-spk-release-2026"
	releasePublicKeyHex = "ef398b646071d6db36623e79d2f9465855a7d1420890749b5333818ad15d309c"
	maxReleaseMetadata  = 1 << 20
	maxReleaseBinary    = 256 << 20
)

var releaseVersionRE = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)

type releaseManifest struct {
	Version           string `json:"version"`
	Architecture      string `json:"architecture"`
	Filename          string `json:"filename"`
	SHA256            string `json:"sha256"`
	Size              int64  `json:"size"`
	BootstrapFilename string `json:"bootstrap_filename"`
	BootstrapSHA256   string `json:"bootstrap_sha256"`
	BootstrapSize     int64  `json:"bootstrap_size"`
	KeyID             string `json:"key_id"`
}

type githubRelease struct {
	TagName    string `json:"tag_name"`
	Draft      bool   `json:"draft"`
	Prerelease bool   `json:"prerelease"`
}

type selfUpdateOptions struct {
	APIURL       string
	DownloadBase string
	Executable   string
	RootPath     string
	Root         *os.Root
	PublicKey    ed25519.PublicKey
	Client       *http.Client
}

type releaseVersion struct {
	major, minor, patch int
}

func parseReleaseVersion(text string) (releaseVersion, error) {
	match := releaseVersionRE.FindStringSubmatch(text)
	if match == nil {
		return releaseVersion{}, fmt.Errorf("invalid release version %q", text)
	}
	var v releaseVersion
	if _, err := fmt.Sscanf(text, "%d.%d.%d", &v.major, &v.minor, &v.patch); err != nil {
		return releaseVersion{}, fmt.Errorf("invalid release version %q", text)
	}
	return v, nil
}

func compareReleaseVersion(a, b releaseVersion) int {
	if a.major != b.major {
		if a.major < b.major {
			return -1
		}
		return 1
	}
	if a.minor != b.minor {
		if a.minor < b.minor {
			return -1
		}
		return 1
	}
	if a.patch < b.patch {
		return -1
	}
	if a.patch > b.patch {
		return 1
	}
	return 0
}

func trustedReleaseKey() (ed25519.PublicKey, error) {
	raw, err := hex.DecodeString(releasePublicKeyHex)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, errors.New("embedded release key is invalid")
	}
	return ed25519.PublicKey(raw), nil
}

func releaseHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 || !httpsURL(req.URL.String()) {
				return errors.New("unsafe release redirect")
			}
			return nil
		},
	}
}

func fetchReleaseBytes(ctx context.Context, client *http.Client, address string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "spk/"+version)
	response, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("release HTTP status %d", response.StatusCode)
	}
	if response.ContentLength > limit {
		return nil, errors.New("release response exceeds size limit")
	}
	data, err := readLimited(response.Body, limit)
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, errors.New("release response exceeds size limit")
	}
	return data, nil
}

func installedExecutable() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	resolved, err := filepath.EvalSymlinks(exe)
	if err != nil {
		return "", err
	}
	resolved = filepath.Clean(resolved)
	if resolved != "/usr/bin/spk" && resolved != "/usr/libexec/spk/spk" {
		return "", fmt.Errorf("refusing to replace unexpected executable path %q", resolved)
	}
	return resolved, nil
}

func validateExecutableTarget(path string) (os.FileInfo, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, errors.New("installed executable path must be absolute and canonical")
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0111 == 0 {
		return nil, errors.New("installed executable is not a regular executable file")
	}
	if info.Mode().Perm()&0022 != 0 {
		return nil, errors.New("installed executable is writable by group or others")
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != uint32(os.Geteuid()) {
		return nil, errors.New("installed executable is not owned by the current user")
	}
	parent := filepath.Dir(path)
	dirInfo, err := os.Lstat(parent)
	if err != nil {
		return nil, err
	}
	if !dirInfo.IsDir() || dirInfo.Mode().Perm()&0022 != 0 ||
		dirInfo.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return nil, errors.New("installed executable directory is not trusted")
	}
	return info, nil
}

type canonicalSPKState struct {
	exists bool
	linked bool
	info   os.FileInfo
	stat   *syscall.Stat_t
}

type canonicalSPKPlan struct {
	path      string
	tmp       string
	backup    string
	oldExists bool
	replaced  bool
}

func (p *canonicalSPKPlan) cleanup() {
	if p == nil {
		return
	}
	if p.tmp != "" {
		_ = os.Remove(p.tmp)
	}
	if p.backup != "" {
		_ = os.Remove(p.backup)
	}
}

func (p *canonicalSPKPlan) commit() error {
	if p == nil {
		return nil
	}
	if err := os.Rename(p.tmp, p.path); err != nil {
		return fmt.Errorf("install /usr/bin/spk: %w", err)
	}
	p.tmp = ""
	p.replaced = true
	if err := syncPathDir(filepath.Dir(p.path)); err != nil {
		return fmt.Errorf("install /usr/bin/spk: %w", err)
	}
	if p.backup != "" {
		if err := os.Remove(p.backup); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("clean up /usr/bin/spk backup: %w", err)
		}
		p.backup = ""
	}
	return nil
}

func (p *canonicalSPKPlan) restore() error {
	if p == nil || !p.replaced {
		return nil
	}
	var err error
	if p.oldExists {
		if p.backup != "" {
			if err = os.Rename(p.backup, p.path); err == nil {
				p.backup = ""
			}
		} else {
			err = errors.New("old /usr/bin/spk backup is missing")
		}
	} else if err = os.Remove(p.path); errors.Is(err, os.ErrNotExist) {
		err = nil
	}
	if err == nil {
		err = syncPathDir(filepath.Dir(p.path))
		p.replaced = false
	}
	return err
}

func symlinkResolvesTo(path, primary, rootPath string) bool {
	if resolved, err := filepath.EvalSymlinks(path); err == nil &&
		filepath.Clean(resolved) == filepath.Clean(primary) {
		return true
	}
	link, err := os.Readlink(path)
	if err != nil {
		return false
	}
	var resolved string
	if filepath.IsAbs(link) {
		if rootPath == "/" {
			resolved = filepath.Clean(link)
		} else {
			resolved = filepath.Join(rootPath, strings.TrimPrefix(filepath.Clean(link), "/"))
		}
	} else {
		resolved = filepath.Join(filepath.Dir(path), link)
	}
	return filepath.Clean(resolved) == filepath.Clean(primary)
}

func inspectCanonicalSPK(path, primary, rootPath string) (canonicalSPKState, error) {
	parent := filepath.Dir(path)
	dirInfo, err := os.Lstat(parent)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return canonicalSPKState{}, nil
	case err != nil:
		return canonicalSPKState{}, err
	}
	dirStat, ok := dirInfo.Sys().(*syscall.Stat_t)
	if !dirInfo.IsDir() || !ok || dirStat.Uid != uint32(os.Geteuid()) ||
		dirInfo.Mode().Perm()&0022 != 0 {
		return canonicalSPKState{}, errors.New("installed executable directory is not trusted")
	}
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return canonicalSPKState{}, nil
	}
	if err != nil {
		return canonicalSPKState{}, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		if !symlinkResolvesTo(path, primary, rootPath) {
			return canonicalSPKState{}, errors.New("refusing to replace /usr/bin/spk symlink that does not resolve to the installed SPK executable")
		}
		return canonicalSPKState{exists: true, linked: true, info: info}, nil
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 {
		return canonicalSPKState{}, errors.New("/usr/bin/spk is not a regular executable file")
	}
	if info.Mode().Perm()&0022 != 0 {
		return canonicalSPKState{}, errors.New("/usr/bin/spk is writable by group or others")
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != uint32(os.Geteuid()) {
		return canonicalSPKState{}, errors.New("/usr/bin/spk is not owned by the current user")
	}
	return canonicalSPKState{exists: true, info: info, stat: stat}, nil
}

func ensureCanonicalDir(root *os.Root) error {
	if err := trustedDir(root, "usr/bin"); err == nil {
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := trustedDir(root, "usr"); err != nil {
		return fmt.Errorf("cannot create /usr/bin: %w", err)
	}
	if err := root.Mkdir("usr/bin", 0755); err != nil {
		return err
	}
	if err := trustedDir(root, "usr/bin"); err != nil {
		return err
	}
	return syncDir(root, "usr")
}

func copyFileSynced(source, dir, pattern string, mode os.FileMode, stream *syscall.Stat_t) (string, error) {
	in, err := os.Open(source)
	if err != nil {
		return "", err
	}
	defer in.Close()
	out, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return "", err
	}
	name := out.Name()
	keep := false
	defer func() {
		if !keep {
			_ = out.Close()
			_ = os.Remove(name)
		}
	}()
	if _, err := io.Copy(out, in); err != nil {
		return "", err
	}
	if os.Geteuid() == 0 {
		if err := out.Chown(int(stream.Uid), int(stream.Gid)); err != nil {
			return "", err
		}
	}
	if err := errors.Join(out.Chmod(mode.Perm()), out.Sync(), out.Close()); err != nil {
		return "", err
	}
	keep = true
	return name, nil
}

func sameFileContents(a, b string) (bool, error) {
	ai, err := os.Lstat(a)
	if err != nil {
		return false, err
	}
	bi, err := os.Lstat(b)
	if err != nil {
		return false, err
	}
	if ai.Size() != bi.Size() {
		return false, nil
	}
	af, err := os.Open(a)
	if err != nil {
		return false, err
	}
	defer af.Close()
	bf, err := os.Open(b)
	if err != nil {
		return false, err
	}
	defer bf.Close()
	abuf := make([]byte, 64<<10)
	bbuf := make([]byte, 64<<10)
	for {
		an, aerr := io.ReadFull(af, abuf)
		bn, berr := io.ReadFull(bf, bbuf)
		if an != bn || !bytes.Equal(abuf[:an], bbuf[:bn]) {
			return false, nil
		}
		aDone := errors.Is(aerr, io.EOF) || errors.Is(aerr, io.ErrUnexpectedEOF)
		bDone := errors.Is(berr, io.EOF) || errors.Is(berr, io.ErrUnexpectedEOF)
		if aDone || bDone {
			if aDone != bDone {
				return false, nil
			}
			return true, nil
		}
		if aerr != nil {
			return false, aerr
		}
		if berr != nil {
			return false, berr
		}
	}
}

func stageCanonicalSPK(opts selfUpdateOptions, canonical, primary, source string, primaryInfo os.FileInfo) (*canonicalSPKPlan, error) {
	state, err := inspectCanonicalSPK(canonical, primary, opts.RootPath)
	if err != nil {
		return nil, err
	}
	if state.linked {
		return nil, nil
	}
	if err := ensureCanonicalDir(opts.Root); err != nil {
		return nil, err
	}
	state, err = inspectCanonicalSPK(canonical, primary, opts.RootPath)
	if err != nil {
		return nil, err
	}
	if state.linked {
		return nil, nil
	}
	targetInfo := primaryInfo
	var targetStat *syscall.Stat_t
	if state.exists {
		targetInfo = state.info
		targetStat = state.stat
	} else {
		var ok bool
		targetStat, ok = primaryInfo.Sys().(*syscall.Stat_t)
		if !ok {
			return nil, errors.New("cannot read installed executable ownership")
		}
	}
	tmp, err := copyFileSynced(source, filepath.Dir(canonical), ".spk-canonical-", targetInfo.Mode(), targetStat)
	if err != nil {
		return nil, fmt.Errorf("stage /usr/bin/spk: %w", err)
	}
	plan := &canonicalSPKPlan{path: canonical, tmp: tmp, oldExists: state.exists}
	if state.exists {
		backup, err := copyFileSynced(canonical, filepath.Dir(canonical), ".spk-canonical-old-",
			state.info.Mode(), state.stat)
		if err != nil {
			_ = os.Remove(tmp)
			return nil, fmt.Errorf("backup /usr/bin/spk: %w", err)
		}
		plan.backup = backup
	}
	return plan, nil
}

func syncCurrentCanonical(opts selfUpdateOptions, canonical, primary string, primaryInfo os.FileInfo) error {
	state, err := inspectCanonicalSPK(canonical, primary, opts.RootPath)
	if err != nil {
		return err
	}
	if state.linked {
		return nil
	}
	if state.exists {
		same, err := sameFileContents(canonical, primary)
		if err != nil {
			return err
		}
		if same {
			return nil
		}
	}
	plan, err := stageCanonicalSPK(opts, canonical, primary, primary, primaryInfo)
	if err != nil || plan == nil {
		return err
	}
	defer plan.cleanup()
	if state.exists {
		if _, err := createUpdateBackup(opts, canonical, state.info, state.stat); err != nil {
			return err
		}
	}
	if err := plan.commit(); err != nil {
		return errors.Join(err, plan.restore())
	}
	return nil
}

func createUpdateBackup(opts selfUpdateOptions, source string, info os.FileInfo, stat *syscall.Stat_t) (string, error) {
	backupDir := stateDir + "/self-update"
	if err := opts.Root.Mkdir(backupDir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return "", err
	}
	if err := trustedDir(opts.Root, backupDir); err != nil {
		return "", err
	}
	backupRel := backupDir + "/spk.backup"
	backupTmpRel := backupDir + "/.spk.backup.tmp"
	_ = opts.Root.Remove(backupTmpRel)
	oldFile, err := os.Open(source)
	if err != nil {
		return "", err
	}
	defer oldFile.Close()
	backupFile, err := opts.Root.OpenFile(backupTmpRel, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return "", err
	}
	_, copyBackupErr := io.Copy(backupFile, oldFile)
	if os.Geteuid() == 0 {
		if err := backupFile.Chown(int(stat.Uid), int(stat.Gid)); err != nil {
			copyBackupErr = errors.Join(copyBackupErr, err)
		}
	}
	if err := errors.Join(copyBackupErr, backupFile.Chmod(info.Mode().Perm()), backupFile.Sync(), backupFile.Close()); err != nil {
		_ = opts.Root.Remove(backupTmpRel)
		return "", err
	}
	if err := opts.Root.Rename(backupTmpRel, backupRel); err != nil {
		_ = opts.Root.Remove(backupTmpRel)
		return "", err
	}
	if err := syncDir(opts.Root, backupDir); err != nil {
		return "", err
	}
	return backupRel, nil
}

func lockUpdateState(ctx context.Context, root *os.Root) (*os.File, error) {
	if err := root.Mkdir(stateDir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, err
	}
	if err := trustedDir(root, stateDir); err != nil {
		return nil, err
	}
	lock, err := root.OpenFile(stateDir+"/lock", syscall.O_NOFOLLOW|os.O_RDWR|os.O_CREATE, 0600)
	if err != nil {
		return nil, err
	}
	info, err := lock.Stat()
	if err != nil {
		lock.Close()
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 ||
		info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		lock.Close()
		return nil, errors.New("unsafe SPK lock file")
	}
	if err := lockExclusive(ctx, lock); err != nil {
		lock.Close()
		return nil, err
	}
	return lock, nil
}

func runSelfUpdate(ctx context.Context, opts selfUpdateOptions, ui *terminal) error {
	if opts.PublicKey == nil {
		return errors.New("release public key is missing")
	}
	if len(opts.PublicKey) != ed25519.PublicKeySize {
		return errors.New("release public key is invalid")
	}
	if opts.Client == nil {
		opts.Client = releaseHTTPClient(30 * time.Minute)
	}
	if opts.APIURL == "" {
		opts.APIURL = releaseAPIURL
	}
	if opts.DownloadBase == "" {
		opts.DownloadBase = releaseDownloadBase
	}
	if opts.Root == nil {
		return errors.New("update lock root is missing")
	}
	if opts.RootPath == "" {
		return errors.New("update root path is missing")
	}
	opts.RootPath = filepath.Clean(opts.RootPath)
	if !filepath.IsAbs(opts.RootPath) {
		return errors.New("update root path must be absolute")
	}
	oldInfo, err := validateExecutableTarget(opts.Executable)
	if err != nil {
		return err
	}
	relTarget, err := filepath.Rel(opts.RootPath, opts.Executable)
	if err != nil || relTarget == "." || strings.HasPrefix(relTarget, "..") || filepath.IsAbs(relTarget) {
		return errors.New("installed executable is outside the update root")
	}
	relTarget = filepath.ToSlash(relTarget)
	stat, ok := oldInfo.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("cannot read installed executable ownership")
	}
	var canonical string
	if relTarget == "usr/libexec/spk/spk" {
		canonical = filepath.Join(opts.RootPath, "usr/bin/spk")
	}

	lock, err := lockUpdateState(ctx, opts.Root)
	if err != nil {
		return err
	}
	defer lock.Close()

	ui.step("Checking latest SPK release", "", nil)
	rawRelease, err := fetchReleaseBytes(ctx, opts.Client, opts.APIURL, maxReleaseMetadata)
	if err != nil {
		return fmt.Errorf("fetch latest release: %w", err)
	}
	var release githubRelease
	if err := json.Unmarshal(rawRelease, &release); err != nil {
		return errors.New("invalid latest release response")
	}
	if release.Draft || release.Prerelease {
		return errors.New("refusing prerelease or draft SPK release")
	}
	if !strings.HasPrefix(release.TagName, "v") || strings.Contains(release.TagName, "-") {
		return fmt.Errorf("refusing non-stable release tag %q", release.TagName)
	}
	manifestURL := strings.TrimSuffix(opts.DownloadBase, "/") + "/" + release.TagName + "/" + releaseManifestName
	signatureURL := strings.TrimSuffix(opts.DownloadBase, "/") + "/" + release.TagName + "/" + releaseSignature
	manifestRaw, err := fetchReleaseBytes(ctx, opts.Client, manifestURL, 64<<10)
	if err != nil {
		return fmt.Errorf("fetch release manifest: %w", err)
	}
	signature, err := fetchReleaseBytes(ctx, opts.Client, signatureURL, ed25519.SignatureSize+1)
	if err != nil {
		return fmt.Errorf("fetch release signature: %w", err)
	}
	if len(signature) != ed25519.SignatureSize || !ed25519.Verify(opts.PublicKey, manifestRaw, signature) {
		return errors.New("release manifest signature is invalid")
	}
	ui.step("Verifying release signature", "", nil)
	var manifest releaseManifest
	if err := json.Unmarshal(manifestRaw, &manifest); err != nil {
		return errors.New("invalid signed release manifest")
	}
	if manifest.Architecture != "x86_64" || manifest.Filename != releaseBinaryName {
		return errors.New("release manifest is not for x86_64 SPK")
	}
	if manifest.Version != strings.TrimPrefix(release.TagName, "v") {
		return errors.New("release tag and signed manifest version disagree")
	}
	latest, err := parseReleaseVersion(manifest.Version)
	if err != nil {
		return fmt.Errorf("refusing prerelease or invalid release version: %w", err)
	}
	if !digestText.MatchString(manifest.SHA256) || manifest.Size <= 0 || manifest.Size > maxReleaseBinary {
		return errors.New("invalid signed release checksum or size")
	}
	current, err := parseReleaseVersion(version)
	if err != nil {
		return err
	}
	switch compare := compareReleaseVersion(latest, current); {
	case compare < 0:
		return fmt.Errorf("refusing downgrade from spk %s to %s", version, manifest.Version)
	case compare == 0:
		if canonical != "" {
			if err := syncCurrentCanonical(opts, canonical, opts.Executable, oldInfo); err != nil {
				return err
			}
		}
		ui.completion("spk " + version + " is up to date")
		return nil
	}

	binaryURL := strings.TrimSuffix(opts.DownloadBase, "/") + "/" + release.TagName + "/" + manifest.Filename
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, binaryURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept-Encoding", "identity")
	req.Header.Set("User-Agent", "spk/"+version)
	response, err := opts.Client.Do(req)
	if err != nil {
		return fmt.Errorf("download SPK %s: %w", manifest.Version, err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("download SPK %s: HTTP status %d", manifest.Version, response.StatusCode)
	}
	if response.ContentLength > maxReleaseBinary {
		return errors.New("SPK download exceeds size limit")
	}
	dir := filepath.Dir(opts.Executable)
	tmp, err := os.CreateTemp(dir, ".spk-update-")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	renamed := false
	defer func() {
		if !renamed {
			os.Remove(tmpName)
		}
	}()
	progress := &progressCount{}
	if response.ContentLength > 0 {
		progress.total.Store(response.ContentLength)
	}
	ui.step("Downloading SPK "+manifest.Version, "", progress)
	hash := sha256.New()
	limit := int64(maxReleaseBinary) + 1
	n, copyErr := io.Copy(io.MultiWriter(tmp, hash, progress), io.LimitReader(contextReader{ctx, response.Body}, limit))
	ui.step("Verifying archive checksum", "", nil)
	if copyErr != nil {
		tmp.Close()
		return fmt.Errorf("download SPK %s: %w", manifest.Version, copyErr)
	}
	if n > maxReleaseBinary || n != manifest.Size || fmt.Sprintf("%x", hash.Sum(nil)) != manifest.SHA256 {
		tmp.Close()
		return errors.New("downloaded SPK does not match the signed SHA-256 or size")
	}
	if os.Geteuid() == 0 {
		if err := tmp.Chown(int(stat.Uid), int(stat.Gid)); err != nil {
			tmp.Close()
			return err
		}
	} else if stat.Uid != uint32(os.Geteuid()) {
		tmp.Close()
		return errors.New("installed executable is not owned by the current user")
	}
	if err := tmp.Chmod(oldInfo.Mode().Perm()); err != nil {
		tmp.Close()
		return err
	}
	if err := errors.Join(tmp.Sync(), tmp.Close()); err != nil {
		return err
	}

	ui.step("Staging files", "", nil)
	var canonicalPlan *canonicalSPKPlan
	if canonical != "" {
		canonicalPlan, err = stageCanonicalSPK(opts, canonical, opts.Executable, tmpName, oldInfo)
		if err != nil {
			return err
		}
		defer canonicalPlan.cleanup()
	}
	backupRel, err := createUpdateBackup(opts, opts.Executable, oldInfo, stat)
	if err != nil {
		return err
	}
	backupDir := stateDir + "/self-update"

	ui.step("Committing transaction", "", nil)
	if err := os.Rename(tmpName, opts.Executable); err != nil {
		return err
	}
	renamed = true
	if err := syncPathDir(dir); err != nil {
		return errors.Join(err, restoreUpdateBackup(opts, backupRel, oldInfo))
	}
	ui.step("Validating installed SPK", "", nil)
	if err := validateUpdatedBinary(ctx, opts.Executable, manifest.Version); err != nil {
		return errors.Join(err, restoreUpdateBackup(opts, backupRel, oldInfo))
	}
	if canonicalPlan != nil {
		if err := canonicalPlan.commit(); err != nil {
			return errors.Join(err, canonicalPlan.restore(), restoreUpdateBackup(opts, backupRel, oldInfo))
		}
	}
	if err := syncDir(opts.Root, backupDir); err != nil {
		return err
	}
	ui.step("Installation complete", "", nil)
	ui.clear()
	ui.completion(fmt.Sprintf("Updated spk %s to %s; backup kept at /%s", version, manifest.Version, backupRel))
	return nil
}

func syncPathDir(name string) error {
	dir, err := os.Open(name)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

func validateUpdatedBinary(ctx context.Context, path, want string) error {
	runCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(runCtx, path, "--version")
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = io.Discard
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("updated spk failed validation: %w", err)
	}
	first, _, _ := strings.Cut(strings.TrimSpace(stdout.String()), "\n")
	if first != "spk "+want {
		return fmt.Errorf("updated spk failed validation: reported %q instead of spk %s", first, want)
	}
	return nil
}

func restoreUpdateBackup(opts selfUpdateOptions, backupRel string, oldInfo os.FileInfo) error {
	backup, err := opts.Root.Open(backupRel)
	if err != nil {
		return fmt.Errorf("restore backup: %w", err)
	}
	defer backup.Close()
	dir := filepath.Dir(opts.Executable)
	tmp, err := os.CreateTemp(dir, ".spk-restore-")
	if err != nil {
		return fmt.Errorf("restore backup: %w", err)
	}
	tmpName := tmp.Name()
	restored := false
	defer func() {
		if !restored {
			os.Remove(tmpName)
		}
	}()
	_, copyErr := io.Copy(tmp, backup)
	stat, ok := oldInfo.Sys().(*syscall.Stat_t)
	if !ok {
		tmp.Close()
		return errors.New("restore backup: cannot read original ownership")
	}
	if os.Geteuid() == 0 {
		if err := tmp.Chown(int(stat.Uid), int(stat.Gid)); err != nil {
			copyErr = errors.Join(copyErr, err)
		}
	}
	if err := errors.Join(copyErr, tmp.Chmod(oldInfo.Mode().Perm()), tmp.Sync(), tmp.Close()); err != nil {
		return fmt.Errorf("restore backup: %w", err)
	}
	if err := os.Rename(tmpName, opts.Executable); err != nil {
		return fmt.Errorf("restore backup: %w", err)
	}
	restored = true
	if err := syncPathDir(dir); err != nil {
		return fmt.Errorf("restore backup: %w", err)
	}
	return nil
}

func selfUpdateCommand(ctx context.Context, ui *terminal) error {
	if os.Geteuid() != 0 {
		return errors.New("self-update requires root")
	}
	target, err := installedExecutable()
	if err != nil {
		return err
	}
	if _, err := validateExecutableTarget(target); err != nil {
		return err
	}
	key, err := trustedReleaseKey()
	if err != nil {
		return err
	}
	root, err := openNativeTarget()
	if err != nil {
		return err
	}
	defer root.Close()
	ui.start()
	defer ui.finish()
	ui.step("Opening transaction", "", nil)
	return runSelfUpdate(ctx, selfUpdateOptions{
		APIURL:       releaseAPIURL,
		DownloadBase: releaseDownloadBase,
		Executable:   target,
		RootPath:     "/",
		Root:         root,
		PublicKey:    key,
	}, ui)
}
