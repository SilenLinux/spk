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
	stat, ok := oldInfo.Sys().(*syscall.Stat_t)
	if !ok {
		tmp.Close()
		return errors.New("cannot read installed executable ownership")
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
	backupDir := stateDir + "/self-update"
	if err := opts.Root.Mkdir(backupDir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	if err := trustedDir(opts.Root, backupDir); err != nil {
		return err
	}
	backupRel := backupDir + "/spk.backup"
	backupTmpRel := backupDir + "/.spk.backup.tmp"
	_ = opts.Root.Remove(backupTmpRel)
	oldFile, err := os.Open(opts.Executable)
	if err != nil {
		return err
	}
	backupFile, err := opts.Root.OpenFile(backupTmpRel, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		oldFile.Close()
		return err
	}
	_, copyBackupErr := io.Copy(backupFile, oldFile)
	oldFile.Close()
	if os.Geteuid() == 0 {
		if err := backupFile.Chown(int(stat.Uid), int(stat.Gid)); err != nil {
			copyBackupErr = errors.Join(copyBackupErr, err)
		}
	}
	if err := errors.Join(copyBackupErr, backupFile.Chmod(oldInfo.Mode().Perm()), backupFile.Sync(), backupFile.Close()); err != nil {
		_ = opts.Root.Remove(backupTmpRel)
		return err
	}
	if err := opts.Root.Rename(backupTmpRel, backupRel); err != nil {
		_ = opts.Root.Remove(backupTmpRel)
		return err
	}
	if err := syncDir(opts.Root, backupDir); err != nil {
		return err
	}

	ui.step("Committing transaction", "", nil)
	if err := os.Rename(tmpName, opts.Executable); err != nil {
		return err
	}
	renamed = true
	if err := syncPathDir(dir); err != nil {
		return restoreUpdateBackup(opts, backupRel, oldInfo)
	}
	ui.step("Validating installed SPK", "", nil)
	if err := validateUpdatedBinary(ctx, opts.Executable, manifest.Version); err != nil {
		return errors.Join(err, restoreUpdateBackup(opts, backupRel, oldInfo))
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
