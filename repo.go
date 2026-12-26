package main

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"

	"github.com/pelletier/go-toml/v2"
)

const (
	maxIndex    = 16 << 20
	maxDownload = 68 << 30
)

const systemIndex = "/var/cache/spk/index.signed"
const systemTestingIndex = "/var/cache/spk/testing-index.signed"

func indexBranch(name string) string {
	if filepath.Base(name) == "testing-index.signed" {
		return "testing"
	}
	return "main"
}

type repository struct {
	system     bool
	branch     string
	TestingURL string `toml:"testing_url"`
	URL        string `toml:"url"`
	PublicKey  string `toml:"public_key"`
}

func indexHint(system bool) string {
	if system {
		return "system repository index is missing; run: sudo spk sync"
	}
	return "repository index is missing; run: spk sync"
}

type record struct {
	metadata
	Filename string
	SHA256   string
	URL      string
}

type index struct {
	Branch  string
	Serial  uint64
	Records []record
}

func httpsURL(value string) bool {
	u, err := url.Parse(value)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" &&
		u.User == nil && u.Fragment == "" && !strings.ContainsAny(value, " \\")
}

func parseIndex(raw []byte) ([]record, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	if raw[len(raw)-1] != '\n' {
		return nil, errors.New("index lacks final newline")
	}
	keys := []string{"name", "version", "release", "arch", "depends", "filename", "sha256", "url"}
	var records []record
	filenames := map[string]bool{}
	for block := range strings.SplitSeq(string(raw[:len(raw)-1]), "\n\n") {
		lines := strings.Split(block, "\n")
		if len(lines) != len(keys) {
			return nil, errors.New("index record must contain exactly eight lines")
		}
		var values [8]string
		for i, key := range keys {
			value, ok := strings.CutPrefix(lines[i], key+"=\"")
			if !ok || !strings.HasSuffix(value, "\"") {
				return nil, fmt.Errorf("expected %s on line %d of index record", key, i+1)
			}
			value = strings.TrimSuffix(value, "\"")
			if strings.ContainsAny(value, "\"\\$`") || strings.ContainsFunc(value, unicode.IsControl) {
				return nil, fmt.Errorf("invalid %s in index record", key)
			}
			values[i] = value
		}
		release, err := strconv.Atoi(values[2])
		if err != nil || release <= 0 || strconv.Itoa(release) != values[2] ||
			!packageName.MatchString(values[0]) || !versionText.MatchString(values[1]) || values[3] != "x86_64" {
			return nil, errors.New("invalid package identity in index")
		}
		var deps []string
		if values[4] != "" {
			deps = strings.Split(values[4], " ")
			seen := map[string]bool{}
			for _, dep := range deps {
				if !packageName.MatchString(dep) || seen[dep] {
					return nil, fmt.Errorf("invalid or duplicate index dependency %q", dep)
				}
				seen[dep] = true
			}
		}
		m := metadata{Name: values[0], Version: values[1], Release: release, Architecture: values[3], Depends: deps}
		r := record{metadata: m, Filename: values[5], SHA256: values[6], URL: values[7]}
		if r.Filename != m.filename() || filenames[r.Filename] || !digestText.MatchString(r.SHA256) || !httpsURL(r.URL) {
			return nil, fmt.Errorf("invalid or duplicate filename, digest or URL for %q", m.Name)
		}
		filenames[r.Filename] = true
		records = append(records, r)
	}
	slices.SortFunc(records, func(a, b record) int {
		if order := cmp.Compare(a.Name, b.Name); order != 0 {
			return order
		}
		if order := compareVersion(b.Version, a.Version); order != 0 {
			return order
		}
		return cmp.Compare(b.Release, a.Release)
	})
	return records, nil
}

func compareVersion(a, b string) int {
	digit := func(c byte) bool { return c >= '0' && c <= '9' }
	for i, j := 0, 0; i < len(a) || j < len(b); {
		if (i < len(a) && a[i] == '~') || (j < len(b) && b[j] == '~') {
			switch {
			case i == len(a) || a[i] != '~':
				return 1
			case j == len(b) || b[j] != '~':
				return -1
			default:
				i++
				j++
				continue
			}
		}
		if i == len(a) || j == len(b) {
			return cmp.Compare(len(a)-i, len(b)-j)
		}
		if digit(a[i]) && digit(b[j]) {
			endA, endB := i+1, j+1
			for endA < len(a) && digit(a[endA]) {
				endA++
			}
			for endB < len(b) && digit(b[endB]) {
				endB++
			}
			numA, numB := strings.TrimLeft(a[i:endA], "0"), strings.TrimLeft(b[j:endB], "0")
			if order := cmp.Compare(len(numA), len(numB)); order != 0 {
				return order
			}
			if order := cmp.Compare(numA, numB); order != 0 {
				return order
			}
			i, j = endA, endB
			continue
		}
		if order := cmp.Compare(a[i], b[j]); order != 0 {
			return order
		}
		i++
		j++
	}
	return cmp.Compare(a, b)
}

func verifyIndex(raw, key []byte) (index, error) {
	var result index
	line, signed, ok := bytes.Cut(raw, []byte("\n"))
	sig, err := hex.DecodeString(string(line))
	if !ok || len(line) != 2*ed25519.SignatureSize || err != nil ||
		len(key) != ed25519.PublicKeySize || !ed25519.Verify(key, signed, sig) {
		return result, errors.New("invalid repository signature")
	}
	header, records, ok := bytes.Cut(signed, []byte("\n"))
	branch := "main"
	prefix := "SPK1 "
	if bytes.HasPrefix(header, []byte("SPK2 testing ")) {
		branch = "testing"
		prefix = "SPK2 testing "
	}
	serial, err := strconv.ParseUint(strings.TrimPrefix(string(header), prefix), 10, 64)
	if !ok || err != nil || serial == 0 || string(header) != fmt.Sprintf("%s%d", prefix, serial) {
		return result, errors.New("invalid repository index header")
	}
	result.Branch = branch
	result.Serial = serial
	result.Records, err = parseIndex(records)
	return result, err
}

func readLimited(r io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err == nil && int64(len(data)) > limit {
		err = errors.New("input exceeds size limit")
	}
	return data, err
}

func readBoundedFile(name string, limit int64) ([]byte, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return readLimited(f, limit)
}

func localRepository(native bool, overrides ...string) (repository, []byte, string, error) {
	var repo repository
	branch := "main"
	var indexPath string
	var raw []byte
	var err error
	if native {
		indexPath = systemIndex
		root, rootErr := openNativeTarget()
		if rootErr != nil {
			return repo, nil, "", rootErr
		}
		defer root.Close()
		if err := trustedDir(root, "var/cache"); err != nil {
			return repo, nil, "", err
		}
		if err := root.Mkdir("var/cache/spk", 0711); err != nil && !errors.Is(err, os.ErrExist) {
			return repo, nil, "", err
		}
		if err := trustedDir(root, "var/cache/spk"); err != nil {
			return repo, nil, "", err
		}
		raw, err = readSystemRepository(root)
		if err != nil {
			return repo, nil, "", err
		}
		repo.system = true
		branch, err = activeBranch(root)
		if err != nil {
			return repo, nil, "", err
		}
	} else {
		config, err := os.UserConfigDir()
		if err != nil {
			return repo, nil, "", err
		}
		dir, err := os.UserCacheDir()
		if err != nil {
			return repo, nil, "", err
		}
		name := filepath.Join(config, "spk", "repository.toml")
		indexPath = filepath.Join(dir, "spk", "index.signed")
		if root, rootErr := openIndependentRoot(); rootErr == nil {
			defer root.Close()
			repo.system = true
			branch, err = activeBranch(root)
			if err == nil {
				raw, err = readSystemRepository(root)
			}
		} else {
			raw, err = readBoundedFile(name, maxMetadata)
		}
		if err != nil {
			return repo, nil, "", fmt.Errorf("repository configuration: %w", err)
		}
	}
	if err := toml.NewDecoder(bytes.NewReader(raw)).DisallowUnknownFields().Decode(&repo); err != nil {
		return repo, nil, "", err
	}
	key, err := hex.DecodeString(repo.PublicKey)
	if err != nil || len(key) != ed25519.PublicKeySize || !httpsURL(repo.URL) {
		return repo, nil, "", errors.New("repository needs an HTTPS url and a hex Ed25519 public_key")
	}
	if len(overrides) != 0 && overrides[0] != "" {
		branch = overrides[0]
	}
	if err := validateBranch(branch); err != nil {
		return repo, nil, "", err
	}
	repo.branch = branch
	if branch == "testing" {
		if repo.TestingURL == "" && repo.URL == officialMain {
			repo.TestingURL = officialTesting
		}
		if !httpsURL(repo.TestingURL) {
			return repo, nil, "", errors.New("testing branch needs an HTTPS testing_url")
		}
		repo.URL = repo.TestingURL
		indexPath = filepath.Join(filepath.Dir(indexPath), "testing-index.signed")
	}
	return repo, key, indexPath, nil
}

func readSystemIndex(name string, key []byte) (index, error) {
	if err := systemIndexFile(name); err != nil {
		return index{}, err
	}
	return readIndex(name, key)
}

func systemIndexFile(name string) error {
	info, err := os.Lstat(name)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 ||
		info.Sys().(*syscall.Stat_t).Uid != 0 || info.Sys().(*syscall.Stat_t).Gid != 0 {
		return errors.New("unsafe system repository index")
	}
	return nil
}

func systemIndexError(err error) error {
	if errors.Is(err, os.ErrNotExist) {
		return errors.New(indexHint(true))
	}
	if errors.Is(err, os.ErrPermission) {
		return errors.New("system repository index is not readable; run: sudo spk sync")
	}
	return fmt.Errorf("cached index: %w", err)
}

func readSystemRepository(root *os.Root) ([]byte, error) {
	f, err := root.OpenFile("etc/spk/repository.toml", os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 || info.Sys().(*syscall.Stat_t).Uid != 0 {
		return nil, errors.New("unsafe system repository configuration")
	}
	return readLimited(f, maxMetadata)
}

func repositoryClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 || !httpsURL(req.URL.String()) {
				return errors.New("unsafe repository redirect")
			}
			return nil
		},
	}
}

func downloadIndex(ctx context.Context, address string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, err
	}
	response, err := repositoryClient(45 * time.Second).Do(req)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("repository HTTP status %d", response.StatusCode)
	}
	return readLimited(response.Body, maxIndex)
}

func cacheIndex(ctx context.Context, name string, key, raw []byte, ui *terminal) error {
	ui.step("Verifying repository signature", "", nil)
	next, err := verifyIndex(raw, key)
	if err != nil {
		return err
	}
	if next.Branch != indexBranch(name) {
		return fmt.Errorf("signed index is for %s, expected %s", next.Branch, indexBranch(name))
	}
	ui.step("Saving repository index", "", nil)
	dir := filepath.Dir(name)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	lock, err := os.OpenFile(name+".lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := lockExclusive(ctx, lock); err != nil {
		return err
	}
	if name == systemIndex || name == systemTestingIndex {
		if err := systemIndexFile(name); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	previous, err := readBoundedFile(name, maxIndex)
	switch {
	case err == nil:
		current, err := verifyIndexForBranch(previous, key, indexBranch(name))
		if err != nil {
			return fmt.Errorf("cached index: %w", err)
		}
		if next.Serial < current.Serial || (next.Serial == current.Serial && !bytes.Equal(previous, raw)) {
			return errors.New("repository index went backwards or reused a serial")
		}
	case !errors.Is(err, os.ErrNotExist):
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".index-")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if name == systemIndex || name == systemTestingIndex {
		if err := os.Chmod(dir, 0711); err != nil {
			tmp.Close()
			return err
		}
		if err := tmp.Chmod(0644); err != nil {
			tmp.Close()
			return err
		}
	}
	_, writeErr := tmp.Write(raw)
	err = errors.Join(writeErr, tmp.Sync(), tmp.Close())
	if err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), name); err != nil {
		return err
	}
	parent, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer parent.Close()
	return parent.Sync()
}

func readIndex(name string, key []byte) (index, error) {
	raw, err := readBoundedFile(name, maxIndex)
	if err != nil {
		return index{}, err
	}
	return verifyIndexForBranch(raw, key, indexBranch(name))
}

func verifyIndexForBranch(raw, key []byte, branch string) (index, error) {
	idx, err := verifyIndex(raw, key)
	if err == nil && idx.Branch != branch {
		err = fmt.Errorf("signed index is for %s, expected %s", idx.Branch, branch)
	}
	return idx, err
}

func queryRepository(ctx context.Context, command, term string, ui *terminal) error {
	if command == "sync" {
		ui.start()
		defer ui.finish()
		ui.step("Synchronizing repository", "", nil)
	}
	native := false
	if root, err := openNativeTarget(); err == nil {
		native = true
		root.Close()
	}
	repo, key, name, err := localRepository(native)
	if err != nil {
		return err
	}
	if command == "sync" && repo.system && !native {
		return errors.New("system repository sync requires root; run: sudo spk sync")
	}
	if command == "sync" {
		raw, err := downloadIndex(ctx, repo.URL)
		if err != nil {
			return err
		}
		if err := cacheIndex(ctx, name, key, raw, ui); err != nil {
			return err
		}
		ui.clear()
		if native {
			ui.completion("System repository synchronized (" + repo.branch + ").")
		} else {
			ui.completion("User repository synchronized (" + repo.branch + ").")
		}
		return nil
	}
	var idx index
	if native {
		idx, err = readSystemIndex(name, key)
		if err != nil {
			return systemIndexError(err)
		}
	} else {
		idx, err = readIndex(name, key)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("cached index: %w", err)
		}
		if repo.system {
			shared, sharedErr := readSystemIndex(filepath.Join(filepath.Dir(systemIndex), filepath.Base(name)), key)
			switch {
			case sharedErr == nil && (errors.Is(err, os.ErrNotExist) || shared.Serial > idx.Serial):
				idx, err = shared, nil
			case errors.Is(err, os.ErrNotExist):
				return systemIndexError(sharedErr)
			}
		}
		if errors.Is(err, os.ErrNotExist) {
			return errors.New(indexHint(false))
		}
	}
	found := false
	var last string
	for _, r := range idx.Records {
		if r.Name == last {
			continue
		}
		last = r.Name
		switch command {
		case "info":
			if r.Name != term {
				continue
			}
			_, err = fmt.Fprintf(ui.out, "%s %s-%d %s\nBranch: %s\nDepends: %s\nFile: %s\nSHA256: %s\n",
				ui.paint("94", r.Name), r.Version, r.Release, r.Architecture, repo.branch, strings.Join(r.Depends, " "), r.Filename, r.SHA256)
			return err
		case "search", "ls", "exact":
			if r.Name == term || (command != "exact" && strings.Contains(r.Name, term)) {
				found = true
				if _, err := fmt.Fprintf(ui.out, "%s %s-%d\n", ui.paint("94", r.Name), r.Version, r.Release); err != nil {
					return err
				}
			}
		}
	}
	if !found && command != "ls" {
		return fmt.Errorf("no package matching %q", term)
	}
	return nil
}

func installFromRepository(ctx context.Context, root *os.Root, db *database, tx *transaction, names []string, native bool, ui *terminal, overrides ...string) (int, int64, error) {
	repo, key, cache, err := localRepository(native, overrides...)
	if err != nil {
		return 0, 0, err
	}
	ui.step("Verifying repository signature", repo.branch, nil)
	var idx index
	if native {
		idx, err = readSystemIndex(cache, key)
		if errors.Is(err, os.ErrNotExist) {
			ui.step("Fetching repository index", repo.branch, nil)
			raw, fetchErr := downloadIndex(ctx, repo.URL)
			if fetchErr != nil {
				return 0, 0, fetchErr
			}
			if err := cacheIndex(ctx, cache, key, raw, ui); err != nil {
				return 0, 0, err
			}
			idx, err = readSystemIndex(cache, key)
		}
	} else {
		idx, err = readIndex(cache, key)
	}
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, 0, errors.New(indexHint(repo.system))
		}
		return 0, 0, fmt.Errorf("cached %s index: %w", repo.branch, err)
	}
	if len(names) == 0 {
		if linux, installed := db.Packages["linux"]; installed {
			if available, ok := newestRecords(idx.Records)["linux"]; ok && comparePackage(available.metadata, linux.Metadata) > 0 {
				ui.line("Kernel update held. The installed boot files require a coordinated update.")
			}
		}
	}
	ui.step("Resolving dependencies", repo.branch, nil)
	packages, err := resolveChanges(idx.Records, db.Packages, names...)
	if err != nil {
		return 0, 0, fmt.Errorf("%s branch: %w", repo.branch, err)
	}
	if len(names) > 0 && len(packages) == 0 {
		if len(names) > 1 {
			return 0, 0, errors.New("all requested packages are already installed")
		}
		return 0, 0, fmt.Errorf("%s is already installed", names[0])
	}
	if combinedAudioInstalled(db.Packages) {
		for _, r := range packages {
			if splitAudioMetapackage(r) {
				tx.splitLegacyAudio = true
				break
			}
		}
	}
	for _, r := range packages {
		ui.packageLine(r.metadata, len(names) > 0 && !slices.Contains(names, r.Name))
	}
	var downloaded, size int64
	for i, r := range packages {
		if err := ctx.Err(); err != nil {
			return 0, 0, err
		}
		detail := r.Name
		if len(packages) > 1 {
			detail = fmt.Sprintf("%s (%d/%d)", r.Name, i+1, len(packages))
		}
		ui.step("Downloading package", detail, nil)
		archive, n, err := cachePackage(ctx, filepath.Join(filepath.Dir(cache), "packages"), r, ui, detail, downloaded)
		if err != nil {
			return 0, 0, fmt.Errorf("%s: %w", r.Name, err)
		}
		downloaded += n
		ui.step("Verifying archive checksum", detail, nil)
		ui.step("Validating package contents", detail, nil)
		m, err := planInstall(ctx, root, db, tx, archive, &r, repo.branch, nil)
		if err != nil {
			return 0, 0, fmt.Errorf("%s: %w", r.Name, err)
		}
		size += m.InstalledSize
	}
	return len(packages), size, nil
}

func comparePackage(a, b metadata) int {
	if order := compareVersion(a.Version, b.Version); order != 0 {
		return order
	}
	return cmp.Compare(a.Release, b.Release)
}

func newestRecords(records []record) map[string]record {
	latest := map[string]record{}
	for _, r := range records {
		if previous, exists := latest[r.Name]; !exists || comparePackage(r.metadata, previous.metadata) > 0 {
			latest[r.Name] = r
		}
	}
	return latest
}

const legacyAudio = "silen-live-audio"

func combinedAudioInstalled(installed map[string]installedPackage) bool {
	m := installed[legacyAudio].Metadata
	return m.Version == "1.0" && (m.Release == 1 || m.Release == 2)
}

func splitAudioMetapackage(r record) bool {
	return r.Name == legacyAudio && r.Version == "1.0" && r.Release == 3 &&
		slices.Contains(r.Depends, "pipewire") && slices.Contains(r.Depends, "wireplumber")
}

func legacyAudioReceiver(name string) bool {
	return name == "pipewire" || name == "wireplumber" || name == "lua54"
}

func resolveChanges(records []record, installed map[string]installedPackage, requested ...string) ([]record, error) {
	latest := newestRecords(records)
	targets := requested
	if len(requested) == 0 {
		for name, current := range installed {
			if r, ok := latest[name]; name != "linux" && ok && comparePackage(r.metadata, current.Metadata) > 0 {
				targets = append(targets, name)
			}
		}
		slices.Sort(targets)
	}

	var result []record
	const visiting, done = 1, 2
	seen := map[string]int{}
	changed := map[string]bool{}
	var visit func(string) error
	visit = func(name string) error {
		switch seen[name] {
		case visiting:
			return fmt.Errorf("dependency cycle involving %q", name)
		case done:
			return nil
		}
		r, inBranch := latest[name]
		if !inBranch {
			return fmt.Errorf("%q is missing from this branch", name)
		}
		seen[name] = visiting
		needsInstallation := true
		if current, exists := installed[name]; exists {
			order := comparePackage(r.metadata, current.Metadata)
			if name == "linux" && order > 0 {
				if slices.Contains(requested, name) {
					return errors.New("linux requires a coordinated bootloader and initramfs update")
				}
				seen[name] = done
				return nil
			}
			if order < 0 {
				return fmt.Errorf("%s %s-%d is newer than %s-%d in this branch; automatic downgrades are disabled",
					name, current.Metadata.Version, current.Metadata.Release, r.Version, r.Release)
			}
			if order == 0 {
				if current.Metadata.filename() != r.Filename || (current.SHA256 != "" && current.SHA256 != r.SHA256) ||
					!slices.Equal(current.Metadata.Depends, r.Depends) {
					return fmt.Errorf("installed %s conflicts with the package identity in this branch", name)
				}
				needsInstallation = false
			}
		}
		for _, dep := range r.Depends {
			if err := visit(dep); err != nil {
				return fmt.Errorf("%s needs %w", name, err)
			}
		}
		seen[name] = done
		if needsInstallation {
			result = append(result, r)
			changed[name] = true
		}
		return nil
	}
	for _, name := range targets {
		if err := visit(name); err != nil {
			return nil, err
		}
	}
	if combinedAudioInstalled(installed) && splitAudioMetapackage(latest[legacyAudio]) &&
		(changed["pipewire"] || changed["wireplumber"] || changed["lua54"]) {
		if err := visit(legacyAudio); err != nil {
			return nil, err
		}
	}
	for name, current := range installed {
		if changed[name] {
			continue
		}
		for _, dep := range current.Metadata.Depends {
			if !changed[dep] {
				continue
			}
			r, inBranch := latest[name]
			if !inBranch {
				if current.Branch != "" {
					return nil, fmt.Errorf("upgrading %s would mix incompatible branches with installed dependent %s", dep, name)
				}
				continue
			}
			identityDiffers := r.Filename != current.Metadata.filename() ||
				(current.SHA256 != "" && current.SHA256 != r.SHA256) || !slices.Equal(r.Depends, current.Metadata.Depends)
			if current.Branch != "" {
				if identityDiffers {
					return nil, fmt.Errorf("upgrading %s would mix incompatible branches with installed dependent %s", dep, name)
				}
			} else if comparePackage(r.metadata, current.Metadata) == 0 && identityDiffers {
				return nil, fmt.Errorf("upgrading %s would mix incompatible packages with installed dependent %s", dep, name)
			}
		}
	}
	return result, nil
}

func cachePackage(ctx context.Context, dir string, r record, ui *terminal, detail string, downloaded int64) (string, int64, error) {
	name := filepath.Join(dir, r.SHA256+".spk")
	if _, err := os.Lstat(name); err == nil {
		return name, 0, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", 0, err
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", 0, err
	}
	tmp, err := os.CreateTemp(dir, ".package-")
	if err != nil {
		return "", 0, err
	}
	defer os.Remove(tmp.Name())
	progress := &progressCount{base: downloaded}
	ui.step("Downloading package", detail, progress)
	n, err := downloadPackage(ctx, r, tmp, progress)
	if err := errors.Join(err, tmp.Sync(), tmp.Close()); err != nil {
		return "", 0, err
	}
	return name, n, os.Rename(tmp.Name(), name)
}

func downloadPackage(ctx context.Context, r record, output io.Writer, progress *progressCount) (int64, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, r.URL, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Accept-Encoding", "identity")
	response, err := repositoryClient(30 * time.Minute).Do(req)
	if err != nil {
		return 0, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("package HTTP status %d", response.StatusCode)
	}
	if response.ContentLength > maxDownload {
		return 0, errors.New("package download exceeds size limit")
	}
	hash := sha256.New()
	var dest io.Writer = io.MultiWriter(output, hash)
	if progress != nil {
		progress.total.Store(response.ContentLength)
		dest = io.MultiWriter(dest, progress)
	}
	n, err := io.Copy(dest, io.LimitReader(response.Body, maxDownload+1))
	if err != nil {
		return n, err
	}
	if n > maxDownload || fmt.Sprintf("%x", hash.Sum(nil)) != r.SHA256 {
		return n, errors.New("package download does not match the signed SHA-256")
	}
	return n, nil
}
