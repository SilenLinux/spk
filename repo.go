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

type repository struct {
	system    bool
	URL       string `toml:"url"`
	PublicKey string `toml:"public_key"`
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
	serial, err := strconv.ParseUint(strings.TrimPrefix(string(header), "SPK1 "), 10, 64)
	if !ok || err != nil || serial == 0 || string(header) != fmt.Sprintf("SPK1 %d", serial) {
		return result, errors.New("invalid repository index header")
	}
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

func localRepository(native bool) (repository, []byte, string, error) {
	var repo repository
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
		raw, err = readBoundedFile(name, maxMetadata)
		if errors.Is(err, os.ErrNotExist) {
			if root, rootErr := openIndependentRoot(); rootErr == nil {
				defer root.Close()
				raw, err = readSystemRepository(root)
				repo.system = true
			}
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
	if name == systemIndex {
		if err := systemIndexFile(name); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	previous, err := readBoundedFile(name, maxIndex)
	switch {
	case err == nil:
		current, err := verifyIndex(previous, key)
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
	if name == systemIndex {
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
	return verifyIndex(raw, key)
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
			ui.completion("System repository synchronized.")
		} else {
			ui.completion("User repository synchronized.")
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
			shared, sharedErr := readSystemIndex(systemIndex, key)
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
			_, err = fmt.Fprintf(ui.out, "%s %s-%d %s\nDepends: %s\nFile: %s\nSHA256: %s\n",
				ui.paint("94", r.Name), r.Version, r.Release, r.Architecture, strings.Join(r.Depends, " "), r.Filename, r.SHA256)
			return err
		case "search", "ls":
			if strings.Contains(r.Name, term) {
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

func installFromRepository(ctx context.Context, root *os.Root, db *database, tx *transaction, name string, native bool, ui *terminal) (int, int64, error) {
	if !packageName.MatchString(name) {
		return 0, 0, fmt.Errorf("invalid package name %q", name)
	}
	if _, exists := db.Packages[name]; exists {
		return 0, 0, fmt.Errorf("%s is already installed (upgrades are pending)", name)
	}
	repo, key, cache, err := localRepository(native)
	if err != nil {
		return 0, 0, err
	}
	var idx index
	if native {
		ui.step("Verifying repository signature", "", nil)
		idx, err = readSystemIndex(cache, key)
		if errors.Is(err, os.ErrNotExist) {
			ui.step("Fetching repository index", "", nil)
			raw, fetchErr := downloadIndex(ctx, repo.URL)
			if fetchErr == nil {
				ui.step("Verifying repository signature", "", nil)
				fetchErr = cacheIndex(ctx, cache, key, raw, ui)
			}
			if fetchErr != nil {
				return 0, 0, fmt.Errorf("system repository index is missing and could not be fetched; run: sudo spk sync: %w", fetchErr)
			}
			idx, err = readSystemIndex(cache, key)
		}
		if err != nil {
			return 0, 0, systemIndexError(err)
		}
	} else {
		ui.step("Verifying repository signature", "", nil)
		raw, err := readBoundedFile(cache, maxIndex)
		if errors.Is(err, os.ErrNotExist) {
			return 0, 0, errors.New(indexHint(repo.system))
		}
		if err != nil {
			return 0, 0, fmt.Errorf("cached index: %w", err)
		}
		idx, err = verifyIndex(raw, key)
		if err != nil {
			return 0, 0, err
		}
	}
	ui.step("Resolving dependencies", "", nil)
	packages, err := resolve(idx.Records, db.Packages, name)
	if err != nil {
		return 0, 0, err
	}
	ui.line("Installing " + name)
	for _, r := range packages[:len(packages)-1] {
		ui.packageLine(r.metadata, true)
	}
	ui.packageLine(packages[len(packages)-1].metadata, false)
	var downloaded, size int64
	for i, r := range packages {
		if err := ctx.Err(); err != nil {
			return 0, 0, err
		}
		detail := r.Name
		if len(packages) > 1 {
			detail = fmt.Sprintf("%s (%d/%d)", r.Name, i+1, len(packages))
		}
		ui.step("Downloading", detail, nil)
		archive, n, err := cachePackage(ctx, filepath.Join(filepath.Dir(cache), "packages"), r, ui, detail, downloaded)
		if err != nil {
			return 0, 0, fmt.Errorf("%s: %w", r.Name, err)
		}
		downloaded += n
		ui.step("Verifying package", detail, nil)
		m, err := planInstall(ctx, root, db, tx, archive, &r)
		if err != nil {
			return 0, 0, fmt.Errorf("%s: %w", r.Name, err)
		}
		size += m.InstalledSize
	}
	return len(packages), size, nil
}

func resolve(records []record, installed map[string]installedPackage, name string) ([]record, error) {
	latest := map[string]record{}
	for _, r := range records {
		if _, exists := latest[r.Name]; !exists {
			latest[r.Name] = r
		}
	}
	var result []record
	const visiting, done = 1, 2
	seen := map[string]int{}
	var visit func(string) error
	visit = func(name string) error {
		if _, exists := installed[name]; exists || seen[name] == done {
			return nil
		}
		if seen[name] == visiting {
			return fmt.Errorf("dependency cycle involving %q", name)
		}
		r, exists := latest[name]
		if !exists {
			return fmt.Errorf("package %q is missing from the index", name)
		}
		seen[name] = visiting
		for _, dep := range r.Depends {
			if err := visit(dep); err != nil {
				return err
			}
		}
		seen[name] = done
		result = append(result, r)
		return nil
	}
	err := visit(name)
	return result, err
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
	ui.step("Downloading", detail, progress)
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
