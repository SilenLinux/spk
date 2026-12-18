package main

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/klauspost/compress/zstd"
	"github.com/pelletier/go-toml/v2"
)

const (
	maxMetadata = 128 << 10
	maxManifest = 32 << 20
	maxPayload  = 64 << 30
	maxEntries  = 200000
)

var (
	packageName = regexp.MustCompile(`^[a-z0-9][a-z0-9+_.-]{0,127}$`)
	versionText = regexp.MustCompile(`^[0-9][a-zA-Z0-9._+~-]{0,127}$`)
	digestText  = regexp.MustCompile(`^[a-f0-9]{64}$`)
)

type metadata struct {
	Name          string   `toml:"name"`
	Version       string   `toml:"version"`
	Release       int      `toml:"release"`
	Architecture  string   `toml:"architecture"`
	Description   string   `toml:"description"`
	License       string   `toml:"license"`
	UpstreamURL   string   `toml:"upstream_url"`
	Depends       []string `toml:"depends"`
	BuildDepends  []string `toml:"build_depends"`
	InstalledSize int64    `toml:"installed_size"`
}

func (m metadata) filename() string {
	return fmt.Sprintf("%s-%s-%d-%s.spk", m.Name, m.Version, m.Release, m.Architecture)
}

func (m metadata) validate() error {
	if !packageName.MatchString(m.Name) || !versionText.MatchString(m.Version) ||
		m.Release <= 0 || m.Architecture != "x86_64" {
		return errors.New("invalid package name, version, release or architecture")
	}
	for _, field := range []string{m.Description, m.License} {
		if strings.TrimSpace(field) == "" || strings.ContainsFunc(field, unicode.IsControl) {
			return errors.New("invalid description or license")
		}
	}
	if m.UpstreamURL != "" && !httpsURL(m.UpstreamURL) {
		return errors.New("upstream_url must be an absolute HTTPS URL")
	}
	for _, deps := range [][]string{m.Depends, m.BuildDepends} {
		seen := map[string]bool{}
		for _, dep := range deps {
			if !packageName.MatchString(dep) || seen[dep] {
				return fmt.Errorf("invalid or duplicate dependency %q", dep)
			}
			seen[dep] = true
		}
	}
	if m.InstalledSize < 0 || m.InstalledSize > maxPayload {
		return errors.New("invalid installed size")
	}
	return nil
}

func validPath(name string) bool {
	return name != "" && name != "." && name != ".." && !strings.HasPrefix(name, "../") &&
		!strings.HasPrefix(name, "/") && path.Clean(name) == name &&
		!strings.Contains(name, "\\") && !strings.ContainsFunc(name, unicode.IsControl) &&
		len(name) <= 4096 && utf8.ValidString(name)
}

func readManifest(raw []byte) (map[string]string, error) {
	out := map[string]string{}
	if len(raw) != 0 && raw[len(raw)-1] != '\n' {
		return nil, errors.New("manifest lacks final newline")
	}
	for line := range strings.SplitSeq(strings.TrimSuffix(string(raw), "\n"), "\n") {
		if len(raw) == 0 {
			break
		}
		hash, name, ok := strings.Cut(line, "  ")
		if !ok || !digestText.MatchString(hash) || !validPath(name) || out[name] != "" {
			return nil, fmt.Errorf("invalid or duplicate manifest entry %q", line)
		}
		out[name] = hash
	}
	return out, nil
}

func payloadName(h *tar.Header) (string, error) {
	full := h.Name
	if h.Typeflag == tar.TypeDir {
		full = strings.TrimSuffix(full, "/")
	}
	name, ok := strings.CutPrefix(full, "root/")
	if !ok || !validPath(name) {
		return "", fmt.Errorf("invalid archive path %q", h.Name)
	}
	if h.Uid != 0 || h.Gid != 0 || h.Mode < 0 || h.Mode & ^int64(0777) != 0 {
		return "", fmt.Errorf("unsupported filesystem metadata on %q", h.Name)
	}
	for key := range h.PAXRecords {
		if !slices.Contains([]string{"path", "linkpath", "size", "mtime", "atime", "ctime"}, key) {
			return "", fmt.Errorf("unsupported PAX field %q", key)
		}
	}
	switch h.Typeflag {
	case tar.TypeReg, tar.TypeDir:
	case tar.TypeSymlink:
		target := h.Linkname
		if target == "" || strings.HasPrefix(target, "/") || strings.Contains(target, "\\") ||
			strings.ContainsFunc(target, unicode.IsControl) || !utf8.ValidString(target) || len(target) > 4096 {
			return "", fmt.Errorf("invalid symlink target for %q", name)
		}
		rest := target
		for strings.HasPrefix(rest, "../") {
			rest = strings.TrimPrefix(rest, "../")
		}
		if rest != "." && rest != ".." && !validPath(rest) {
			return "", fmt.Errorf("non-canonical symlink target for %q", name)
		}
		dest := path.Join(path.Dir(name), target)
		if dest != "." && !validPath(dest) {
			return "", fmt.Errorf("symlink %q points outside the package root", name)
		}
	default:
		return "", fmt.Errorf("unsupported tar entry type %d for %q", h.Typeflag, h.Name)
	}
	return name, nil
}

func readPackage(input io.Reader) (metadata, error) {
	return scanPackage(input, nil)
}

// stageFunc consumes one payload entry and returns the SHA-256 of a regular
// file's content. Returning the digest lets the caller hash each file once
// while it is already being written to the transaction directory.
type stageFunc func(*tar.Header, string, io.Reader) (string, error)

func scanPackage(input io.Reader, stage stageFunc) (metadata, error) {
	var m metadata
	concurrency := min(runtime.GOMAXPROCS(0), 4)
	z, err := zstd.NewReader(input, zstd.WithDecoderMaxMemory(128<<20), zstd.WithDecoderConcurrency(concurrency))
	if err != nil {
		return m, err
	}
	defer z.Close()
	archive := tar.NewReader(z)
	seen := map[string]byte{}
	var manifest map[string]string
	actual := map[string]string{}
	var size int64
	for {
		h, err := archive.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return m, err
		}
		if len(seen) >= maxEntries {
			return m, errors.New("too many archive entries")
		}
		switch h.Name {
		case "metadata.toml":
			if m.Name != "" || h.Typeflag != tar.TypeReg || h.Size > maxMetadata {
				return m, errors.New("invalid or duplicate metadata.toml")
			}
			var fields struct {
				metadata
				InstalledSize *int64 `toml:"installed_size"`
			}
			dec := toml.NewDecoder(archive).DisallowUnknownFields()
			if err := dec.Decode(&fields); err != nil {
				return m, fmt.Errorf("metadata.toml: %w", err)
			}
			if fields.InstalledSize == nil {
				return m, errors.New("metadata.toml lacks installed_size")
			}
			m = fields.metadata
			m.InstalledSize = *fields.InstalledSize
			if err := m.validate(); err != nil {
				return m, err
			}
		case "manifest.sha256":
			if manifest != nil || h.Typeflag != tar.TypeReg || h.Size > maxManifest {
				return m, errors.New("invalid or duplicate manifest.sha256")
			}
			raw, err := io.ReadAll(archive)
			if err != nil {
				return m, err
			}
			manifest, err = readManifest(raw)
			if err != nil {
				return m, err
			}
		case "root/", "root":
			if seen["."] != 0 || h.Typeflag != tar.TypeDir || h.Size != 0 {
				return m, errors.New("invalid or duplicate root directory")
			}
			seen["."] = h.Typeflag
		default:
			name, err := payloadName(h)
			if err != nil {
				return m, err
			}
			if seen[name] != 0 {
				return m, fmt.Errorf("duplicate archive path %q", name)
			}
			seen[name] = h.Typeflag
			if h.Typeflag != tar.TypeReg {
				if h.Size != 0 {
					return m, fmt.Errorf("unexpected size for %q", name)
				}
				if stage != nil {
					if _, err := stage(h, name, archive); err != nil {
						return m, err
					}
				}
				continue
			}
			if h.Size > maxPayload-size {
				return m, errors.New("package payload exceeds size limit")
			}
			size += h.Size
			if stage != nil {
				digest, err := stage(h, name, archive)
				if err != nil {
					return m, err
				}
				actual[name] = digest
				continue
			}
			hash := sha256.New()
			if _, err := io.Copy(hash, archive); err != nil {
				return m, err
			}
			actual[name] = hex.EncodeToString(hash.Sum(nil))
		}
	}
	tail, err := io.ReadAll(io.LimitReader(z, 10240))
	if err != nil {
		return m, err
	}
	if len(tail) == 10240 || len(bytes.Trim(tail, "\x00")) != 0 {
		return m, errors.New("unexpected data after tar archive")
	}
	if m.Name == "" || manifest == nil || size != m.InstalledSize || len(actual) != len(manifest) {
		return m, errors.New("missing package metadata or manifest, or inconsistent payload")
	}
	for name, hash := range actual {
		if manifest[name] != hash {
			return m, fmt.Errorf("manifest mismatch for %q", name)
		}
	}
	for name := range seen {
		for parent := path.Dir(name); parent != "."; parent = path.Dir(parent) {
			if kind := seen[parent]; kind != 0 && kind != tar.TypeDir {
				return m, fmt.Errorf("non-directory parent %q of %q", parent, name)
			}
		}
	}
	return m, nil
}
