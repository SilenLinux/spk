package main

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/klauspost/compress/zstd"
	"github.com/pelletier/go-toml/v2"
)

func packCommand(spec, stage string, stdout io.Writer) error {
	raw, err := readBoundedFile(spec, maxMetadata)
	if err != nil {
		return err
	}
	var m metadata
	if err := toml.NewDecoder(bytes.NewReader(raw)).DisallowUnknownFields().Decode(&m); err != nil {
		return err
	}
	m.InstalledSize = 0
	if err := m.validate(); err != nil {
		return err
	}
	name, err := packStage(stage, ".", m)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(stdout, name)
	return err
}

func packStage(stage, output string, m metadata) (string, error) {
	root, err := os.OpenRoot(stage)
	if err != nil {
		return "", err
	}
	defer root.Close()
	tmp, err := os.CreateTemp(output, ".spk-")
	if err != nil {
		return "", err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()

	compressed, err := zstd.NewWriter(tmp, zstd.WithEncoderConcurrency(2))
	if err != nil {
		return "", err
	}
	archive := tar.NewWriter(compressed)
	if err := errors.Join(writeArchive(root, archive, m), archive.Close(), compressed.Close()); err != nil {
		return "", err
	}
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		return "", err
	}
	if _, err := readPackage(tmp); err != nil {
		return "", fmt.Errorf("verify packed archive: %w", err)
	}
	if err := errors.Join(tmp.Sync(), tmp.Close()); err != nil {
		return "", err
	}
	name := path.Join(output, m.filename())
	return name, os.Link(tmp.Name(), name)
}

func writeArchive(root *os.Root, archive *tar.Writer, m metadata) error {
	var manifest bytes.Buffer
	entries := 0
	err := fs.WalkDir(root.FS(), ".", func(name string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil || name == "." {
			return walkErr
		}
		entries++
		if entries > maxEntries {
			return errors.New("too many payload entries")
		}
		if !ownedPath(name) && !(d.IsDir() && (name == "etc" || name == "usr" || name == "boot")) {
			return fmt.Errorf("unsupported payload path %q", name)
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		var link string
		if info.Mode()&os.ModeSymlink != 0 {
			link, err = root.Readlink(name)
			if err != nil {
				return err
			}
		}
		header, err := tar.FileInfoHeader(info, link)
		if err != nil {
			return err
		}
		header.Name = "root/" + name
		header.Uid, header.Gid = 0, 0
		header.Uname, header.Gname = "", ""
		header.ModTime = time.Unix(0, 0)
		header.AccessTime, header.ChangeTime = time.Time{}, time.Time{}
		if d.IsDir() {
			header.Mode = 0755
		}
		if _, err := payloadName(header); err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return archive.WriteHeader(header)
		}
		f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if err != nil {
			return err
		}
		defer f.Close()
		current, err := f.Stat()
		if err != nil {
			return err
		}
		if !os.SameFile(info, current) || header.Size != current.Size() {
			return fmt.Errorf("staged file changed: %q", name)
		}
		if header.Size > maxPayload-m.InstalledSize {
			return errors.New("package payload exceeds size limit")
		}
		if err := archive.WriteHeader(header); err != nil {
			return err
		}
		hash := sha256.New()
		if _, err := io.CopyN(io.MultiWriter(archive, hash), f, header.Size); err != nil {
			return err
		}
		m.InstalledSize += header.Size
		fmt.Fprintf(&manifest, "%x  %s\n", hash.Sum(nil), name)
		if manifest.Len() > maxManifest {
			return errors.New("package manifest exceeds size limit")
		}
		return nil
	})
	if err != nil {
		return err
	}
	raw, err := toml.Marshal(m)
	if err != nil {
		return err
	}
	for _, entry := range []struct {
		name string
		data []byte
	}{{"metadata.toml", raw}, {"manifest.sha256", manifest.Bytes()}} {
		if err := archive.WriteHeader(&tar.Header{Name: entry.name, Mode: 0644, Size: int64(len(entry.data)), ModTime: time.Unix(0, 0)}); err != nil {
			return err
		}
		if _, err := archive.Write(entry.data); err != nil {
			return err
		}
	}
	return nil
}

func buildRecipe(ctx context.Context, ui *terminal) error {
	ui.start()
	defer ui.finish()
	ui.step("Preparing build", "", nil)
	const prefix = "ghcr.io/silenlinux/build@sha256:"
	image := os.Getenv("SPK_BUILD_IMAGE")
	digest, ok := strings.CutPrefix(image, prefix)
	if !ok || !digestText.MatchString(digest) {
		return errors.New("set SPK_BUILD_IMAGE to a verified ghcr.io/silenlinux/build@sha256 digest")
	}
	cwd, err := os.Getwd()
	if err != nil {
		return err
	}
	ui.step("Building package", "", nil)
	name, err := runRecipe(ctx, cwd, image, true)
	if err != nil {
		return err
	}
	ui.clear()
	if _, err := fmt.Fprintln(ui.out, name); err != nil {
		return err
	}
	ui.completion("Package built")
	return nil
}

func runRecipe(ctx context.Context, directory, image string, official bool) (string, error) {
	if os.Geteuid() == 0 {
		return "", errors.New("spk build requires a regular user and rootless Podman")
	}
	if strings.ContainsAny(directory, ":\n") {
		return "", errors.New("recipe directory cannot contain colons or newlines")
	}
	input := filepath.Join(directory, "SPKBUILD")
	f, err := os.OpenFile(input, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", errors.New("SPKBUILD must be a regular file")
	}
	recipe, err := readLimited(f, maxMetadata)
	if err != nil {
		return "", err
	}
	work, err := os.MkdirTemp("", "spk-build-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(work)
	if strings.ContainsAny(work, ":\n") {
		return "", errors.New("temporary path cannot contain colons or newlines")
	}
	for _, dir := range []string{"work", "stage", "result"} {
		if err := os.Mkdir(filepath.Join(work, dir), 0700); err != nil {
			return "", err
		}
	}
	for name, data := range map[string][]byte{"SPKBUILD": recipe, "containers.conf": nil} {
		if err := os.WriteFile(filepath.Join(work, name), data, 0600); err != nil {
			return "", err
		}
	}
	podman := []string{"--remote=false", "--default-mounts-file=/dev/null"}
	args := append(slices.Clone(podman), "run", "--rm", "-i", "--pull=missing",
		"--userns=keep-id", "--user", fmt.Sprintf("%d:%d", os.Geteuid(), os.Getegid()),
		"--security-opt=no-new-privileges", "--security-opt=label=disable",
		"--cap-drop=ALL", "--http-proxy=false", "--read-only", "--image-volume=ignore",
		"--workdir=/work", "--env=HOME=/work",
		"-v", filepath.Join(work, "work")+":/work:rw,exec,nosuid,nodev",
		"-v", filepath.Join(work, "SPKBUILD")+":/inputs/SPKBUILD:ro",
		"-v", filepath.Join(work, "stage")+":/stage:rw",
		"-v", filepath.Join(work, "result")+":/result:rw")
	local := filepath.Join(directory, "src")
	if info, err := os.Lstat(local); err == nil {
		if !info.IsDir() {
			return "", errors.New("src must be a directory")
		}
		args = append(args, "-v", local+":/inputs/src:ro")
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	if cache := os.Getenv("SPK_SOURCE_CACHE"); cache != "" {
		cache, err = filepath.Abs(cache)
		if err != nil {
			return "", err
		}
		if strings.ContainsAny(cache, ":\n") {
			return "", errors.New("source cache path cannot contain colons or newlines")
		}
		if info, err := os.Stat(cache); err != nil || !info.IsDir() {
			return "", errors.New("SPK_SOURCE_CACHE must point to an existing directory")
		}
		args = append(args, "-v", cache+":/inputs/cache:ro,nosuid,nodev,noexec")
	}
	if !official {
		args = append(args, "--network=none")
	}
	args = append(args, "--entrypoint=/usr/bin/bash", image, "--noprofile", "--norc", "-s", "--", strconv.FormatBool(official))
	log, err := os.CreateTemp(directory, "spk-build-*.log")
	if err != nil {
		return "", err
	}
	defer log.Close()
	cmd := exec.CommandContext(ctx, "podman", args...)
	cmd.Cancel = func() error { return cmd.Process.Signal(os.Interrupt) }
	cmd.WaitDelay = 10 * time.Second
	for _, variable := range os.Environ() {
		if !strings.HasPrefix(variable, "CONTAINERS_CONF=") && !strings.HasPrefix(variable, "CONTAINERS_CONF_OVERRIDE=") {
			cmd.Env = append(cmd.Env, variable)
		}
	}
	cmd.Env = append(cmd.Env, "CONTAINERS_CONF="+filepath.Join(work, "containers.conf"))
	cmd.Stdin = strings.NewReader(recipeScript)
	cmd.Stdout, cmd.Stderr = log, log
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("container build failed: %w (see %s)", errors.Join(err, ctx.Err()), log.Name())
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	result, err := os.OpenRoot(filepath.Join(work, "result"))
	if err != nil {
		return "", err
	}
	defer result.Close()
	meta, err := result.OpenFile("metadata", os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", err
	}
	defer meta.Close()
	info, err = meta.Stat()
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", errors.New("recipe metadata output must be a regular file")
	}
	raw, err := readLimited(meta, maxMetadata)
	if err != nil {
		return "", err
	}
	fields := strings.Split(string(raw), "\x00")
	if len(fields) != 10 || fields[9] != "" {
		return "", errors.New("invalid recipe metadata")
	}
	release, err := strconv.Atoi(fields[2])
	if err != nil {
		return "", fmt.Errorf("invalid release: %w", err)
	}
	m := metadata{Name: fields[0], Version: fields[1], Release: release,
		Architecture: fields[3], Description: fields[4], License: fields[5],
		UpstreamURL: fields[6], Depends: strings.Fields(fields[7]), BuildDepends: strings.Fields(fields[8])}
	if err := m.validate(); err != nil {
		return "", err
	}
	name, err := packStage(filepath.Join(work, "stage"), directory, m)
	if err != nil {
		return "", fmt.Errorf("could not package staged files: %w (see %s)", err, log.Name())
	}
	if os.Getenv("SPK_KEEP_BUILD_LOG") == "1" {
		return name, nil
	}
	return name, os.Remove(log.Name())
}

const recipeScript = `
set -euo pipefail
export LC_ALL=C
official=$1
if [[ $official == true ]]; then
    grep -Eq '^ID=(silen|"silen")$' /usr/lib/os-release
    if grep -q '^ID_LIKE=' /usr/lib/os-release; then
        printf 'The build image must use independent Silen\n' >&2
        exit 1
    fi
fi
readonly srcdir=/work/src builddir=/work/build pkgdir=/stage
export srcdir builddir pkgdir
mkdir "$srcdir" "$builddir"
declare -a source=() sha256sums=() noextract=() depends=() makedepends=()
. /inputs/SPKBUILD
set -euo pipefail
declare -F build >/dev/null
declare -F package >/dev/null
: "${name:?}" "${version:?}" "${release:?}" "${arch:?}" "${description:?}" "${license:?}"
for dep in "${depends[@]}" "${makedepends[@]}"; do
    if [[ ! $dep =~ ^[a-z0-9][a-z0-9+_.-]*$ ]] ||
            ! grep -Fxq -- "$dep" /usr/share/spk/build-packages; then
        printf 'Build image is missing package %s\n' "$dep" >&2
        exit 1
    fi
done
if [[ -n ${local_source:-} ]]; then
    [[ $local_source == src && -d /inputs/src ]]
    cp -a /inputs/src/. "$srcdir/"
fi
((${#source[@]} == ${#sha256sums[@]}))
for i in "${!source[@]}"; do
    [[ ${source[i]} == https://* && ${sha256sums[i]} =~ ^[a-f0-9]{64}$ ]]
    archive="/work/source.$i"
    cached="/inputs/cache/${sha256sums[i]}"
    if [[ -f $cached && ! -L $cached ]]; then
        cp -- "$cached" "$archive"
    else
        curl -fsSL --connect-timeout 30 --max-time 1800 --retry 4 --retry-max-time 3600 \
            --proto '=https' --proto-redir '=https' --output "$archive" -- "${source[i]}"
    fi
    printf '%s  %s\n' "${sha256sums[i]}" "$archive" | sha256sum -c -
    filename=${source[i]##*/}
    for raw in "${noextract[@]}"; do
        if [[ $filename == "$raw" ]]; then
            [[ $filename =~ ^[A-Za-z0-9][A-Za-z0-9._+-]*$ ]]
            [[ ! -e $srcdir/$filename && ! -L $srcdir/$filename ]]
            cp -- "$archive" "$srcdir/$filename"
            continue 2
        fi
    done
    case "${source[i]}" in
        *.zip)
            bsdtar -xf "$archive" --no-same-owner --no-same-permissions -C "$srcdir"
            ;;
        *)
            tar -xf "$archive" --no-same-owner --no-same-permissions -C "$srcdir"
            ;;
    esac
done
printf '%s\0' "$name" "$version" "$release" "$arch" "$description" "$license" \
    "${upstream_url:-}" "${depends[*]}" "${makedepends[*]}" > /result/metadata
cd "$builddir"
build
cd "$builddir"
package
`
