package main

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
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
