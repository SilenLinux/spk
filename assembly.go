package main

import (
	"archive/tar"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
)

func assemblyPlan(archives []string, output io.Writer) error {
	type candidate struct {
		meta metadata
		file string
		hash string
	}
	selected := map[string]candidate{}
	owners := map[string]string{}
	directories := map[string]string{}
	scanned := map[string]bool{}
	var names []string
	for _, archive := range archives {
		if scanned[archive] {
			continue
		}
		scanned[archive] = true
		f, err := os.Open(archive)
		if err != nil {
			return err
		}
		hash := sha256.New()
		files := map[string]bool{}
		dirs := map[string]bool{}
		m, err := scanPackage(io.TeeReader(f, hash), func(h *tar.Header, name string, content io.Reader) (string, error) {
			for dir := path.Dir(name); dir != "."; dir = path.Dir(dir) {
				dirs[dir] = true
			}
			if h.Typeflag == tar.TypeDir {
				if h.Mode != 0755 {
					return "", fmt.Errorf("directory %q must have mode 0755", name)
				}
				dirs[name] = true
			} else {
				if !ownedPath(name) {
					return "", fmt.Errorf("reserved package path %q", name)
				}
				files[name] = true
			}
			hash := sha256.New()
			if _, err := io.Copy(hash, content); err != nil {
				return "", err
			}
			return fmt.Sprintf("%x", hash.Sum(nil)), nil
		})
		f.Close()
		if err != nil {
			return fmt.Errorf("%s: %w", archive, err)
		}
		if filepath.Base(archive) != m.filename() {
			return fmt.Errorf("%s: expected filename %s", archive, m.filename())
		}
		digest := fmt.Sprintf("%x", hash.Sum(nil))
		if prior, exists := selected[m.Name]; exists {
			if prior.meta.filename() != m.filename() || prior.hash != digest {
				return fmt.Errorf("conflicting archives for %s: %s and %s", m.Name, prior.file, archive)
			}
			continue
		}
		for file := range files {
			if owner, ok := owners[file]; ok {
				return fmt.Errorf("%s and %s both own %s", owner, m.Name, file)
			}
			if owner, ok := directories[file]; ok {
				return fmt.Errorf("%s owns %s as a file, but %s needs a directory", m.Name, file, owner)
			}
			owners[file] = m.Name
		}
		for dir := range dirs {
			if owner, ok := owners[dir]; ok {
				return fmt.Errorf("%s owns %s as a file, but %s needs a directory", owner, dir, m.Name)
			}
			directories[dir] = m.Name
		}
		names = append(names, m.Name)
		selected[m.Name] = candidate{m, archive, digest}
	}

	const visiting, done = 1, 2
	seen := map[string]int{}
	var ordered []string
	var visit func(string) error
	visit = func(name string) error {
		switch seen[name] {
		case visiting:
			return fmt.Errorf("dependency cycle involving %s", name)
		case done:
			return nil
		}
		seen[name] = visiting
		p := selected[name]
		for _, dep := range p.meta.Depends {
			if _, ok := selected[dep]; !ok {
				return fmt.Errorf("%s requires missing package %s", name, dep)
			}
			if err := visit(dep); err != nil {
				return err
			}
		}
		seen[name] = done
		ordered = append(ordered, p.file)
		return nil
	}
	for _, name := range names {
		if err := visit(name); err != nil {
			return err
		}
	}
	for _, archive := range ordered {
		if _, err := fmt.Fprintln(output, archive); err != nil {
			return err
		}
	}
	return nil
}
