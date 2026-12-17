package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
)

func writeIndex(serialText, base, keyFile string, archives []string, output io.Writer) error {
	serial, err := strconv.ParseUint(serialText, 10, 64)
	if err != nil || serial == 0 || strconv.FormatUint(serial, 10) != serialText {
		return errors.New("index serial must be a positive decimal integer")
	}
	directory, err := assetDirectory(base)
	if err != nil {
		return err
	}

	info, err := os.Lstat(keyFile)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return errors.New("signing key must be an owner-only regular file")
	}
	raw, err := readBoundedFile(keyFile, maxMetadata)
	if err != nil {
		return err
	}
	defer clear(raw)
	block, rest := pem.Decode(raw)
	if block == nil || block.Type != "PRIVATE KEY" || len(bytes.TrimSpace(rest)) != 0 {
		return errors.New("expected a PKCS#8 PEM signing key")
	}
	defer clear(block.Bytes)
	privateKey, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return errors.New("invalid PKCS#8 signing key")
	}
	key, ok := privateKey.(ed25519.PrivateKey)
	if !ok {
		return errors.New("expected an Ed25519 signing key")
	}
	defer clear(key)
	branch := "main"
	var previous, mainIndex, assetsFile string
	complete := false
	for len(archives) > 0 && strings.HasPrefix(archives[0], "--") {
		option := archives[0]
		archives = archives[1:]
		if option == "--complete" {
			complete = true
			continue
		}
		if len(archives) == 0 {
			return fmt.Errorf("%s requires an argument", option)
		}
		value := archives[0]
		archives = archives[1:]
		switch option {
		case "--previous":
			previous = value
		case "--inherit-main":
			mainIndex = value
			branch = "testing"
			complete = true
		case "--assets":
			assetsFile = value
		default:
			return fmt.Errorf("unknown index option %s", option)
		}
	}
	publicKey := key.Public().(ed25519.PublicKey)
	var records []record
	load := func(file, expectedBranch string) ([]record, error) {
		raw, err := readBoundedFile(file, maxIndex)
		if err != nil {
			return nil, err
		}
		idx, err := verifyIndexForBranch(raw, publicKey, expectedBranch)
		if err != nil {
			return nil, err
		}
		if serial <= idx.Serial {
			return nil, fmt.Errorf("repository serial must increase (%d is not higher than %s serial %d)", serial, expectedBranch, idx.Serial)
		}
		return idx.Records, nil
	}
	if mainIndex != "" {
		records, err = load(mainIndex, "main")
		if err != nil {
			return fmt.Errorf("main index: %w", err)
		}
	}
	if previous != "" {
		prior, err := load(previous, branch)
		if err != nil {
			return fmt.Errorf("previous index: %w", err)
		}
		records = append(records, prior...)
	}
	seen := map[string]string{}
	for _, r := range records {
		if digest, exists := seen[r.Filename]; exists && digest != r.SHA256 {
			return fmt.Errorf("signed inventories disagree on archive %s", r.Filename)
		}
		seen[r.Filename] = r.SHA256
	}
	var additions []record
	type asset struct {
		archive string
		base    *url.URL
	}
	assets := make([]asset, 0, len(archives))
	for _, archive := range archives {
		assets = append(assets, asset{archive, directory})
	}
	if assetsFile != "" {
		data, err := readBoundedFile(assetsFile, maxIndex)
		if err != nil {
			return err
		}
		for i, line := range strings.Split(strings.TrimSuffix(string(data), "\n"), "\n") {
			archive, base, ok := strings.Cut(line, "\t")
			if !ok || archive == "" || strings.Contains(base, "\t") {
				return fmt.Errorf("invalid asset list line %d", i+1)
			}
			directory, err := assetDirectory(base)
			if err != nil {
				return fmt.Errorf("asset list line %d: %w", i+1, err)
			}
			assets = append(assets, asset{archive, directory})
		}
	}
	slices.SortFunc(assets, func(a, b asset) int { return strings.Compare(a.archive, b.archive) })
	for _, asset := range assets {
		r, err := indexPackage(asset.base, asset.archive)
		if err != nil {
			return fmt.Errorf("%s: %w", asset.archive, err)
		}
		if digest, exists := seen[r.Filename]; exists {
			if complete && digest == r.SHA256 {
				continue
			}
			return fmt.Errorf("duplicate archive %q; use a new release for changed content", r.Filename)
		}
		seen[r.Filename] = r.SHA256
		additions = append(additions, r)
	}
	records = append(records, additions...)
	if len(records) == 0 {
		return errors.New("repository inventory is empty")
	}
	if complete {
		latest := newestRecords(records)
		records = records[:0]
		for _, r := range latest {
			records = append(records, r)
		}
		slices.SortFunc(records, func(a, b record) int { return strings.Compare(a.Name, b.Name) })
		if err := validateInventory(records, latest); err != nil {
			return err
		}
	}
	var content bytes.Buffer
	if branch == "testing" {
		fmt.Fprintf(&content, "SPK2 testing %d\n", serial)
	} else {
		fmt.Fprintf(&content, "SPK1 %d\n", serial)
	}
	for i, r := range records {
		if i != 0 {
			content.WriteByte('\n')
		}
		fmt.Fprintf(&content, "name=%q\nversion=%q\nrelease=\"%d\"\narch=%q\ndepends=%q\nfilename=%q\nsha256=%q\nurl=%q\n",
			r.Name, r.Version, r.Release, r.Architecture, strings.Join(r.Depends, " "), r.Filename, r.SHA256, r.URL)
		if content.Len()+2*ed25519.SignatureSize+1 > maxIndex {
			return errors.New("repository index exceeds size limit")
		}
	}
	toVerify := records
	if complete {
		toVerify = additions
	}
	for _, r := range toVerify {
		if _, err := downloadPackage(context.Background(), r, io.Discard, nil); err != nil {
			return fmt.Errorf("%s: %w", r.Filename, err)
		}
	}

	signature := ed25519.Sign(key, content.Bytes())
	signed := fmt.Appendf(nil, "%x\n%s", signature, content.Bytes())
	if _, err := verifyIndex(signed, key.Public().(ed25519.PublicKey)); err != nil {
		return err
	}
	_, err = output.Write(signed)
	return err
}

func assetDirectory(base string) (*url.URL, error) {
	directory, err := url.Parse(base)
	if err != nil || !httpsURL(base) || directory.RawQuery != "" || directory.ForceQuery {
		return nil, errors.New("asset directory must be an absolute HTTPS URL")
	}
	if strings.ContainsAny(base, "$`") {
		return nil, errors.New("asset directory contains characters forbidden in the index")
	}
	return directory, nil
}

func validateInventory(records []record, latest map[string]record) error {
	seen := map[string]bool{}
	active := map[string]bool{}
	var visit func(string) error
	visit = func(name string) error {
		if active[name] {
			return fmt.Errorf("repository dependency cycle at %s", name)
		}
		if seen[name] {
			return nil
		}
		active[name] = true
		for _, dep := range latest[name].Depends {
			if _, ok := latest[dep]; !ok {
				return fmt.Errorf("%s requires %s, which is absent from the complete inventory", name, dep)
			}
			if err := visit(dep); err != nil {
				return err
			}
		}
		delete(active, name)
		seen[name] = true
		return nil
	}
	for _, r := range records {
		if err := visit(r.Name); err != nil {
			return err
		}
	}
	return nil
}

func indexPackage(directory *url.URL, archive string) (record, error) {
	var r record
	f, err := os.OpenFile(archive, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return r, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return r, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxDownload {
		return r, errors.New("expected a regular package archive within the download size limit")
	}
	hash := sha256.New()
	input := &io.LimitedReader{R: io.TeeReader(f, hash), N: maxDownload + 1}
	r.metadata, err = readPackage(input)
	if err != nil {
		return r, err
	}
	if input.N <= 0 {
		return r, errors.New("package archive exceeds the download size limit")
	}
	r.Filename = r.metadata.filename()
	if filepath.Base(archive) != r.Filename {
		return r, fmt.Errorf("package filename must be %q", r.Filename)
	}
	r.SHA256 = fmt.Sprintf("%x", hash.Sum(nil))
	r.URL = directory.JoinPath(r.Filename).String()
	return r, nil
}
