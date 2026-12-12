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
	directory, err := url.Parse(base)
	if err != nil || !httpsURL(base) || directory.RawQuery != "" || directory.ForceQuery {
		return errors.New("asset directory must be an absolute HTTPS URL")
	}
	if strings.ContainsAny(base, "$`") {
		return errors.New("asset directory contains characters forbidden in the index")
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
	var records []record
	seen := map[string]bool{}
	if archives[0] == "--previous" {
		if len(archives) < 3 {
			return errors.New("--previous requires a signed index and new archives")
		}
		prior, err := readIndex(archives[1], key.Public().(ed25519.PublicKey))
		if err != nil {
			return fmt.Errorf("previous index: %w", err)
		}
		if serial <= prior.Serial {
			return errors.New("repository serial must increase")
		}
		records = prior.Records
		for _, r := range records {
			seen[r.Filename] = true
		}
		archives = archives[2:]
	}
	slices.Sort(archives)
	for _, archive := range archives {
		r, err := indexPackage(directory, archive)
		if err != nil {
			return fmt.Errorf("%s: %w", archive, err)
		}
		if seen[r.Filename] {
			return fmt.Errorf("duplicate archive %q", r.Filename)
		}
		seen[r.Filename] = true
		records = append(records, r)
	}
	var content bytes.Buffer
	fmt.Fprintf(&content, "SPK1 %d\n", serial)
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
	for _, r := range records {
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
