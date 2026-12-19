# SPK package and repository format

The format is still in development. Normal installs and updates use binary
packages. Contributors will use `spk build` to build binaries from SPKBUILD
recipes in a rootless Podman container.

## Package name

```text
name-version-release-architecture.spk
```

Example: `hello-2.12.1-1-x86_64.spk`.

- `name`: lowercase package name
- `version`: upstream version
- `release`: integer, increases on rebuilds
- `architecture`: `x86_64` for now

## Package archive

`.spk` is a zstd-compressed tar:

```text
hello-2.12.1-1-x86_64.spk
├── metadata.toml
├── manifest.sha256
└── root/
    └── usr/
        ├── bin/hello
        └── share/...
```

`metadata.toml` describes the package. `manifest.sha256` lists regular files
under `root/`. `root/` mirrors the filesystem, so `/usr/bin/hello` becomes
`root/usr/bin/hello`.

The reader accepts regular files, directories and relative symlinks. Tar payload
entries use numeric ownership 0:0 and permission bits 0000 through 0777.
Absolute symlinks, links that escape the package root, hard links, device
nodes, sparse files and extended attributes are rejected. Use ordinary
directories and no symlink parents. For installation, directories must use
0755. Installed files belong to the user running SPK against the target.

## metadata.toml

Required:

- `name` (string)
- `version` (string)
- `release` (integer)
- `architecture` (string)
- `description` (string)
- `license` (string)
- `installed_size` (integer, bytes)

Optional:

- `upstream_url` (string)
- `depends` (array of strings)
- `build_depends` (array of strings)

Example:

```toml
name = "hello"
version = "2.12.1"
release = 1
architecture = "x86_64"
description = "GNU hello example program"
license = "GPL-3.0-or-later"
upstream_url = "https://www.gnu.org/software/hello/"
depends = ["glibc"]
build_depends = ["gcc", "make"]
installed_size = 65536
```

## manifest.sha256

One line per regular file under `root/`:

```text
<64-lowercase-hex-sha256><space><space><path-relative-to-root>
```

Example:

```text
9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08  usr/bin/hello
```

The manifest covers every regular file and ends each entry with a newline.
Paths are canonical UTF-8. `installed_size` is the sum of regular file
sizes. The binary SHA-256 from the signed index also covers paths, symlink
targets, modes and metadata. `spk verify` checks the archive and manifest
internally. It does not authenticate a local file.

Payload modes may contain only the ordinary read, write and execute
permission bits. Packing normalizes directory modes to 0755 and rejects
setuid, setgid and sticky bits on other entries. Verification rejects
all three bits on archive entries.

## Source packages

A source build starts from a Bash SPKBUILD recipe. It builds and packages a
binary `.spk` file. Source recipes live in the packages repo and follow its
`docs/SPKBUILD.md`.

## Repository index

The repository record data is plain text. Each record has exactly eight lines
in this order:

```bash
name="hello"
version="2.12.1"
release="1"
arch="x86_64"
depends="glibc"
filename="hello-2.12.1-1-x86_64.spk"
sha256="<binary package SHA-256>"
url="https://github.com/SilenLinux/packages/releases/download/..."
```

A blank line separates records. The file has no comments.

Rules:

- Keys are fixed, unique and in the order shown above.
- Every line is exactly `key="value"` followed by a newline.
- Values are literal text. There are no escapes, variable expansions, command
  substitutions or shell expressions.
- Values cannot contain quotes used as delimiters, backslashes, dollar signs,
  backticks or control characters.
- `depends` is a space-separated list of package names. It may be empty.
- `release` is a positive decimal integer without leading zeros.
- `arch` is `x86_64`.
- `sha256` is 64 lowercase hex characters.
- `filename` matches the package identity exactly.
- `url` is an absolute HTTPS URL without user info or fragments.

SPK parses the index as data. It never evaluates the file or passes its values
to a shell.

The parser must reject malformed lines, unknown or duplicate keys, missing keys
and the wrong key order. A failed check stops the operation.

### Signing

Publish one current `index.signed` per branch after all new binary assets
are available. The first line holds 128 lowercase hex characters for an
Ed25519 signature. The signature covers every byte after the first newline.
Main starts with `SPK1 N\n` for compatibility with existing clients.
Testing starts with `SPK2 testing N\n`. The positive decimal serial `N` has
no leading zeros and increases on every change. The header is followed by the
eight-line records above.

SPK verifies the signature and checks that the signed header matches the
requested branch. Separate caches retain the highest verified serial and
reject changed contents at the same serial. Deleting a cache removes its
serial history. New installations trust the publisher's HTTPS endpoint for
freshness. Existing main caches and signing keys carry over.

Keep the owner-only Ed25519 PKCS#8 private key outside Git and build
containers. Upload the immutable verified SPK archives first, then stage
the inventory locally.

Use `--assets LIST` to reuse archives from several release URLs in one
index. Each line contains a local archive path, a tab, and the HTTPS
directory that serves it. SPK checks these assets the same way it checks
archives from the default asset directory.

```bash
spk index "$serial" "$asset_url" "$key" --complete --previous "$main_index" ./*.spk > main.signed
spk index "$testing_serial" "$asset_url" "$key" --inherit-main main.signed --previous "$testing_index" ./*.spk > testing.signed
```

Omit `--previous` on the first signing for a branch. Complete indexes select
one newest record per name, check for missing dependencies and cycles, and
fetch and hash newly added HTTPS assets before signing. Testing inherits
main and retains newer testing versions and testing-only packages. Inherited
archives keep their signed URLs and hashes. Use a new package release for
changed archive contents.

### Versions

Compare decimal runs numerically without integer conversion. Compare other
bytes in ASCII order. A tilde sorts before every other byte and before the
end of the version. Otherwise the shorter version sorts first when one is a
prefix. If numeric runs compare equal, the full version strings break ties
in byte order. Release numbers break ties for identical versions.

## Installed state

The explicit `--root` path must point to a dedicated, unmounted directory
with a marker created by the target's owner. SPK checks ownership and
permissions on package parent directories and uses Go's confined root
operations. Package payload paths for this stage start with `usr/`, `boot/`
or `etc/`. `etc/spk` belongs to SPK. Prepare the development root as shown
in the README.

SPK records metadata, owned paths, modes and fingerprints in
`var/lib/spk/installed.json` inside the target. JSON keeps this small
database inspectable. An exclusive file lock serializes operations. The
journal and staged files share the target filesystem. Each regular file is
hashed once while it is staged. Before the journal is written, staged files
are flushed with one `syncfs` call, with a bounded parallel `fdatasync`
fallback on filesystems that do not support it. Commit flushes the touched
directories in one batch before replacing the database atomically. If an
operation stops early, the next command uses the journal and database
generation to restore the previous state or finish cleanup. This requires a
filesystem with hard links and directory sync support. The target must be
dedicated to SPK while a transaction is running.

Install refuses existing unowned files. Removal preserves edited files
under `etc/` and leaves shared directories in place. It refuses to remove
required and essential packages. Live `get`, `rm` and installed listing require root on a system with a trusted
SPK marker and independent Silen release metadata. There, SPK uses
`/etc/spk/repository.toml` and `/var/cache/spk`. Standalone queries and cache
use the user's XDG config and cache directories. The active branch is stored in `/etc/spk/branch`. The system caches main
at `/var/cache/spk/index.signed` and testing at
`/var/cache/spk/testing-index.signed`. Name-based upgrades use the
same transaction journal as installs. Kernel and initramfs lifecycle
management is pending. To package a staged tree, run
`spk pack METADATA.toml ROOT`. It generates the regular file manifest,
calculates installed size and validates the resulting archive.

## Self-update release format

Official SPK releases are published at
`https://github.com/SilenLinux/spk/releases`. The latest stable release
provides these assets:

- `spk-linux-x86_64`: static x86_64 SPK executable.
- `spk-update.json`: signed release manifest.
- `spk-update.json.sig`: detached raw Ed25519 signature over the exact
  manifest bytes.
- `spk-linux-x86_64.sha256`: conventional SHA-256 checksum file.
- `spk-bootstrap.sh`, `spk-bootstrap.sh.sig` and
  `spk-bootstrap.sh.sha256`: one-time bootstrap script and verification data.
- `spk-release-key.pub`: public release verification key.

The manifest has `version`, `architecture`, `filename`, `sha256`, `size`,
`bootstrap_filename`, `bootstrap_sha256`, `bootstrap_size` and `key_id`.
The version is strict `major.minor.patch` without prerelease suffixes.
The tag is `v` plus that version. The embedded release key is
`silen-spk-release-2026` with raw public key
`ef398b646071d6db36623e79d2f9465855a7d1420890749b5333818ad15d309c`.
The private key stays outside Git in an owner-only file.

`spk up` and `spk self-update` use the GitHub latest-release endpoint, reject
drafts, prereleases and downgrades, verify the detached manifest signature
with the embedded key, verify the binary size and SHA-256 while downloading,
take the transaction lock, keep `/var/lib/spk/self-update/spk.backup`, replace
the resolved installed executable atomically and run it with `--version` to
validate the update. Failed validation restores the backup. Temporary files
are removed on errors or interruption.

When the resolved installed executable is `/usr/libexec/spk/spk`, self-update
also installs the same validated binary atomically at `/usr/bin/spk`. A
missing `/usr/bin/spk` is created with the installed executable's ownership
and mode, and an existing regular file keeps its own ownership and mode. An
existing symlink that resolves to the executable is left unchanged; any
other target at `/usr/bin/spk` is refused. When SPK is already at the latest
version, this synchronization still runs so older image copies of
`/usr/bin/spk` are replaced. Failure restores the previous `/usr/bin/spk`
and the primary executable.
