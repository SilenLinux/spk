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

Publish a single `index.signed` file after all referenced binary assets are
available. The first line holds 128 hex characters for an Ed25519 signature.
The signature covers every byte after the first newline. The signed data
starts with `SPK1 N\n`, where `N` is a positive decimal serial without leading
zeros, then the records. An empty index ends directly after the header.
Increase the serial with every content change.

SPK uses the configured public key and verifies the signature before parsing
the records. It saves the complete verified file with an atomic rename and
rejects lower serials and changes at a cached serial. This state only applies
while the cache is present. Fresh clients depend on the trusted HTTPS
publisher for freshness. Key rotation is still pending.

Upload the verified binaries from the Silen build first. On the signing
machine, provide the private Ed25519 key as a PKCS#8 PEM file. Keep that
file outside Git and the recipe containers.

```bash
spk index "$serial" "$asset_directory_url" "$signing_key_file" ./*.spk > index.signed.new
```

For the first index, pass all archives. For later releases add
`--previous index.signed` before the new archives. SPK checks the previous
signature with the same key, requires a higher serial and rejects repeated
filenames. Older records keep their original URLs. The command checks each
local archive, then downloads and hashes the matching HTTPS release asset.
It writes the signed index only after every asset has been verified. Upload
the finished index to the repository URL after the command succeeds.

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
journal and staged files share the target filesystem. The database is
replaced atomically after file changes have been synced. If an operation
stops early, the next command uses the journal and database generation to
restore the previous state or finish cleanup. This requires a filesystem
with hard links and directory sync support. The target must be dedicated
to SPK while a transaction is running.

Install refuses existing unowned files. Removal preserves edited files
under `etc/` and leaves shared directories in place. It refuses to remove
required and essential packages. Live `get`, `rm` and installed listing require root on a system with a trusted
SPK marker and independent Silen release metadata. There, SPK uses
`/etc/spk/repository.toml` and `/var/cache/spk`. Standalone queries and cache
use the user's XDG config and cache directories. Upgrades and expanded
filesystem metadata are pending. To package a staged tree, run
`spk pack METADATA.toml ROOT`. It generates the regular file manifest,
calculates installed size and validates the resulting archive.
