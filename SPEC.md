# SPK package and repository format

Draft 0. Not implemented and not a compatibility promise.

SPK supports binary packages and source builds. Source builds use Bash
SPKBUILD recipes. All packages go into one official rolling repository.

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

We want deterministic entries, `root:root` ownership and fixed timestamps. That
part isn't implemented yet.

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

Symlink and directory handling is still open. Verification must fail closed if
a file is missing, extra or different.

## Source packages

A source build starts from a Bash SPKBUILD recipe. It builds and packages a
binary `.spk` file. Source recipes live in the packages repo and follow its
`docs/SPKBUILD.md`.

## Repository index

The repository index is a plain text file named `index.txt`. Each record has
exactly eight lines in this order:

```bash
name="hello"
version="2.12.1"
release="1"
arch="x86_64"
depends="glibc"
filename="hello-2.12.1-1-x86_64.spk"
sha256="8d99142afd92576f30b0cd7cb42a8dc6809998bc5d607d88761f512e26c7db20"
url="https://github.com/SilenLinux/packages/releases/download/..."
```

A blank line separates records. The file has no comments.

Rules:

- Keys are fixed, unique and in the order shown above.
- Every line is exactly `key="value"` followed by a newline.
- Values are literal text. There are no escapes, variable expansions, command
  substitutions or shell expressions.
- Values cannot contain a double quote, backslash, control character or
  newline.
- `depends` is a space-separated list of package names. It may be empty.
- `release` is a decimal integer.
- `arch` is `x86_64`.
- `sha256` is 64 lowercase hex characters.
- `filename` is a basename, not a path.
- `url` is an absolute URL.

The index generator is a Bash script that writes literal values with `printf`.
SPK parses the index as data. It must never source the file, run it through
`eval`, or pass values to a shell.

The parser must reject malformed lines, unknown or duplicate keys, missing keys
and the wrong key order. A failed check stops the operation.

Index signing is planned as `index.txt.sig`. Until signing and verification
exist, don't treat an index as trusted.

## Paths

```text
/etc/spk/              config
/etc/spk/repos.d/      repo definitions
/var/lib/spk/          installed state
/var/cache/spk/        package cache
/var/log/spk/          logs
```

## Commands

```bash
spk get PACKAGE     # install
spk rm PACKAGE      # remove
spk ls              # list installed
spk ls -a           # list all entries
spk search PACKAGE  # search the rolling repo
spk info PACKAGE    # show metadata
spk sync            # fetch and verify the repo index
spk update          # upgrade installed packages
spk build           # build the recipe in this dir
```

The skeleton accepts these commands but returns exit code 3 with `not
implemented` for package operations. It doesn't fake success.

## Security and transactions

- Package and repository signatures must fail closed.
- No keys or signatures are generated until the real pipeline exists.
- Install, remove and update must be transactional and recoverable.
- Package files and indexes are untrusted input. Validate paths and hashes.
- One rolling repository is official. There are no public testing or stable
  channels.

Codex owns this work.
