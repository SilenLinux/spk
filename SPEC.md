# SPK Package Format — Draft 0

Status: **draft, not implemented**. This document defines the proposed format
for Silen Linux 2.0. It is not a compatibility promise and no package tooling
is functional yet.

## Artifact naming

```text
<name>-<version>-<release>-<architecture>.spk
```

Example: `hello-2.12.1-1-x86_64.spk`.

- `name`: lowercase package name
- `version`: upstream version
- `release`: positive integer incremented for rebuilds of the same version
- `architecture`: currently `x86_64`

## Container format

`.spk` is a Zstandard-compressed tar archive:

```text
hello-2.12.1-1-x86_64.spk
├── metadata.toml
├── manifest.sha256
└── root/
    └── usr/
        ├── bin/hello
        └── share/...
```

- `metadata.toml` describes the package.
- `manifest.sha256` lists regular files under `root/`.
- `root/` mirrors the target filesystem; absolute paths are represented
  without the leading slash (for example `root/usr/bin/hello`).
- Archive entries are created in a deterministic order and with normalized
  ownership (`root:root`) and timestamps. Exact normalization is pending
  implementation.

## metadata.toml

Proposed fields:

| Field | Type | Required | Meaning |
| --- | --- | --- | --- |
| `name` | string | yes | Package name |
| `version` | string | yes | Upstream version |
| `release` | integer | yes | Package release number |
| `architecture` | string | yes | `x86_64` |
| `description` | string | yes | One-line summary |
| `license` | string | yes | SPDX expression |
| `upstream_url` | string | no | Upstream project URL |
| `depends` | array of strings | no | Runtime dependencies |
| `build_depends` | array of strings | no | Build-time dependencies |
| `installed_size` | integer | yes | Installed size in bytes |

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

Additional fields (`provides`, `conflicts`, `replaces`) are intentionally left
for a later draft.

## manifest.sha256

One line per regular file under `root/`:

```text
<64-lowercase-hex-sha256><space><space><path-relative-to-root/>
```

Example:

```text
9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08  usr/bin/hello
```

Symlink and directory handling is still open. Package verification must fail
closed on missing, extra, or mismatched files.

## Installed filesystem locations

```text
/etc/spk/              configuration
/etc/spk/repos.d/      repository definitions
/var/lib/spk/          installed package database and state
/var/cache/spk/        downloaded package cache
/var/log/spk/          operation logs
```

## Command interface

```bash
spk get PACKAGE     # install a package
spk rm PACKAGE      # remove an installed package
spk ls              # list installed packages
spk ls -a           # include all versions/entries as defined later
spk search PACKAGE  # search repository indexes
spk info PACKAGE    # show package metadata
spk sync            # refresh repository indexes
spk update          # upgrade installed packages
spk build           # build the recipe in the current directory
```

The current skeleton accepts these commands but returns exit code 3 with
`not implemented` for all package operations. It does not fake success.

## Security and transactions (planned)

- Package and repository signature verification must fail closed.
- No signatures or keys are generated or published until the real pipeline
  exists.
- Install/remove/update must be transactional and recoverable.
- Repository indexes will be distributed separately from package archives.

These items are Codex-owned work.
