# SPK package format

Draft 0. Not implemented and not a compatibility promise.

## Name

```text
name-version-release-architecture.spk
```

Example: `hello-2.12.1-1-x86_64.spk`.

- `name`: lowercase package name
- `version`: upstream version
- `release`: integer, increases on rebuilds
- `architecture`: `x86_64` for now

## Archive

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

`provides`, `conflicts` and `replaces` are left for a later draft.

## manifest.sha256

One line per regular file under `root/`:

```text
<64-lowercase-hex-sha256><space><space><path-relative-to-root/>
```

Example:

```text
9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08  usr/bin/hello
```

Symlink and directory handling is still open. Verification must fail closed if
a file is missing, extra or different.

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
spk search PACKAGE  # search repos
spk info PACKAGE    # show metadata
spk sync            # refresh repo indexes
spk update          # upgrade installed packages
spk build           # build the recipe in this dir
```

The skeleton accepts these commands but returns exit code 3 with `not
implemented` for package operations. It doesn't fake success.

## Security and transactions

- Package and repo signatures must fail closed.
- No keys or signatures are generated until the real pipeline exists.
- Install, remove and update must be transactional and recoverable.
- Repo indexes ship separately from package archives.

Codex owns this work.
