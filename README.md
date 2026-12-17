# SPK

SPK is the package manager for Silen Linux. It can check packages and query
signed repositories from other x86_64 Linux distros.

Build it with Go 1.25 or newer.

```bash
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o spk .
./spk --help
go test ./...
```

To try installation in a disposable directory, use an existing `.spk`
archive and install its dependencies first.

```bash
target=$(mktemp -d)
mkdir -p "$target/etc/spk" "$target/var/lib"
printf '%s\n' silen-independent1 > "$target/etc/spk/root"
./spk verify ./hello-2.12.1-1-x86_64.spk
./spk --root "$target" get ./hello-2.12.1-1-x86_64.spk
./spk --root "$target" ls
./spk --root "$target" rm hello
```

For repository access, set the index HTTPS `url` and the maintainer's hex
Ed25519 `public_key` in `~/.config/spk/repository.toml` or
`$XDG_CONFIG_HOME/spk/repository.toml`. Then run `spk sync` and
`spk search hello`. With a synced index, `spk --root "$target" get hello`
resolves and installs dependencies too.

On independent Silen, run `spk branch` to see the active branch. Main is
the default. Use `sudo spk branch testing` or `sudo spk branch main` to
change it, then use `sudo spk sync` to refresh that branch's signed
index. Search, info and `ls -a` can read it as a regular user.

`sudo spk get firefox --branch testing` resolves that request using
testing and leaves the active branch selection in place. `sudo spk update`
upgrades from the synced active branch. SPK refuses automatic downgrades and
holds kernel upgrades until the boot files can be updated together. Edited
configuration is preserved if the upstream file is unchanged. If both versions
changed, reconcile the local configuration before retrying.

Older Silen installations can install the `spk` package and run
`sudo spk-next update` to use the current updater alongside the copy
provided by the installation image. SPK transfers ownership of the old
combined audio payload to its split packages in one update transaction.

See [SPEC.md](SPEC.md) for the formats and signing workflow.

Use `spk pack METADATA.toml ROOT` to package an already staged filesystem.
See the metadata fields in [SPEC.md](SPEC.md). SPK calculates the installed
size and checks the finished archive.

For a recipe build, set `SPK_BUILD_IMAGE` to the verified digest of
`ghcr.io/silenlinux/build` and run `spk build` next to `SPKBUILD`.
It runs the recipe as a regular user inside rootless Podman and writes a
verified binary package in the recipe directory. On failure it keeps a
build log there. Set `SPK_KEEP_BUILD_LOG=1` to keep successful logs as well.
Set `SPK_SOURCE_CACHE` to a directory of source archives named by their
SHA-256 digests to reuse downloads. SPK mounts the cache read-only and
verifies each archive against the recipe before unpacking it.
For raw upstream release files, list the download's basename in
`noextract`. SPK verifies the checksum and copies the file into `srcdir`.
The image must contain the recipe's dependencies. SPK checks
them against `/usr/share/spk/build-packages` before compiling. The official
image and automatic build dependency provisioning are still in development.

On a terminal, `get`, `rm`, `sync` and `build` show the current step.
Download percentages refer to the current archive when the server gives
its length. The byte counter includes all downloads in the transaction.
Cached packages add zero network bytes. SPK reports installed size after
checking the package manifests. The signed index does not carry sizes.

Use `spk --plain COMMAND` for script-friendly output on a terminal. SPK
uses plain output automatically when either output stream is redirected,
in CI, or with `TERM=dumb`. Set `NO_COLOR` to keep the indicator without
color. SPK uses ASCII on the Linux console and outside UTF-8 locales.
