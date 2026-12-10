# spk

SPK is the binary package manager for Silen Linux. It can also read a signed
repository and verify package archives on other Linux distributions.

## Compile

Use Go 1.25 or newer on x86_64 Linux.

```bash
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o spk .
./spk --version
go test ./...
```

The executable is statically linked. There is no official binary release yet.

## Try it in a disposable root

Use an absolute directory owned by your user. The root marker is an explicit
opt-in for development roots. Never create it in a running system.

```bash
target=$(mktemp -d)
mkdir -p "$target/etc/spk" "$target/var/lib"
printf '%s\n' silen-independent1 > "$target/etc/spk/root"
./spk verify ./hello-2.12.1-1-x86_64.spk
./spk --root "$target" get ./hello-2.12.1-1-x86_64.spk
./spk --root "$target" ls
./spk --root "$target" rm hello
```

The local package must already exist and its dependencies must be installed.
The tests generate disposable packages and roots. They cover installation,
removal, recovery, edited configuration files and conflicts.

## Repository

Place the HTTPS URL and the maintainer's hex Ed25519 public key in
`~/.config/spk/repository.toml` or `$XDG_CONFIG_HOME/spk/repository.toml`.
The URL points to the signed index described in [SPEC.md](SPEC.md).

```toml
url = "https://example.org/index.signed"
public_key = "<64 hexadecimal characters>"
```

Run `spk sync`, then use `spk ls -a`, `spk search hello` or `spk info hello`.
Use `spk --root "$target" get hello` to install a binary and its dependencies.
The repository tests run a local HTTPS server and create a fresh key for each
test. The official rolling repository and signing key are pending.

SPK refuses live-root installs and removals. Upgrades and rootless Podman
recipe builds are pending.
