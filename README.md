# spk

Silen's package manager. It's written in Go and uses the standard library where
practical.

Status: CLI skeleton. The commands parse, but package operations print
`not implemented` and exit 3. Nothing can be built, installed or verified yet.

The old C++/CMake skeleton was removed when SPK moved to Go. It remains in Git
history.

See [SPEC.md](SPEC.md) for the package and repository index format.

## Build

```bash
mkdir -p out
go build -o out/spk .
./out/spk help
go vet ./...
```

## Commands

```bash
spk get PACKAGE
spk rm PACKAGE
spk ls
spk ls -a
spk search PACKAGE
spk info PACKAGE
spk sync
spk update
spk build
```

## Layout

```text
spk/
├── main.go       command line entry point
├── go.mod
├── SPEC.md
├── README.md
└── AGENTS.md
```

## Scope

Codex owns the real implementation: `.spk` archives, metadata, dependencies,
installs, one rolling repository, index parsing, sync, source builds and
signatures. Keep it small and don't add frameworks.
