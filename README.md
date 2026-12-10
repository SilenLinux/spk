# spk

The native package manager for Silen Linux 2.0, written in modern C++ with
CMake.

> **Status: skeleton.** The CLI parses commands but package operations exit
> with `not implemented` (exit code 3). No package can be built, installed, or
> verified yet.

See [SPEC.md](SPEC.md) for the draft package format and metadata.

## Build

```bash
cmake -S . -B build -G Ninja
cmake --build build
ctest --test-dir build --output-on-failure
./build/spk help
```

## Command interface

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
├── src/          CLI entry point
├── include/spk/  public headers
├── tests/        CLI smoke test
├── CMakeLists.txt
└── SPEC.md
```

## Scope

OpenCode created only the project skeleton and format draft. The real
implementation — archive handling, metadata parsing, dependency resolution,
install/remove/update transactions, repository sync, signatures, and locking —
is Codex-owned.
