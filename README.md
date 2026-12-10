# spk

Silen's package manager. It's C++20 with CMake.

Status: skeleton. The CLI parses commands, but package operations print
`not implemented` and exit 3. Nothing can be built, installed or verified yet.

See [SPEC.md](SPEC.md) for the draft format.

## Build

```bash
cmake -S . -B build -G Ninja
cmake --build build
ctest --test-dir build --output-on-failure
./build/spk help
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
├── src/          CLI entry point
├── include/spk/  headers
├── tests/        CLI smoke test
├── CMakeLists.txt
└── SPEC.md
```

## Scope

Codex owns the real implementation: archive handling, metadata, dependencies,
installs, repo sync, signatures and locking.
