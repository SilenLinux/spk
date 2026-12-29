# SPK

SPK is the package manager for Silen Linux. It can check packages and query
signed repositories from other x86_64 Linux distros.

Build it with Go 1.25 or newer.

```bash
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o spk .
./spk --help
go test ./...
```

