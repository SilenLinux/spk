#!/bin/sh
set -eu

if [ "$#" -ne 5 ]; then
    echo "usage: $0 VERSION BINARY BOOTSTRAP KEY.pem OUTPUT_DIR" >&2
    exit 2
fi
version=$1
binary=$2
bootstrap=$3
key=$4
out=$5
key_id="silen-spk-release-2026"
filename="spk-linux-x86_64"
bootstrap_name="spk-bootstrap.sh"

printf '%s\n' "$version" | grep -Eq '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$' || {
    echo "release version must be strict major.minor.patch" >&2
    exit 1
}
if [ "$(stat -c %a "$key")" != "600" ] || [ "$(stat -c %u "$key")" != "$(id -u)" ]; then
    echo "release key must be an owner-only mode 600 regular file" >&2
    exit 1
fi

mkdir -p "$out"
cp "$binary" "$out/$filename"
cp "$bootstrap" "$out/$bootstrap_name"
chmod 755 "$out/$filename" "$out/$bootstrap_name"
openssl pkey -in "$key" -pubout -out "$out/spk-release-key.pub"

binary_sha=$(sha256sum "$out/$filename" | cut -d ' ' -f 1)
binary_size=$(stat -c %s "$out/$filename")
bootstrap_sha=$(sha256sum "$out/$bootstrap_name" | cut -d ' ' -f 1)
bootstrap_size=$(stat -c %s "$out/$bootstrap_name")
printf '%s  %s\n' "$binary_sha" "$filename" > "$out/$filename.sha256"
printf '%s  %s\n' "$bootstrap_sha" "$bootstrap_name" > "$out/$bootstrap_name.sha256"

cat > "$out/spk-update.json" <<EOF
{
  "version": "$version",
  "architecture": "x86_64",
  "filename": "$filename",
  "sha256": "$binary_sha",
  "size": $binary_size,
  "bootstrap_filename": "$bootstrap_name",
  "bootstrap_sha256": "$bootstrap_sha",
  "bootstrap_size": $bootstrap_size,
  "key_id": "$key_id"
}
EOF

openssl pkeyutl -sign -rawin -inkey "$key" -in "$out/spk-update.json" -out "$out/spk-update.json.sig"
openssl pkeyutl -sign -rawin -inkey "$key" -in "$out/$bootstrap_name" -out "$out/$bootstrap_name.sig"
openssl pkeyutl -verify -pubin -inkey "$out/spk-release-key.pub" -rawin \
    -in "$out/spk-update.json" -sigfile "$out/spk-update.json.sig" >/dev/null
openssl pkeyutl -verify -pubin -inkey "$out/spk-release-key.pub" -rawin \
    -in "$out/$bootstrap_name" -sigfile "$out/$bootstrap_name.sig" >/dev/null
printf '%s\n' "$out"
