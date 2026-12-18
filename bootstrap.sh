#!/bin/sh
set -eu

BASE="https://github.com/SilenLinux/spk/releases/latest/download"
RELEASE_KEY="ef398b646071d6db36623e79d2f9465855a7d1420890749b5333818ad15d309c"
PUBKEY_PEM="-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEA7zmLZGBx1ts2Yj550vlGWFWn0UIIkHSbUzOBitFdMJw=
-----END PUBLIC KEY-----"

if [ "$(id -u)" -ne 0 ]; then
    echo "spk bootstrap: run this script as root" >&2
    exit 1
fi
if [ "$(uname -m)" != "x86_64" ]; then
    echo "spk bootstrap: only x86_64 is supported" >&2
    exit 1
fi
for tool in curl openssl sha256sum mktemp; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "spk bootstrap: missing $tool" >&2
        exit 1
    fi
done

tmp=""
install_tmp=""
installed=0
cleanup() {
    if [ -n "$install_tmp" ] && [ "$installed" -eq 0 ]; then
        rm -f "$install_tmp"
    fi
    if [ -n "$tmp" ]; then
        rm -rf "$tmp"
    fi
}
trap cleanup EXIT HUP INT TERM

tmp=$(mktemp -d /tmp/spk-bootstrap.XXXXXX)
chmod 700 "$tmp"
printf '%s\n' "$PUBKEY_PEM" > "$tmp/release-key.pub"

echo "Fetching signed SPK release metadata"
curl -fsSL --proto '=https' --proto-redir '=https' --retry 3 --retry-delay 2 \
    "$BASE/spk-update.json" -o "$tmp/spk-update.json"
curl -fsSL --proto '=https' --proto-redir '=https' --retry 3 --retry-delay 2 \
    "$BASE/spk-update.json.sig" -o "$tmp/spk-update.json.sig"

if ! openssl pkeyutl -verify -pubin -inkey "$tmp/release-key.pub" -rawin \
    -in "$tmp/spk-update.json" -sigfile "$tmp/spk-update.json.sig" >/dev/null 2>&1; then
    echo "spk bootstrap: release metadata signature is invalid" >&2
    exit 1
fi

field() {
    sed -n 's/^[[:space:]]*"'"$1"'":[[:space:]]*"\([^"]*\)".*$/\1/p' "$tmp/spk-update.json" | head -n 1
}
version=$(field version)
arch=$(field architecture)
filename=$(field filename)
sha256=$(field sha256)

if ! printf '%s\n' "$version" | grep -Eq '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$'; then
    echo "spk bootstrap: refusing prerelease or invalid version" >&2
    exit 1
fi
if [ "$arch" != "x86_64" ] || [ "$filename" != "spk-linux-x86_64" ]; then
    echo "spk bootstrap: release metadata is not for x86_64 SPK" >&2
    exit 1
fi
if ! printf '%s\n' "$sha256" | grep -Eq '^[0-9a-f]{64}$'; then
    echo "spk bootstrap: invalid checksum in release metadata" >&2
    exit 1
fi
echo "Verified release metadata for spk $version ($RELEASE_KEY)"

echo "Downloading spk $version"
curl -fsSL --proto '=https' --proto-redir '=https' --retry 3 --retry-delay 2 \
    "$BASE/$filename" -o "$tmp/$filename"
if ! printf '%s  %s\n' "$sha256" "$tmp/$filename" | sha256sum -c - >/dev/null; then
    echo "spk bootstrap: downloaded binary does not match the signed SHA-256" >&2
    exit 1
fi

if [ -L /usr/bin/spk ]; then
    target=$(readlink -f /usr/bin/spk)
elif [ -f /usr/bin/spk ]; then
    target=/usr/bin/spk
elif [ -f /usr/libexec/spk/spk ]; then
    target=/usr/libexec/spk/spk
else
    target=/usr/bin/spk
fi
case "$target" in
    /usr/bin/spk|/usr/libexec/spk/spk) ;;
    *)
        echo "spk bootstrap: refusing unexpected executable path $target" >&2
        exit 1
        ;;
esac
if [ -e "$target" ] && [ ! -f "$target" ]; then
    echo "spk bootstrap: $target is not a regular file" >&2
    exit 1
fi

mkdir -p /var/lib/spk /var/lib/spk/self-update
chmod 700 /var/lib/spk /var/lib/spk/self-update
if command -v flock >/dev/null 2>&1; then
    (umask 077; : >> /var/lib/spk/lock)
    chmod 600 /var/lib/spk/lock
    exec 9>>/var/lib/spk/lock
    flock 9
fi

dir=$(dirname "$target")
mkdir -p "$dir"
if [ -f "$target" ]; then
    cp -p "$target" /var/lib/spk/self-update/spk.backup.tmp
    mv -f /var/lib/spk/self-update/spk.backup.tmp /var/lib/spk/self-update/spk.backup
    sync
fi

install_tmp=$(mktemp "$dir/.spk-bootstrap.XXXXXX")
cp "$tmp/$filename" "$install_tmp"
chown 0:0 "$install_tmp"
chmod 755 "$install_tmp"
sync
mv -f "$install_tmp" "$target"
installed=1
sync

check_version=$("$target" --version 2>/dev/null | head -n 1 || true)
if [ "$check_version" != "spk $version" ]; then
    echo "spk bootstrap: new binary failed validation" >&2
    if [ -f /var/lib/spk/self-update/spk.backup ]; then
        restore=$(mktemp "$dir/.spk-restore.XXXXXX")
        cp -p /var/lib/spk/self-update/spk.backup "$restore"
        mv -f "$restore" "$target"
        sync
        echo "spk bootstrap: restored the previous binary" >&2
    else
        rm -f "$target"
    fi
    exit 1
fi

echo "Installed spk $version at $target"
echo "Backup: /var/lib/spk/self-update/spk.backup"
echo "Future updates: sudo spk up"
