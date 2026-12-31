#!/usr/bin/env bash
# Exercise get.sh on the actual hosted Windows/Git Bash environment, offline.
set -euo pipefail
[[ "${RUNNER_OS:-}" == Windows ]]
root="$(mktemp -d "$(cygpath -u "$RUNNER_TEMP")/fastrelease-installer.XXXXXXXX")"
trap 'rm -rf "$root"' EXIT
mkdir -p "$root/mock" "$root/bin with spaces"
go build -mod=readonly -o "$root/fixture.exe" ./cmd/fastrelease
version="$("$root/fixture.exe" version)"
export TEST_RELEASE_DIR="$root" TEST_RELEASE_VERSION="$version"
stem="fastrelease_${version}_windows_amd64"
archive="$root/$stem.zip"
cat > "$root/mock/curl" <<'SH'
#!/bin/sh
set -eu
[ "$1" = -q ]
dest=''
while [ "$#" -gt 1 ]; do
  case "$1" in --output) dest=$2; shift 2;; *) shift;; esac
done
case "$1" in https://github.com/fastabc/fastrelease/releases/download/"$TEST_RELEASE_VERSION"/*) ;; *) exit 4;; esac
cp "$TEST_RELEASE_DIR/${1##*/}" "$dest"
SH
# Prove the installer uses the native tar, not an optional Info-ZIP binary.
cat > "$root/mock/unzip" <<'SH'
#!/bin/sh
echo 'unexpected use of unzip' >&2
exit 127
SH
chmod +x "$root/mock/curl" "$root/mock/unzip"
make_zip() {
  python - "$archive" "$root/fixture.exe" "$stem/fastrelease.exe" "$1" <<'PY'
import pathlib, stat, sys, warnings, zipfile
archive, binary, name, form = sys.argv[1:]
data = pathlib.Path(binary).read_bytes()
if form == "missing":
    name = name.rsplit("/", 1)[0] + "/LICENSE"
elif form == "child":
    name += "/child"
with warnings.catch_warnings(), zipfile.ZipFile(archive, "w") as z:
    warnings.simplefilter("ignore", UserWarning)
    for _ in range(2 if form == "duplicate" else 1):
        entry = zipfile.ZipInfo(name)
        entry.create_system = 3
        entry.external_attr = ((stat.S_IFLNK if form == "link" else stat.S_IFREG) | 0o755) << 16
        z.writestr(entry, b"target" if form == "link" else data, compress_type=zipfile.ZIP_DEFLATED)
PY
  digest="$(sha256sum < "$archive" | awk '{print $1}')"
  printf '%s  %s.zip\n' "$digest" "$stem" > "$root/SHA256SUMS"
}
install() {
  PATH="$root/mock:$PATH" sh ./get.sh --version "$version" --sha256 "$digest" --bin-dir "$root/bin with spaces"
}
make_zip file
installed="$(install)"
test "$installed" = "$root/bin with spaces/fastrelease.exe"
test "$("$installed" version)" = "$version"
original="$(sha256sum < "$installed")"
for form in missing duplicate link child tamper; do
  if [[ "$form" = tamper ]]; then
    make_zip file
    printf x >> "$archive"
  else
    make_zip "$form"
  fi
  if install > "$root/stdout" 2> "$root/stderr"; then
    echo "installer accepted invalid ZIP: $form" >&2
    exit 1
  fi
  test ! -s "$root/stdout"
  test "$(sha256sum < "$installed")" = "$original"
  if compgen -G "$root/bin with spaces/.fastrelease.*" >/dev/null; then
    echo "installer left a staging directory: $form" >&2
    exit 1
  fi
  echo "rejected $form"
done
echo "native Windows ZIP installer verified"
