#!/bin/sh
# Install one independently pinned FastRelease archive into a caller-owned directory.
# Logs go to stderr. On success stdout contains only the installed executable's path.
set -eu
export LC_ALL=C
unset CDPATH TAR_OPTIONS GZIP UNZIP UNZIPOPT ZIPINFO ZIPINFOOPT
umask 077

die() { printf 'get.sh: %s\n' "$*" >&2; exit 1; }
usage() { printf '%s\n' 'Usage: sh get.sh --version vX.Y.Z --sha256 ARCHIVE_SHA256 --bin-dir ABSOLUTE_DIRECTORY'; }
version='' pin='' bindir=''
while [ "$#" -gt 0 ]; do
    case "$1" in
        --help|-h) usage; exit 0 ;;
        --version) [ -z "$version" ] && [ -n "${2:-}" ] || die 'missing or repeated version'; version=$2 ;;
        --sha256) [ -z "$pin" ] && [ -n "${2:-}" ] || die 'missing or repeated archive SHA-256'; pin=$2 ;;
        --bin-dir) [ -z "$bindir" ] && [ -n "${2:-}" ] || die 'missing or repeated bin directory'; bindir=$2 ;;
        *) die 'unknown option (use --help)' ;;
    esac
    shift 2
done
# Keep the version safe for literal URLs, archive member names and tool options.
case "$version" in ''|*[!a-zA-Z0-9.-]*) die 'expected an exact release version' ;; esac
printf '%s\n' "$version" | grep -Eq '^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$' || die 'expected an exact release version'
[ "${#pin}" -eq 64 ] || die 'expected 64 lowercase hex digits for archive SHA-256'
case "$pin" in *[!0-9a-f]*) die 'invalid archive SHA-256' ;; esac
case "$bindir" in /*) ;; *) die 'bin directory must be absolute' ;; esac
cr=$(printf '\r')
case "$bindir" in *"$cr"*|*'
'*) die 'newline in bin directory' ;; esac

case "$(uname -s)" in
    Darwin) os=darwin ;;
    Linux) os=linux ;;
    MINGW*|MSYS*|CYGWIN*) os=windows ;;
    *) die 'unsupported operating system' ;;
esac
case "$(uname -m)" in
    x86_64|amd64|AMD64) arch=amd64 ;;
    arm64|aarch64|ARM64) arch=arm64 ;;
    *) die 'unsupported CPU architecture' ;;
esac
stem=fastrelease_${version}_${os}_${arch}
exe=fastrelease; ext=tar.gz
if [ "$os" = windows ]; then exe=fastrelease.exe; ext=zip; fi
archive=$stem.$ext
member=$stem/$exe

[ ! -L "$bindir" ] || die 'bin directory may not be a symlink'
mkdir -p "$bindir"
bindir=$(cd -P "$bindir" && pwd -P)
case "$bindir" in *"$cr"*|*'
'*) die 'newline in canonical bin directory' ;; esac
dest=$bindir/$exe
check_dest() {
    if [ -L "$dest" ] || { [ -e "$dest" ] && [ ! -f "$dest" ]; }; then die 'destination is not a regular file'; fi
}
check_dest
stage=$(mktemp -d "$bindir/.fastrelease.XXXXXXXX")
trap 'rm -rf "$stage"' 0
trap 'exit 1' HUP INT TERM

fetch() {
    curl -q --fail --silent --show-error --location --retry 3 --retry-delay 2 \
        --connect-timeout 15 --max-time 180 --proto '=https' --proto-redir '=https' --tlsv1.2 \
        --output "$stage/$1" "https://github.com/fastabc/fastrelease/releases/download/$version/$1"
}
fetch SHA256SUMS
# Match exactly one entry; neither the downloaded manifest alone nor a version string is a trust anchor.
awk -v name="$archive" -v pin="$pin" '$2==name {n++; if (NF!=2 || ("h" $1)!=("h" pin)) bad=1} END {exit !(n==1 && !bad)}' "$stage/SHA256SUMS" || die 'archive pin not uniquely confirmed by release manifest'
fetch "$archive"
if command -v sha256sum >/dev/null 2>&1; then
    digest=$(sha256sum < "$stage/$archive")
else
    digest=$(shasum -a 256 < "$stage/$archive")
fi
[ "${digest%% *}" = "$pin" ] || die 'archive SHA-256 mismatch'

# Only stream the single expected regular member into our own file; never unpack a tree.
# Windows ships a ZIP-capable libarchive tar.exe, but Git Bash's PATH may
# contain GNU tar (which cannot read ZIP), and Info-ZIP is optional.
windows_tar=''
if [ "$ext" = zip ]; then
    system_root=${SYSTEMROOT:-${SystemRoot:-}}
    if [ -n "$system_root" ] && command -v cygpath >/dev/null 2>&1; then
        system_tar="$(cygpath -u "$system_root")/System32/tar.exe"
        if [ -x "$system_tar" ]; then windows_tar=$system_tar; fi
    fi
fi
if [ -n "$windows_tar" ]; then
    "$windows_tar" -tf "$stage/$archive" "$member" > "$stage/names"
    awk -v name="$member" '{sub(/\r$/, ""); if ($0!=name) bad=1} END {exit !(NR==1 && !bad)}' "$stage/names" || die 'missing or duplicate executable'
    "$windows_tar" -tvf "$stage/$archive" "$member" > "$stage/types"
    awk 'substr($0,1,1)!="-" {bad=1} END {exit !(NR==1 && !bad)}' "$stage/types" || die 'archive executable missing, duplicated or not a regular file'
    "$windows_tar" -xOf "$stage/$archive" "$member" > "$stage/$exe"
elif [ "$ext" = zip ]; then
    command -v unzip >/dev/null 2>&1 || die 'Windows ZIP extraction requires System32/tar.exe or Info-ZIP unzip'
    unzip -Z -1 "$stage/$archive" "$member" > "$stage/names"
    [ "$(grep -Fxc "$member" "$stage/names")" = 1 ] || die 'missing or duplicate executable'
    unzip -Z -l "$stage/$archive" "$member" > "$stage/types"
    awk '$1 ~ /^-/ {n++} END {exit !(n==1)}' "$stage/types" || die 'archive executable is not a regular file'
    unzip -p "$stage/$archive" "$member" > "$stage/$exe"
else
    tar -tvzf "$stage/$archive" "$member" > "$stage/types"
    awk 'substr($0,1,1)!="-" {bad=1} END {exit !(NR==1 && !bad)}' "$stage/types" || die 'archive executable missing, duplicated or not a regular file'
    tar -xOzf "$stage/$archive" "$member" > "$stage/$exe"
fi
[ -s "$stage/$exe" ] || die 'empty executable'
chmod 0755 "$stage/$exe"
actual=$("$stage/$exe" version) || die 'version command failed'
[ "$actual" = "$version" ] || die 'executable version mismatch'
check_dest
mv -f "$stage/$exe" "$dest"
printf '%s\n' "$dest"
