#!/bin/bash
set -euo pipefail

native=false
if [[ ${1:-} == --native ]]; then
    native=true
    shift
fi
if [[ $# -ne 1 || ${1:-} != *.app || ${1##*/} == .app ]]; then
    printf '用法：%s [--native] <目标.app>\n' "$0" >&2
    exit 2
fi

source_dir="$(cd -P -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
target_parent="$(cd -P -- "$(dirname -- "$1")" && pwd)"
target="$target_parent/${1##*/}"
if [[ -e "$target" || -L "$target" ]]; then
    printf '目标已存在：%s\n' "$target" >&2
    exit 2
fi

for resource in advisor.py catalog.json intent.json; do
    if [[ ! -f "$source_dir/../$resource" ]]; then
        printf '缺少资源：%s\n' "$resource" >&2
        exit 1
    fi
done

build_dir="$(mktemp -d "${TMPDIR:-/private/tmp}/pilot-mode-advisor.XXXXXXXX")"
trap 'rm -rf -- "$build_dir"' EXIT
contents="$build_dir/Product.app/Contents"
mkdir -p -- "$contents/MacOS" "$contents/Resources"
cp -- "$source_dir/Info.plist" "$contents/Info.plist"
cp -- "$source_dir/../advisor.py" "$source_dir/../catalog.json" "$source_dir/../intent.json" "$contents/Resources/"

sources=("$source_dir/AdvisorWindow.swift" "$source_dir/Intent.swift")
executable=PilotModeAdvisor
if "$native"; then
    sources+=(-D NATIVE_AGENT "$source_dir/NativePilot.swift")
    executable=AGYPilotNative
    /usr/bin/plutil -replace CFBundleIdentifier -string local.agy-pilot.antigravity-native "$contents/Info.plist"
    /usr/bin/plutil -replace CFBundleExecutable -string "$executable" "$contents/Info.plist"
    /usr/bin/plutil -replace CFBundleName -string "AGY Pilot Native" "$contents/Info.plist"
    /usr/bin/plutil -replace CFBundleDisplayName -string "AGY Pilot Native" "$contents/Info.plist"
    /usr/bin/plutil -insert LSUIElement -bool true "$contents/Info.plist"
fi
/usr/bin/xcrun swiftc -O -parse-as-library \
    -target "$(uname -m)-apple-macos13.0" \
    -module-cache-path "$build_dir/module-cache" \
    "${sources[@]}" -o "$contents/MacOS/$executable"
if "$native"; then
    /usr/bin/codesign --force --sign - --timestamp=none "$build_dir/Product.app"
    /usr/bin/codesign --verify --strict "$build_dir/Product.app"
fi

# mkdir fails if another build or an existing file has claimed the destination.
mkdir -- "$target"
if ! mv -n -- "$contents" "$target/"; then
    rmdir -- "$target" 2>/dev/null || true
    exit 1
fi
if [[ -d "$contents" ]]; then
    printf '无法放置应用内容：%s\n' "$target" >&2
    exit 1
fi
printf '%s\n' "$target"
