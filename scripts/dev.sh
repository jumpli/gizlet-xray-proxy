#!/bin/sh
# scripts/dev.sh {build|test|package|run} [ARGS...]
set -eu
root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
cd "$root"

RUNTIME_URL="https://gizlet.io/assets/releases/v0.4.45/runtime/gizlet-runtime-1.sqfs"
RUNTIME_SHA256="d1d2471de8a01338f796bed4a9b0ab8a74a40aa3336de06563c8fff34e1637ef"
RAYLIB_SHA256="7a135ffc99a23702bb611976cdfb67901c6118331e66d1950db3f2e8921d1dc7"
CACHE="${GIZLET_CACHE:-$root/.cache}"
case "$(uname -m)" in
aarch64) RUST_TARGET="" ;;
*) RUST_TARGET="aarch64-unknown-linux-gnu" ;;
esac

sha256() {
	if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi
}

prepare_raylib() {
	if [ -n "${GIZLET_RAYLIB_LIB:-}" ] && [ -f "$GIZLET_RAYLIB_LIB/libraylib.so" ]; then
		return
	fi
	GIZLET_RAYLIB_LIB="$CACHE/raylib"
	RUNTIME_LIBDIR="$CACHE/runtime-lib"
	if [ ! -f "$GIZLET_RAYLIB_LIB/libraylib.so" ] || [ ! -d "$RUNTIME_LIBDIR" ]; then
		mkdir -p "$CACHE" "$GIZLET_RAYLIB_LIB" "$RUNTIME_LIBDIR"
		if [ ! -f "$CACHE/runtime.sqfs" ] || [ "$(sha256 "$CACHE/runtime.sqfs")" != "$RUNTIME_SHA256" ]; then
			curl -fsSL --retry 3 -o "$CACHE/runtime.sqfs" "$RUNTIME_URL"
		fi
		[ "$(sha256 "$CACHE/runtime.sqfs")" = "$RUNTIME_SHA256" ] || die "runtime checksum mismatch"
		unsquashfs -cat "$CACHE/runtime.sqfs" lib/libraylib.so.600 > "$GIZLET_RAYLIB_LIB/libraylib.so"
		[ "$(sha256 "$GIZLET_RAYLIB_LIB/libraylib.so")" = "$RAYLIB_SHA256" ] || die "raylib checksum mismatch"
		unsquashfs -q -f -d "$RUNTIME_LIBDIR" "$CACHE/runtime.sqfs" lib
	fi
	export GIZLET_RAYLIB_LIB
	export RUNTIME_LIBDIR
}

die() { echo "dev.sh: $*" >&2; exit 1; }

build() {
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -buildvcs=false \
		-ldflags "-s -w" -o bin/gizlet-xray ./cmd/gizlet-xray
	prepare_raylib
	# Do not bake an absolute host path into the binary's RUNPATH.
	rpath=$RUNTIME_LIBDIR/lib
	[ -n "${GIZLET_RUNTIME_LIBDIR:-}" ] && rpath=$GIZLET_RUNTIME_LIBDIR
	(
		cd settings
		export GIZLET_RAYLIB_LIB
		if [ -n "$RUST_TARGET" ]; then
			export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER="${CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER:-aarch64-linux-gnu-gcc}"
		fi
		export RUSTFLAGS="-C link-arg=-Wl,-rpath-link,$rpath"
		if [ -n "$RUST_TARGET" ]; then
			cargo build --release --features gizlet-os --locked --target "$RUST_TARGET"
			cp "target/$RUST_TARGET/release/gizlet-xray-settings" ../bin/xray-settings
		else
			cargo build --release --features gizlet-os --locked
			cp "target/release/gizlet-xray-settings" ../bin/xray-settings
		fi
	)
	chmod 755 bin/gizlet-xray bin/xray bin/xray-settings
}

version() {
	sed -n 's/^version = "\([^"]*\)"/\1/p' gizlet.toml | head -1
}

package() {
	mkdir -p dist
	ver=$(version)
	[ -n "$ver" ] || die "no version in gizlet.toml"
	stage=$(mktemp -d)
	trap 'rm -rf "$stage"' EXIT
	mkdir -p "$stage/bin" "$stage/licenses"
	cp bin/gizlet-xray bin/xray bin/xray-settings "$stage/bin/"

	cp licenses/* "$stage/licenses/"
	cp store/icon.png "$stage/icon.png"
	python3 - "$stage/manifest.json" "$ver" <<'PY'
import json, sys
out, ver = sys.argv[1], sys.argv[2]
manifest = {
    "schema": 2,
    "kind": "service",
    "id": "io.gizlet.xray-proxy",
    "name": "XRay Global Proxy",
    "names": {"zh-CN": "XRay 全局代理"},
    "version": ver,
    "description": "Background XRay-core proxy with subscription import, node switching and system-wide transparent mode for Gizlet OS.",
    "descriptions": {"zh-CN": "Gizlet OS 后台 XRay-core 代理服务：导入订阅链接、切换节点、一键开启全机透明代理，让所有应用自动走代理；低内存占用，适合稀范 XF45V 等掌机。"},
    "color": "#1b6ef3",
    "runtime": 1,
    "target": "aarch64-unknown-linux-gnu",
    "tier": "lite",
    "entry": "bin/gizlet-xray",
    "settings": "bin/xray-settings",
    "capabilities": ["CAP_NET_ADMIN", "CAP_NET_RAW", "CAP_NET_BIND_SERVICE"],
    "icon": "icon.png",
}
with open(out, "w", encoding="utf-8") as f:
    json.dump(manifest, f, ensure_ascii=False, indent=2)
    f.write("\n")
PY
	(cd "$stage" && find . -type f ! -name CHECKSUMS | sed 's|^\./||' | LC_ALL=C sort | xargs sha256sum > CHECKSUMS)
	pkg="dist/io.gizlet.xray-proxy-$ver-aarch64-unknown-linux-gnu-lite.gzl"
	rm -f "$pkg"
	(cd "$stage" && files=$(find . -type f | sed 's|^\./||' | LC_ALL=C sort) && zip -0 -X -q "$root/$pkg" $files)
	echo "dev.sh: wrote $pkg"
}

test() {
	[ -z "$(gofmt -l cmd)" ] || die "gofmt needed"
	go vet ./...
	go test ./...
	prepare_raylib
	(
		cd settings
		export GIZLET_RAYLIB_LIB
		export RUSTFLAGS="-C link-arg=-Wl,-rpath-link,$RUNTIME_LIBDIR/lib"
		if [ -n "$RUST_TARGET" ]; then
			cargo check --tests --locked --features gizlet-os --target "$RUST_TARGET"
		else
			cargo check --tests --locked --features gizlet-os
		fi
	)
	for gzl in "$@"; do
		[ -f "$gzl" ] || die "missing package $gzl"
		unzip -t "$gzl" >/dev/null || die "bad zip $gzl"
		tmp=$(mktemp -d)
		unzip -q "$gzl" -d "$tmp"
		(cd "$tmp" && sha256sum -c CHECKSUMS >/dev/null) || die "bad CHECKSUMS in $gzl"
		python3 - "$tmp/manifest.json" <<'PY'
import json, sys
m = json.load(open(sys.argv[1], encoding='utf-8'))
assert m['schema'] == 2 and m['kind'] == 'service'
assert m['entry'] == 'bin/gizlet-xray' and m['settings'] == 'bin/xray-settings'
assert m['capabilities'] == ['CAP_NET_ADMIN', 'CAP_NET_RAW', 'CAP_NET_BIND_SERVICE']
PY
		aarch64-linux-gnu-readelf -h "$tmp/bin/gizlet-xray" | grep -q "AArch64" || die "bad ELF in $gzl"
		rm -rf "$tmp"
	done
}

case "${1:-}" in
build) build ;;
test) shift; test "$@" ;;
package) build; package ;;
run) die "this is a background service; install the .gzl on a Gizlet OS handheld and open Services -> XRay Global Proxy" ;;
*) echo "usage: scripts/dev.sh {build|test|package|run}" >&2; exit 2 ;;
esac
