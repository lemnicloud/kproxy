#!/bin/sh
# Build locally; production only receives the resulting FreeBSD executable.
set -eu
target=${TARGET:-x86_64-unknown-freebsd}
release=${FREEBSD_RELEASE:-15.1-RELEASE}
case "$target" in
    x86_64-unknown-freebsd) arch=amd64; platform=amd64 ;;
    aarch64-unknown-freebsd) arch=aarch64; platform=arm64 ;;
    *) echo "Unsupported FreeBSD target: $target" >&2; exit 1 ;;
esac
case "$release" in *[!A-Za-z0-9._-]*|'') echo 'Invalid FREEBSD_RELEASE' >&2; exit 1 ;; esac
version=${release%%-*}
case "$version" in *[!0-9.]*|'') echo 'FREEBSD_RELEASE must start with its numeric OS version.' >&2; exit 1 ;; esac
clang_target=$target$version

for tool in cargo rustc cmake protoc; do
    command -v "$tool" >/dev/null || { echo "Install $tool on the build machine first." >&2; exit 1; }
done
if [ "$(rustc -vV | sed -n 's/^host: //p')" = "$target" ]; then
    OPENSSL_NO_VENDOR=1 OPENSSL_LIB_DIR=/usr/lib OPENSSL_INCLUDE_DIR=/usr/include \
        cargo build --locked --release --target "$target"
    exit
fi

# Homebrew's Apple clang cannot link FreeBSD; prefer its LLVM installation.
clang=${CLANG:-}
if [ -z "$clang" ]; then
    for candidate in /opt/homebrew/opt/llvm/bin/clang /usr/local/opt/llvm/bin/clang; do
        if [ -x "$candidate" ]; then clang=$candidate; break; fi
    done
    clang=${clang:-$(command -v clang || true)}
fi
lld=${LLD:-$(command -v ld.lld || true)}
ar=${LLVM_AR:-}
if [ -z "$ar" ] && [ -n "$clang" ] && [ -x "$(dirname "$clang")/llvm-ar" ]; then ar=$(dirname "$clang")/llvm-ar; fi
ar=${ar:-$(command -v llvm-ar || true)}
for tool in "$clang" "$lld" "$ar" curl tar shasum; do
    [ -n "$tool" ] && command -v "$tool" >/dev/null || { echo 'Cross-building needs LLVM clang, ld.lld, llvm-ar, curl, tar and shasum. On macOS: brew install llvm lld cmake protobuf.' >&2; exit 1; }
done
rustc --print target-libdir --target "$target" | while IFS= read -r libdir; do
    [ -d "$libdir" ] || { echo "Install the Rust target first: rustup target add $target" >&2; exit 1; }
done

cache=${XDG_CACHE_HOME:-$HOME/.cache}/angelcloud/kproxy
sysroot=${SYSROOT:-$cache/$release/$arch/sysroot}
if [ -z "${SYSROOT:-}" ] && [ ! -f "$sysroot/.complete" ]; then
    mkdir -p "$(dirname "$sysroot")"
    stage=$(mktemp -d "$(dirname "$sysroot")/.sysroot.XXXXXX")
    trap 'rm -rf "$stage"' EXIT
    trap 'exit 1' HUP INT TERM
    base="https://download.freebsd.org/releases/$platform/$arch/$release"
    echo "Downloading $release $arch build sysroot (cached for later builds)."
    curl -fSL --retry 3 --proto '=https' --proto-redir '=https' "$base/MANIFEST" -o "$stage/MANIFEST"
    expected=$(awk '$1 == "base.txz" {print $2}' "$stage/MANIFEST")
    [ "${#expected}" -eq 64 ] || { echo 'MANIFEST has no valid base.txz SHA-256.' >&2; exit 1; }
    case "$expected" in *[!0-9a-f]*) echo 'Invalid base.txz SHA-256.' >&2; exit 1 ;; esac
    curl -fSL --retry 3 --proto '=https' --proto-redir '=https' "$base/base.txz" -o "$stage/base.txz"
    actual=$(shasum -a 256 "$stage/base.txz" | awk '{print $1}')
    [ "$actual" = "$expected" ] || { echo 'FreeBSD sysroot checksum mismatch.' >&2; exit 1; }
    mkdir "$stage/root"
    tar -xf "$stage/base.txz" -C "$stage/root" ./lib ./usr/lib ./usr/include
    printf '%s\n' "$expected" > "$stage/root/.complete"
    # Refuse to replace an incomplete/custom existing sysroot silently.
    [ ! -e "$sysroot" ] || { echo "Sysroot already exists without a completion marker: $sysroot" >&2; exit 1; }
    mv "$stage/root" "$sysroot"
    rm -rf "$stage"
    trap - EXIT HUP INT TERM
fi
[ -r "$sysroot/usr/include/openssl/ssl.h" ] && [ -r "$sysroot/usr/lib/crt1.o" ] || { echo "SYSROOT must contain FreeBSD headers and libraries: $sysroot" >&2; exit 1; }
sysroot=$(cd "$sysroot" && pwd)

# Stable wrapper paths keep Cargo's incremental C builds reusable.
id=$(printf '%s\n' "$clang_target" "$sysroot" "$clang" "$lld" | shasum -a 256 | cut -c1-16)
wrappers=$cache/toolchains/$id
mkdir -p "$wrappers"
cat > "$wrappers/cc" <<'CC'
#!/bin/sh
exec "$KPROXY_CLANG" --target="$KPROXY_TARGET" --sysroot="$KPROXY_SYSROOT" "-fuse-ld=$KPROXY_LLD" "$@"
CC
cat > "$wrappers/cxx" <<'CXX'
#!/bin/sh
exec "$KPROXY_CLANG" --driver-mode=g++ --target="$KPROXY_TARGET" --sysroot="$KPROXY_SYSROOT" "-fuse-ld=$KPROXY_LLD" "$@"
CXX
chmod 755 "$wrappers/cc" "$wrappers/cxx"
export KPROXY_CLANG="$clang" KPROXY_LLD="$lld" KPROXY_SYSROOT="$sysroot" KPROXY_TARGET="$clang_target"
key=$(printf '%s' "$target" | tr '-' '_')
upper=$(printf '%s' "$key" | tr '[:lower:]' '[:upper:]')
export "CC_$key=$wrappers/cc" "CXX_$key=$wrappers/cxx" "AR_$key=$ar" "CARGO_TARGET_${upper}_LINKER=$wrappers/cc"
export OPENSSL_NO_VENDOR=1 OPENSSL_LIB_DIR="$sysroot/usr/lib" OPENSSL_INCLUDE_DIR="$sysroot/usr/include"
export PKG_CONFIG_ALLOW_CROSS=1 PKG_CONFIG_SYSROOT_DIR="$sysroot" PKG_CONFIG_LIBDIR="$sysroot/usr/libdata/pkgconfig:$sysroot/usr/lib/pkgconfig"
cargo build --locked --release --target "$target"
