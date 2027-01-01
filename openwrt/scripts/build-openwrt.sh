#!/usr/bin/env bash
set -euo pipefail

RUST_TARGET="${1:-aarch64-unknown-linux-musl}"
OPENWRT_ARCH="${2:-aarch64_cortex-a53}"
VERSION="${3:-0.1.0-1}"
ZIG_BIN="${ZIG_BIN:-$(command -v zig || true)}"

if [[ -z "$ZIG_BIN" ]]; then
  echo "zig not found in PATH (set ZIG_BIN=/path/to/zig)" >&2
  exit 1
fi

case "$RUST_TARGET" in
  aarch64-unknown-linux-musl)       ZIG_TARGET="aarch64-linux-musl" ;;
  x86_64-unknown-linux-musl)        ZIG_TARGET="x86_64-linux-musl" ;;
  armv7-unknown-linux-musleabihf)   ZIG_TARGET="arm-linux-musleabihf" ;;
  arm-unknown-linux-musleabi)       ZIG_TARGET="arm-linux-musleabi" ;;
  *)
    echo "Unsupported Rust target: $RUST_TARGET" >&2
    exit 1
    ;;
esac

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
CORE_DIR="$REPO_ROOT/core"
OUT_DIR="$REPO_ROOT/openwrt/dist"
WRAP_DIR="$REPO_ROOT/openwrt/.build-wrappers/$RUST_TARGET"
mkdir -p "$OUT_DIR" "$WRAP_DIR"

cat > "$WRAP_DIR/zig-cc" <<EOF
#!/usr/bin/env bash
args=()
skip=0
for a in "\$@"; do
  if [[ "\$skip" == "1" ]]; then skip=0; continue; fi
  if [[ "\$a" == "-target" || "\$a" == "--target" ]]; then skip=1; continue; fi
  if [[ "\$a" == --target=* ]]; then continue; fi
  args+=("\$a")
done
exec "$ZIG_BIN" cc -target "$ZIG_TARGET" "\${args[@]}"
EOF

cat > "$WRAP_DIR/zig-cxx" <<EOF
#!/usr/bin/env bash
args=()
skip=0
for a in "\$@"; do
  if [[ "\$skip" == "1" ]]; then skip=0; continue; fi
  if [[ "\$a" == "-target" || "\$a" == "--target" ]]; then skip=1; continue; fi
  if [[ "\$a" == --target=* ]]; then continue; fi
  args+=("\$a")
done
exec "$ZIG_BIN" c++ -target "$ZIG_TARGET" "\${args[@]}"
EOF

cat > "$WRAP_DIR/zig-ar" <<EOF
#!/usr/bin/env bash
exec "$ZIG_BIN" ar "\$@"
EOF

cat > "$WRAP_DIR/zig-ld" <<EOF
#!/usr/bin/env bash
exec "$ZIG_BIN" ld.lld "\$@"
EOF

chmod +x "$WRAP_DIR"/zig-*

TARGET_ENV="${RUST_TARGET//-/_}"
TARGET_UPPER="$(echo "$TARGET_ENV" | tr '[:lower:]' '[:upper:]')"

export "CC_${TARGET_ENV}=$WRAP_DIR/zig-cc"
export "CXX_${TARGET_ENV}=$WRAP_DIR/zig-cxx"
export "AR_${TARGET_ENV}=$WRAP_DIR/zig-ar"
export "CARGO_TARGET_${TARGET_UPPER}_LINKER=$WRAP_DIR/zig-ld"
EXTRA_RUSTFLAGS=""
if [[ -n "${RUST_CPU:-}" ]]; then
  EXTRA_RUSTFLAGS="-C target-cpu=${RUST_CPU} "
elif [[ "$OPENWRT_ARCH" == "aarch64_cortex-a53" ]]; then
  EXTRA_RUSTFLAGS="-C target-cpu=cortex-a53 "
fi
export "CARGO_TARGET_${TARGET_UPPER}_RUSTFLAGS=${EXTRA_RUSTFLAGS}-C target-feature=+crt-static"

echo "Building rv-openwrt for $RUST_TARGET ($OPENWRT_ARCH, RUSTFLAGS='${EXTRA_RUSTFLAGS}-C target-feature=+crt-static') using $ZIG_BIN..."
(cd "$CORE_DIR" && cargo build --profile openwrt --target "$RUST_TARGET" -p rv-openwrt)

BIN_PATH="$CORE_DIR/target/$RUST_TARGET/openwrt/rynetd"
ls -lh "$BIN_PATH"

python3 "$REPO_ROOT/openwrt/scripts/pack-ipk.py" \
  --repo "$REPO_ROOT" \
  --binary "$BIN_PATH" \
  --arch "$OPENWRT_ARCH" \
  --version "$VERSION" \
  --out-dir "$OUT_DIR"
