#!/usr/bin/env bash
#
# Build Capstone (MELPS7700 only) as a WASM module for jecs-studio.
#
# Usage:
#   ./wasm/build.sh           # uses emsdk from tmp/emsdk
#   EMSDK=/path/to/emsdk ./wasm/build.sh  # override emsdk location
#
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
CAPSTONE_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
WORKSPACE_DIR="$(cd "$CAPSTONE_DIR/.." && pwd)"
WASM_OUT="$WORKSPACE_DIR/jecs-studio/public/wasm"
BUILD_DIR="${BUILD_DIR:-$CAPSTONE_DIR/build-wasm}"

# ── Locate and activate Emscripten ──────────────────────────────────
EMSDK="${EMSDK:-$WORKSPACE_DIR/tmp/emsdk}"
if [[ ! -f "$EMSDK/emsdk_env.sh" ]]; then
    echo "ERROR: emsdk not found at $EMSDK"
    echo "Install with: $WORKSPACE_DIR/scripts/setup-emsdk.sh"
    exit 1
fi

EMSDK_QUIET=1 source "$EMSDK/emsdk_env.sh"
echo "Using emcc: $(emcc --version | head -1)"

# ── Step 1: Build Capstone static library for WASM ──────────────────
echo ""
echo "=== Building Capstone static library (MELPS7700 only) ==="
cd "$CAPSTONE_DIR"

emcmake cmake -B "$BUILD_DIR" \
    -DCAPSTONE_ARCHITECTURE_DEFAULT=OFF \
    -DCAPSTONE_MELPS7700_SUPPORT=ON \
    -DCAPSTONE_BUILD_CSTOOL=OFF \
    -DCAPSTONE_BUILD_CSTEST=OFF \
    -DCAPSTONE_BUILD_LEGACY_TESTS=OFF \
    -DCAPSTONE_BUILD_SHARED_LIBS=OFF \
    -DCAPSTONE_BUILD_STATIC_LIBS=ON \
    -DCMAKE_BUILD_TYPE=Release

cmake --build "$BUILD_DIR"

# ── Step 2: Compile wrapper → JS + WASM ─────────────────────────────
echo ""
echo "=== Compiling WASM wrapper ==="
mkdir -p "$WASM_OUT"

# Find the static library (could be in root or lib/ subdirectory)
LIBCAPSTONE=""
for candidate in \
    "$BUILD_DIR/libcapstone.a" \
    "$BUILD_DIR/lib/libcapstone.a"; do
    if [[ -f "$candidate" ]]; then
        LIBCAPSTONE="$candidate"
        break
    fi
done

if [[ -z "$LIBCAPSTONE" ]]; then
    echo "ERROR: libcapstone.a not found in $BUILD_DIR"
    find "$BUILD_DIR" -name '*.a' 2>/dev/null
    exit 1
fi

echo "Using library: $LIBCAPSTONE"

emcc -O2 \
    "$CAPSTONE_DIR/wasm/capstone_wrapper.c" \
    "$LIBCAPSTONE" \
    -I"$CAPSTONE_DIR/include" \
    -s MODULARIZE=1 \
    -s EXPORT_NAME="CapstoneModule" \
    -s EXPORTED_FUNCTIONS="[ \
        '_cs_open', '_cs_close', '_cs_option', '_cs_disasm', '_cs_free', \
        '_cs_errno', '_cs_version', \
        '_cs_insn_sizeof', '_cs_insn_id', '_cs_insn_address', '_cs_insn_size', \
        '_cs_insn_bytes', '_cs_insn_mnemonic', '_cs_insn_op_str', '_cs_insn_index', \
        '_malloc', '_free' \
    ]" \
    -s EXPORTED_RUNTIME_METHODS="['ccall','cwrap','getValue','setValue','UTF8ToString','HEAPU8','wasmMemory']" \
    -s ALLOW_MEMORY_GROWTH=1 \
    -o "$WASM_OUT/capstone.js"

# The Node loader uses a .cjs copy on checkouts without symlink support.
if [[ ! "$WASM_OUT/capstone.js" -ef "$WASM_OUT/capstone.cjs" ]]; then
    cp "$WASM_OUT/capstone.js" "$WASM_OUT/capstone.cjs"
fi

echo ""
echo "=== Build complete ==="
ls -lh "$WASM_OUT"/capstone.*
echo "Output: $WASM_OUT/"
