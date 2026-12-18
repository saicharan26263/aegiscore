#!/bin/bash
# AegisCore Build Script
# Supports cross-compilation for multiple architectures

set -euo pipefail

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

# Default values
TARGET_ARCHS=("x86_64-unknown-linux-gnu" "aarch64-unknown-linux-gnu")
BUILD_MODE="release"
OUTPUT_DIR="target/aegiscore-dist"
STATIC=true
FEATURES="default"
CLEAN=false
VERBOSE=false

print_usage() {
    cat << EOF
Usage: $0 [OPTIONS]

Build AegisCore for multiple architectures.

OPTIONS:
    -a, --arch ARCHS          Comma-separated list of target architectures
                              (default: x86_64-unknown-linux-gnu,aarch64-unknown-linux-gnu)
                              Supported: x86_64-unknown-linux-gnu, aarch64-unknown-linux-gnu,
                                        i686-unknown-linux-gnu, armv7-unknown-linux-gnueabihf,
                                        arm-unknown-linux-gnueabihf (ARMv6)
    -m, --mode MODE           Build mode: release, debug (default: release)
    -o, --output DIR          Output directory (default: target/aegiscore-dist)
    -f, --features FEATURES   Cargo features to enable (default: default)
    --no-static               Disable static linking
    -c, --clean               Clean before building
    -v, --verbose             Verbose output
    -h, --help                Show this help

EXAMPLES:
    # Build for all supported architectures
    $0

    # Build only for x86_64 and ARM64
    $0 -a x86_64-unknown-linux-gnu,aarch64-unknown-linux-gnu

    # Build for legacy ARMv6 (Raspberry Pi Zero) and i686
    $0 -a arm-unknown-linux-gnueabihf,i686-unknown-linux-gnu

    # Build with all features including UI
    $0 -f "ebpf,waf,p2p,ui"

    # Debug build
    $0 -m debug

EOF
}

log_info() { echo -e "${BLUE}[INFO]${NC} $*"; }
log_success() { echo -e "${GREEN}[SUCCESS]${NC} $*"; }
log_warn() { echo -e "${YELLOW}[WARN]${NC} $*"; }
log_error() { echo -e "${RED}[ERROR]${NC} $*"; }

# Parse arguments
while [[ $# -gt 0 ]]; do
    case $1 in
        -a|--arch)
            IFS=',' read -ra TARGET_ARCHS <<< "$2"
            shift 2
            ;;
        -m|--mode)
            BUILD_MODE="$2"
            shift 2
            ;;
        -o|--output)
            OUTPUT_DIR="$2"
            shift 2
            ;;
        -f|--features)
            FEATURES="$2"
            shift 2
            ;;
        --no-static)
            STATIC=false
            shift
            ;;
        -c|--clean)
            CLEAN=true
            shift
            ;;
        -v|--verbose)
            VERBOSE=true
            shift
            ;;
        -h|--help)
            print_usage
            exit 0
            ;;
        *)
            log_error "Unknown option: $1"
            print_usage
            exit 1
            ;;
    esac
done

# Validate build mode
if [[ "$BUILD_MODE" != "release" && "$BUILD_MODE" != "debug" ]]; then
    log_error "Invalid build mode: $BUILD_MODE (must be release or debug)"
    exit 1
fi

# Setup cargo flags
CARGO_FLAGS=()
if [[ "$BUILD_MODE" == "release" ]]; then
    CARGO_FLAGS+=("--release")
fi
if [[ "$VERBOSE" == "true" ]]; then
    CARGO_FLAGS+=("--verbose")
fi
CARGO_FLAGS+=("--features" "$FEATURES")

# Target-specific configurations
declare -A TARGET_CONFIG=(
    ["x86_64-unknown-linux-gnu"]="linker=clang"
    ["aarch64-unknown-linux-gnu"]="linker=aarch64-linux-gnu-gcc"
    ["i686-unknown-linux-gnu"]="linker=clang"
    ["armv7-unknown-linux-gnueabihf"]="linker=arm-linux-gnueabihf-gcc"
    ["arm-unknown-linux-gnueabihf"]="linker=arm-linux-gnueabihf-gcc"
)

declare -A TARGET_RUSTFLAGS=(
    ["x86_64-unknown-linux-gnu"]="-C target-cpu=x86-64-v2 -C link-arg=-fuse-ld=lld"
    ["aarch64-unknown-linux-gnu"]="-C target-cpu=neoverse-n1 -C link-arg=-fuse-ld=lld"
    ["i686-unknown-linux-gnu"]="-C target-cpu=pentium4 -C link-arg=-fuse-ld=lld"
    ["armv7-unknown-linux-gnueabihf"]="-C target-cpu=cortex-a7 -C link-arg=-fuse-ld=lld"
    ["arm-unknown-linux-gnueabihf"]="-C target-cpu=arm1176jzf-s -C link-arg=-fuse-ld=lld"
)

# Check for required tools
check_tool() {
    if ! command -v "$1" &> /dev/null; then
        log_warn "Tool not found: $1"
        return 1
    fi
    return 0
}

# Install target if needed
install_target() {
    local target=$1
    if ! rustup target list --installed | grep -q "^$target$"; then
        log_info "Installing Rust target: $target"
        rustup target add "$target"
    fi
}

# Build for a specific target
build_target() {
    local target=$1
    local out_dir="$OUTPUT_DIR/$target"
    
    log_info "Building for $target..."
    
    install_target "$target"
    
    # Set up environment
    local rustflags="${TARGET_RUSTFLAGS[$target]:-}"
    local linker="${TARGET_CONFIG[$target]:-}"
    
    if [[ "$STATIC" == "true" ]]; then
        rustflags="$rustflags -C target-feature=+crt-static"
    fi
    
    # Build
    RUSTFLAGS="$rustflags" \
    CARGO_TARGET_${target//-/_}_LINKER="$linker" \
    cargo build "${CARGO_FLAGS[@]}" --target "$target" --bin aegis-daemon --bin aegisctl
    
    # Copy binaries
    mkdir -p "$out_dir"
    cp "target/$target/$BUILD_MODE/aegis-daemon" "$out_dir/"
    cp "target/$target/$BUILD_MODE/aegisctl" "$out_dir/"
    
    # Strip if release
    if [[ "$BUILD_MODE" == "release" ]]; then
        if command -v "${target%-*}-strip" &> /dev/null; then
            "${target%-*}-strip" "$out_dir/aegis-daemon" "$out_dir/aegisctl"
        elif command -v strip &> /dev/null; then
            strip "$out_dir/aegis-daemon" "$out_dir/aegisctl"
        fi
    fi
    
    # Verify binary
    if [[ "$target" == "x86_64-unknown-linux-gnu" ]] || [[ "$target" == "aarch64-unknown-linux-gnu" ]]; then
        file "$out_dir/aegis-daemon"
    fi
    
    log_success "Built for $target -> $out_dir"
}

# Main
main() {
    log_info "Starting AegisCore build"
    log_info "Targets: ${TARGET_ARCHS[*]}"
    log_info "Mode: $BUILD_MODE"
    log_info "Features: $FEATURES"
    log_info "Static: $STATIC"
    log_info "Output: $OUTPUT_DIR"
    
    if [[ "$CLEAN" == "true" ]]; then
        log_info "Cleaning previous builds..."
        cargo clean
    fi
    
    # Check for cargo
    if ! check_tool cargo; then
        log_error "Cargo not found. Install Rust from https://rustup.rs/"
        exit 1
    fi
    
    # Check for cross-compilation tools
    for target in "${TARGET_ARCHS[@]}"; do
        case $target in
            aarch64-unknown-linux-gnu)
                check_tool aarch64-linux-gnu-gcc || log_warn "aarch64-linux-gnu-gcc not found, cross-compilation may fail"
                ;;
            armv7-unknown-linux-gnueabihf|arm-unknown-linux-gnueabihf)
                check_tool arm-linux-gnueabihf-gcc || log_warn "arm-linux-gnueabihf-gcc not found, cross-compilation may fail"
                ;;
            i686-unknown-linux-gnu)
                check_tool clang || log_warn "clang not found, cross-compilation may fail"
                ;;
        esac
    done
    
    # Build for each target
    for target in "${TARGET_ARCHS[@]}"; do
        build_target "$target"
    done
    
    # Create distribution tarballs
    log_info "Creating distribution packages..."
    for target in "${TARGET_ARCHS[@]}"; do
        local out_dir="$OUTPUT_DIR/$target"
        local tar_name="aegiscore-${target}.tar.gz"
        tar -czf "$OUTPUT_DIR/$tar_name" -C "$out_dir" .
        log_success "Created $tar_name"
    done
    
    # Generate checksums
    cd "$OUTPUT_DIR"
    sha256sum *.tar.gz > SHA256SUMS 2>/dev/null || true
    cd - > /dev/null
    
    log_success "Build complete! Artifacts in $OUTPUT_DIR"
    ls -la "$OUTPUT_DIR"
}

main "$@"