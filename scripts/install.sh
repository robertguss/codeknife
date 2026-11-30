#!/usr/bin/env bash
set -euo pipefail

REPO="${CODEKNIFE_REPO:-robertguss/codeknife}"
INSTALL_DIR="${CODEKNIFE_INSTALL_DIR:-$HOME/.local/bin}"

detect_target() {
  local os arch
  os="$(uname -s)"
  arch="$(uname -m)"
  case "$os:$arch" in
    Darwin:arm64 | Darwin:aarch64) echo "aarch64-apple-darwin" ;;
    Darwin:x86_64) echo "x86_64-apple-darwin" ;;
    Linux:x86_64) echo "x86_64-unknown-linux-gnu" ;;
    Linux:aarch64 | Linux:arm64) echo "aarch64-unknown-linux-gnu" ;;
    *)
      echo "unsupported platform: $os/$arch" >&2
      return 1
      ;;
  esac
}

install_from_cargo() {
  if ! command -v cargo >/dev/null 2>&1; then
    echo "error: no prebuilt release found and 'cargo' is not installed." >&2
    echo "Install Rust from https://rustup.rs and re-run." >&2
    exit 1
  fi
  echo "Building codeknife from source via cargo..."
  cargo install --git "https://github.com/${REPO}.git" codeknife-cli
}

main() {
  mkdir -p "$INSTALL_DIR"
  local target
  if target="$(detect_target)"; then
    local url="https://github.com/${REPO}/releases/latest/download/codeknife-${target}.tar.gz"
    local tmp
    tmp="$(mktemp -d)"
    trap 'rm -rf "$tmp"' EXIT
    if command -v curl >/dev/null 2>&1 && curl -fsSL "$url" -o "$tmp/codeknife.tar.gz" 2>/dev/null; then
      tar -xzf "$tmp/codeknife.tar.gz" -C "$tmp"
      install -m 0755 "$tmp/codeknife" "$INSTALL_DIR/codeknife"
      echo "Installed codeknife to $INSTALL_DIR/codeknife"
      return 0
    fi
  fi
  install_from_cargo
}

main "$@"
