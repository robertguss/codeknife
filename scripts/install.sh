#!/usr/bin/env bash
set -euo pipefail

REPO="${CODEKNIFE_REPO:-robertguss/codeknife}"
INSTALL_DIR="${CODEKNIFE_INSTALL_DIR:-$HOME/.local/bin}"

detect_target() {
  local os arch
  os="$(uname -s)"
  arch="$(uname -m)"
  case "$os:$arch" in
    Darwin:arm64 | Darwin:aarch64) echo "aarch64-macos" ;;
    Linux:x86_64) echo "x86_64-linux" ;;
    *)
      echo "unsupported prebuilt platform: $os/$arch" >&2
      return 1
      ;;
  esac
}

latest_tag() {
  curl -fsSL "https://api.github.com/repos/${REPO}/releases/latest" \
    | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' \
    | head -n 1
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
  local target tag
  if target="$(detect_target)" && command -v curl >/dev/null 2>&1; then
    tag="$(latest_tag || true)"
    if [ -n "$tag" ]; then
      local pkg="codeknife-${tag}-${target}"
      local url="https://github.com/${REPO}/releases/download/${tag}/${pkg}.tar.gz"
      TMP_DIR="$(mktemp -d)"
      trap 'rm -rf "${TMP_DIR:-}"' EXIT
      if curl -fsSL "$url" -o "$TMP_DIR/codeknife.tar.gz" 2>/dev/null; then
        tar -xzf "$TMP_DIR/codeknife.tar.gz" -C "$TMP_DIR"
        install -m 0755 "$TMP_DIR/${pkg}/codeknife" "$INSTALL_DIR/codeknife"
        echo "Installed codeknife (${tag}) to $INSTALL_DIR/codeknife"
        return 0
      fi
    fi
  fi
  install_from_cargo
}

main "$@"
