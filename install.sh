#!/bin/sh
# Installer for mail-mcp (Linux and macOS).
#
#   curl -fsSL https://codeload.github.com/filipov-dev/mail-mcp/tar.gz/refs/heads/install | tar -xzO | sh
#   ... | tar -xzO | sh -s -- --version v0.1.0 --prefix "$HOME/.local"
#
# Downloads the release archive for this OS and CPU, verifies it against the
# release SHA256SUMS, and installs the `mail-mcp` binary into
# ~/.local/bin (or <prefix>/bin, or --bin-dir). No sudo. Running it again
# updates the binary in place.
#
# The list of releases (archive links and checksums) is filled in by the
# release pipeline in the copy published on the `install` branch. A copy
# without the list (for example, from the main branch) downloads that branch
# to read it.
set -eu

REPO_URL="https://github.com/filipov-dev/mail-mcp"
INSTALLER_URL="https://codeload.github.com/filipov-dev/mail-mcp/tar.gz/refs/heads/install"
BIN_NAME="mail-mcp"

# Release list: "<tag> <asset name> <sha256 or -> <url>" per line, newest
# release first. Filled in by the release pipeline; keep the markers.
# @@RELEASES_BEGIN@@
RELEASES='
v0.7.0 mail-mcp-v0.7.0-macos-universal.tar.gz 15686cb8f2e8e6471b9e29a2f14c751801a9aa0bbda8a4974947d4276c8a4541 https://github.com/filipov-dev/mail-mcp/releases/download/v0.7.0/mail-mcp-v0.7.0-macos-universal.tar.gz
v0.7.0 mail-mcp-v0.7.0-linux-x86_64.tar.gz 0c17f9bec741ab0222b94ea6d0b86e48373250cc344d477e5b88ce1347e5525c https://github.com/filipov-dev/mail-mcp/releases/download/v0.7.0/mail-mcp-v0.7.0-linux-x86_64.tar.gz
v0.7.0 mail-mcp-v0.7.0-linux-aarch64.tar.gz e20028f3de6a1fe19282dbd5de0cd395eb2b8033fab6de89f647983f4d0b9e51 https://github.com/filipov-dev/mail-mcp/releases/download/v0.7.0/mail-mcp-v0.7.0-linux-aarch64.tar.gz
v0.7.0 SHA256SUMS - https://github.com/filipov-dev/mail-mcp/releases/download/v0.7.0/SHA256SUMS
v0.6.0 mail-mcp-v0.6.0-macos-universal.tar.gz 4ba8ec9f1fd41d9ef8791abee2b7a6dd8acb9eb5eaf74c006d4030a4535c3010 https://github.com/filipov-dev/mail-mcp/releases/download/v0.6.0/mail-mcp-v0.6.0-macos-universal.tar.gz
v0.6.0 mail-mcp-v0.6.0-linux-x86_64.tar.gz 2f69a916f286070266f63b8caaa008115626fba8bf7e31ff35aa8788006b5f76 https://github.com/filipov-dev/mail-mcp/releases/download/v0.6.0/mail-mcp-v0.6.0-linux-x86_64.tar.gz
v0.6.0 mail-mcp-v0.6.0-linux-aarch64.tar.gz f6e6de48aca627e72b68c6315ce32471232dce0c6a3203f0d9ee9f435b3dffd0 https://github.com/filipov-dev/mail-mcp/releases/download/v0.6.0/mail-mcp-v0.6.0-linux-aarch64.tar.gz
v0.6.0 SHA256SUMS - https://github.com/filipov-dev/mail-mcp/releases/download/v0.6.0/SHA256SUMS
v0.5.1 mail-mcp-v0.5.1-macos-universal.tar.gz 2e6045da89ac2fc9a74d9f0414e16ee05ebfd5457f81703ab8f99642094d11b7 https://github.com/filipov-dev/mail-mcp/releases/download/v0.5.1/mail-mcp-v0.5.1-macos-universal.tar.gz
v0.5.1 mail-mcp-v0.5.1-linux-x86_64.tar.gz 8783779bb780ad680f624f1923b08c672ae291cac584e17d9a3742ad3627a0ee https://github.com/filipov-dev/mail-mcp/releases/download/v0.5.1/mail-mcp-v0.5.1-linux-x86_64.tar.gz
v0.5.1 mail-mcp-v0.5.1-linux-aarch64.tar.gz 171951752f26f1abae276649ae289a127f4abc9ed947155521e2ce5cac896a1d https://github.com/filipov-dev/mail-mcp/releases/download/v0.5.1/mail-mcp-v0.5.1-linux-aarch64.tar.gz
v0.5.1 SHA256SUMS - https://github.com/filipov-dev/mail-mcp/releases/download/v0.5.1/SHA256SUMS
v0.5.0 mail-mcp-v0.5.0-macos-universal.tar.gz a6772ea3997c277df7be6d3af0c7f1a73e0a60b1a0836ad61b71e96ed16d96af https://github.com/filipov-dev/mail-mcp/releases/download/v0.5.0/mail-mcp-v0.5.0-macos-universal.tar.gz
v0.5.0 mail-mcp-v0.5.0-linux-x86_64.tar.gz 1c98b7762b58fad8ee8939616faacf501975ee4646d4d59e235f55247a5b24ab https://github.com/filipov-dev/mail-mcp/releases/download/v0.5.0/mail-mcp-v0.5.0-linux-x86_64.tar.gz
v0.5.0 mail-mcp-v0.5.0-linux-aarch64.tar.gz d2be0ff7059f99899c9cc7a488b887bc093a7f871e7220f0c0e98954a928d81f https://github.com/filipov-dev/mail-mcp/releases/download/v0.5.0/mail-mcp-v0.5.0-linux-aarch64.tar.gz
v0.5.0 SHA256SUMS - https://github.com/filipov-dev/mail-mcp/releases/download/v0.5.0/SHA256SUMS
v0.4.0 mail-mcp-v0.4.0-macos-universal.tar.gz e4a1c2cc380cbef7c558d861f4d439b83e16d0a295d92d118ed5f81cc2e5a7bf https://github.com/filipov-dev/mail-mcp/releases/download/v0.4.0/mail-mcp-v0.4.0-macos-universal.tar.gz
v0.4.0 mail-mcp-v0.4.0-linux-x86_64.tar.gz 05ce3f77fffad4414e2c903475c57dba4ca2e8a112f6f86fe75caf74f42de4c1 https://github.com/filipov-dev/mail-mcp/releases/download/v0.4.0/mail-mcp-v0.4.0-linux-x86_64.tar.gz
v0.4.0 mail-mcp-v0.4.0-linux-aarch64.tar.gz df8aaf5df45caed31aef855159e7f8ae11871306d42a6eedae1b135d691734cb https://github.com/filipov-dev/mail-mcp/releases/download/v0.4.0/mail-mcp-v0.4.0-linux-aarch64.tar.gz
v0.4.0 SHA256SUMS - https://github.com/filipov-dev/mail-mcp/releases/download/v0.4.0/SHA256SUMS
v0.3.2 mail-mcp-v0.3.2-macos-universal.tar.gz 2f2faa51d90434272be7d51c692c9c256ddde49be9735da91ca1928cd9dc0085 https://github.com/filipov-dev/mail-mcp/releases/download/v0.3.2/mail-mcp-v0.3.2-macos-universal.tar.gz
v0.3.2 mail-mcp-v0.3.2-linux-x86_64.tar.gz 011a4f3e2fc47d450e202ccb82380340028227881988e45d6f37d4c402215381 https://github.com/filipov-dev/mail-mcp/releases/download/v0.3.2/mail-mcp-v0.3.2-linux-x86_64.tar.gz
v0.3.2 mail-mcp-v0.3.2-linux-aarch64.tar.gz 71a41a0abc94e8b6876a4c0d2a6f0f83a84e23d2361462c597078892e251fcdd https://github.com/filipov-dev/mail-mcp/releases/download/v0.3.2/mail-mcp-v0.3.2-linux-aarch64.tar.gz
v0.3.2 SHA256SUMS - https://github.com/filipov-dev/mail-mcp/releases/download/v0.3.2/SHA256SUMS
v0.3.1 mail-mcp-v0.3.1-macos-universal.tar.gz 7041a04a86757c2cb9de951466f5835739369cd6f4310c3a429f5fa28ac760ec https://github.com/filipov-dev/mail-mcp/releases/download/v0.3.1/mail-mcp-v0.3.1-macos-universal.tar.gz
v0.3.1 mail-mcp-v0.3.1-linux-x86_64.tar.gz 78292b5bb16acb7c1e2c83b7c651b224b9f91e8d5b5f53d767404a70583c1a8b https://github.com/filipov-dev/mail-mcp/releases/download/v0.3.1/mail-mcp-v0.3.1-linux-x86_64.tar.gz
v0.3.1 mail-mcp-v0.3.1-linux-aarch64.tar.gz 8441e6de68776813b5f4004ee4d7467a8cee3833732ed9f962f1726fbf0ac5d7 https://github.com/filipov-dev/mail-mcp/releases/download/v0.3.1/mail-mcp-v0.3.1-linux-aarch64.tar.gz
v0.3.1 SHA256SUMS - https://github.com/filipov-dev/mail-mcp/releases/download/v0.3.1/SHA256SUMS
v0.3.0 mail-mcp-v0.3.0-macos-universal.tar.gz dd3352a7e05d753612f7c163429a2b74a4d55dd6d728d622e7095f08a2eceb7b https://github.com/filipov-dev/mail-mcp/releases/download/v0.3.0/mail-mcp-v0.3.0-macos-universal.tar.gz
v0.3.0 mail-mcp-v0.3.0-linux-x86_64.tar.gz 633487040bc55ff2f539623ff94dd5e6b72fc9a37209054e8998e9536b439e48 https://github.com/filipov-dev/mail-mcp/releases/download/v0.3.0/mail-mcp-v0.3.0-linux-x86_64.tar.gz
v0.3.0 mail-mcp-v0.3.0-linux-aarch64.tar.gz cc309583375d1e893021cf31ed0891b15253d3c4cafd8dfdcf5a016122b14b9c https://github.com/filipov-dev/mail-mcp/releases/download/v0.3.0/mail-mcp-v0.3.0-linux-aarch64.tar.gz
v0.3.0 SHA256SUMS - https://github.com/filipov-dev/mail-mcp/releases/download/v0.3.0/SHA256SUMS
v0.2.1 mail-mcp-v0.2.1-macos-universal.tar.gz 9f2b3e5b0f61526e1a2fcf3905b66b7436bd665d6f5911a0403a8a587efc5a6d https://github.com/filipov-dev/mail-mcp/releases/download/v0.2.1/mail-mcp-v0.2.1-macos-universal.tar.gz
v0.2.1 mail-mcp-v0.2.1-linux-x86_64.tar.gz 27170008ba49dc15c2e89d0cb09a01bf6854acb7ad6a392f8eb8dc0bbf2925f9 https://github.com/filipov-dev/mail-mcp/releases/download/v0.2.1/mail-mcp-v0.2.1-linux-x86_64.tar.gz
v0.2.1 mail-mcp-v0.2.1-linux-aarch64.tar.gz 51c4c142dc634f19ee41cf3f8baf6246a3591f04735b1f88ccb8969fe2de3d76 https://github.com/filipov-dev/mail-mcp/releases/download/v0.2.1/mail-mcp-v0.2.1-linux-aarch64.tar.gz
v0.2.1 SHA256SUMS - https://github.com/filipov-dev/mail-mcp/releases/download/v0.2.1/SHA256SUMS
v0.2.0 mail-mcp-v0.2.0-macos-universal.tar.gz 394cdc7cbd0ce6c2e819aa9d07464fed7bcc1625f982734aa4efcaa31eb3aab6 https://github.com/filipov-dev/mail-mcp/releases/download/v0.2.0/mail-mcp-v0.2.0-macos-universal.tar.gz
v0.2.0 mail-mcp-v0.2.0-linux-x86_64.tar.gz a24ea8af1f8dcfb593fe14dde0632af2e310a5bd7b9dea6648fb8697ab122f39 https://github.com/filipov-dev/mail-mcp/releases/download/v0.2.0/mail-mcp-v0.2.0-linux-x86_64.tar.gz
v0.2.0 mail-mcp-v0.2.0-linux-aarch64.tar.gz 4cbfd85311f5d56c4902a7b0ac005212334c7d6b5b75433523c150a9d59f0f46 https://github.com/filipov-dev/mail-mcp/releases/download/v0.2.0/mail-mcp-v0.2.0-linux-aarch64.tar.gz
v0.2.0 SHA256SUMS - https://github.com/filipov-dev/mail-mcp/releases/download/v0.2.0/SHA256SUMS
v0.1.0 mail-mcp-v0.1.0-macos-universal.tar.gz db3787ea93c9cdcd8d5714ea7abe32b4c74620bc34b1c08bd3f02cafbcbc9975 https://github.com/filipov-dev/mail-mcp/releases/download/v0.1.0/mail-mcp-v0.1.0-macos-universal.tar.gz
v0.1.0 mail-mcp-v0.1.0-linux-x86_64.tar.gz bed0d6dcccfce38fc4dedcb90359ff0f7e83edae28202acc364fdf2ae0a4f9e2 https://github.com/filipov-dev/mail-mcp/releases/download/v0.1.0/mail-mcp-v0.1.0-linux-x86_64.tar.gz
v0.1.0 mail-mcp-v0.1.0-linux-aarch64.tar.gz f00f00f75ab446d1c0c6a725490a0210dfea8f2dbbad82b4bd958308fe354ab1 https://github.com/filipov-dev/mail-mcp/releases/download/v0.1.0/mail-mcp-v0.1.0-linux-aarch64.tar.gz
v0.1.0 SHA256SUMS - https://github.com/filipov-dev/mail-mcp/releases/download/v0.1.0/SHA256SUMS
'
# @@RELEASES_END@@

usage() {
  cat <<EOF
Install or update mail-mcp.

Usage: install.sh [options]

Options:
  --version <vX.Y.Z>  Install this release instead of the latest one.
  --prefix <dir>      Install into <dir>/bin (default: \$HOME/.local).
  --bin-dir <dir>     Install into <dir> exactly (overrides --prefix).
  --force             Reinstall even if this version is already installed.
  --list              List the available releases and exit.
  -h, --help          Show this help.

With curl:
  curl -fsSL $INSTALLER_URL | tar -xzO | sh -s -- --version v0.1.0
EOF
}

say() { printf '%s\n' "$*" >&2; }
err() { say "error: $*"; exit 1; }

# Everything runs inside main(): a partially downloaded script does nothing,
# because sh reads the whole function before calling it.
main() {
  VERSION=""
  PREFIX=""
  BIN_DIR=""
  FORCE=0
  LIST=0
  while [ $# -gt 0 ]; do
    case "$1" in
      --version)
        [ $# -ge 2 ] || err "--version needs a value, for example --version v0.1.0"
        VERSION="$2"; shift 2 ;;
      --version=*) VERSION="${1#*=}"; shift ;;
      --prefix)
        [ $# -ge 2 ] || err "--prefix needs a directory"
        PREFIX="$2"; shift 2 ;;
      --prefix=*) PREFIX="${1#*=}"; shift ;;
      --bin-dir)
        [ $# -ge 2 ] || err "--bin-dir needs a directory"
        BIN_DIR="$2"; shift 2 ;;
      --bin-dir=*) BIN_DIR="${1#*=}"; shift ;;
      --force) FORCE=1; shift ;;
      --list) LIST=1; shift ;;
      -h | --help) usage; exit 0 ;;
      *) usage >&2; err "unknown option: $1" ;;
    esac
  done

  case "$VERSION" in
    "") ;;
    v*) ;;
    *) VERSION="v$VERSION" ;;
  esac
  if [ -n "$VERSION" ] && ! printf '%s' "$VERSION" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$'; then
    err "invalid version '$VERSION' (expected vX.Y.Z)"
  fi

  if [ -z "$BIN_DIR" ]; then
    if [ -n "$PREFIX" ]; then
      BIN_DIR="${PREFIX%/}/bin"
    else
      [ -n "${HOME:-}" ] || err "HOME is not set; pass --prefix or --bin-dir"
      BIN_DIR="$HOME/.local/bin"
    fi
  fi

  # --- Tools -------------------------------------------------------------------
  # Test hooks (used by the project's CI, not needed otherwise):
  # MAIL_MCP_INSTALL_TEST=1 allows file:// links in the release list,
  # MAIL_MCP_INSTALL_RELEASES=<file> replaces the release list.
  TEST_MODE="${MAIL_MCP_INSTALL_TEST:-0}"
  TEST_RELEASES="${MAIL_MCP_INSTALL_RELEASES:-}"

  if command -v curl >/dev/null 2>&1; then
    DOWNLOADER=curl
  elif command -v wget >/dev/null 2>&1; then
    DOWNLOADER=wget
  else
    err "curl or wget is required"
  fi
  # download <url> <file>: HTTPS only (redirects too, with curl).
  download() {
    case "$1" in
      https://*) ;;
      file://*)
        [ "$TEST_MODE" = 1 ] || return 1
        cp "${1#file://}" "$2"
        return
        ;;
      *) return 1 ;;
    esac
    if [ "$DOWNLOADER" = curl ]; then
      curl --proto '=https' --proto-redir '=https' --tlsv1.2 -fsSL --retry 3 \
        --connect-timeout 20 -o "$2" "$1"
    else
      wget -q -O "$2" "$1"
    fi
  }

  if command -v sha256sum >/dev/null 2>&1; then
    sha256_of() { sha256sum "$1" | cut -d' ' -f1; }
  elif command -v shasum >/dev/null 2>&1; then
    sha256_of() { shasum -a 256 "$1" | cut -d' ' -f1; }
  else
    err "sha256sum or shasum is required"
  fi
  command -v tar >/dev/null 2>&1 || err "tar is required"

  # --- Platform ----------------------------------------------------------------
  os="$(uname -s)"
  arch="$(uname -m)"
  case "$os" in
    Linux)
      case "$arch" in
        x86_64 | amd64) PLATFORM="linux-x86_64" ;;
        aarch64 | arm64) PLATFORM="linux-aarch64" ;;
        *) err "unsupported CPU '$arch' on Linux (x86_64 and aarch64 are supported); build from source: $REPO_URL" ;;
      esac
      ;;
    Darwin)
      # One universal binary for Apple silicon and Intel.
      PLATFORM="macos-universal"
      ;;
    *) err "unsupported OS '$os' (Linux and macOS are supported); build from source: $REPO_URL" ;;
  esac

  WORK="$(mktemp -d 2>/dev/null || mktemp -d -t mail-mcp)"
  trap 'rm -rf "$WORK"' EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM

  # --- Release list --------------------------------------------------------------
  if [ -n "$TEST_RELEASES" ]; then
    cp "$TEST_RELEASES" "$WORK/releases"
  elif [ -n "$RELEASES" ]; then
    printf '%s\n' "$RELEASES" > "$WORK/releases"
  else
    say "Fetching the release list..."
    download "$INSTALLER_URL" "$WORK/installer.tar.gz" \
      || err "cannot download the release list from $INSTALLER_URL"
    tar -xzOf "$WORK/installer.tar.gz" > "$WORK/installer.sh" \
      || err "cannot unpack the release list"
    sed -n '/^# @@RELEASES_BEGIN@@$/,/^# @@RELEASES_END@@$/p' "$WORK/installer.sh" > "$WORK/releases"
  fi
  # Only well-formed lines: tag, asset name, checksum, URL.
  grep -E '^v[0-9][^ ]* [^ ]+ ([0-9a-f]{64}|-) [^ ]+$' "$WORK/releases" > "$WORK/releases.ok" || true
  [ -s "$WORK/releases.ok" ] || err "the release list is empty; see $REPO_URL/releases"

  if [ "$LIST" -eq 1 ]; then
    cut -d' ' -f1 "$WORK/releases.ok" | uniq
    exit 0
  fi

  if [ -z "$VERSION" ]; then
    # The list is ordered newest first.
    VERSION="$(head -n1 "$WORK/releases.ok" | cut -d' ' -f1)"
  fi
  ARCHIVE="$BIN_NAME-$VERSION-$PLATFORM.tar.gz"

  # lookup <asset name> -> "<sha256> <url>"
  lookup() {
    awk -v t="$VERSION" -v n="$1" '$1 == t && $2 == n { print $3, $4; exit }' "$WORK/releases.ok"
  }
  archive_entry="$(lookup "$ARCHIVE")"
  if [ -z "$archive_entry" ]; then
    if ! cut -d' ' -f1 "$WORK/releases.ok" | grep -qx "$VERSION"; then
      err "release $VERSION is not available for installation. Available: $(cut -d' ' -f1 "$WORK/releases.ok" | uniq | tr '\n' ' ')"
    fi
    err "release $VERSION has no archive for $PLATFORM"
  fi
  archive_sha="${archive_entry%% *}"
  archive_url="${archive_entry#* }"
  sums_entry="$(lookup SHA256SUMS)"
  [ -n "$sums_entry" ] || err "release $VERSION has no SHA256SUMS"
  sums_url="${sums_entry#* }"

  # --- Already installed? ----------------------------------------------------------
  target="$BIN_DIR/$BIN_NAME"
  if [ "$FORCE" -eq 0 ] && [ -x "$target" ]; then
    current="$("$target" --version </dev/null 2>/dev/null | awk '{ print $2 }' || true)"
    if [ "v$current" = "$VERSION" ]; then
      say "$BIN_NAME $VERSION is already installed in $BIN_DIR (use --force to reinstall)."
      exit 0
    fi
  fi

  # --- Download and verify ---------------------------------------------------------
  say "Downloading $ARCHIVE..."
  download "$archive_url" "$WORK/$ARCHIVE" || err "download failed: $archive_url"
  download "$sums_url" "$WORK/SHA256SUMS" || err "download failed: $sums_url"

  expected="$(awk -v n="$ARCHIVE" '{ f = $2; sub(/^\*/, "", f) } f == n { print $1; exit }' "$WORK/SHA256SUMS")"
  [ -n "$expected" ] || err "SHA256SUMS of $VERSION has no entry for $ARCHIVE"
  actual="$(sha256_of "$WORK/$ARCHIVE")"
  if [ "$actual" != "$expected" ]; then
    err "checksum mismatch for $ARCHIVE: got $actual, SHA256SUMS has $expected"
  fi
  if [ "$archive_sha" != "-" ] && [ "$archive_sha" != "$expected" ]; then
    err "checksum of $ARCHIVE in SHA256SUMS does not match the release list"
  fi
  say "Checksum OK (sha256 $actual)."

  # --- Install ---------------------------------------------------------------------
  mkdir "$WORK/unpacked"
  tar -xzf "$WORK/$ARCHIVE" -C "$WORK/unpacked" || err "cannot unpack $ARCHIVE"
  binary="$WORK/unpacked/$BIN_NAME-$VERSION-$PLATFORM/$BIN_NAME"
  [ -f "$binary" ] || err "$ARCHIVE does not contain $BIN_NAME"
  chmod 0755 "$binary"
  "$binary" --version </dev/null >/dev/null 2>&1 || err "the downloaded binary does not run on this system ($os $arch)"

  mkdir -p "$BIN_DIR" || err "cannot create $BIN_DIR"
  # Copy next to the target and rename: the swap is atomic, and a running
  # server keeps its old binary.
  tmp_target="$BIN_DIR/.$BIN_NAME.tmp.$$"
  cp "$binary" "$tmp_target" || err "cannot write to $BIN_DIR (pass --prefix or --bin-dir)"
  chmod 0755 "$tmp_target"
  mv -f "$tmp_target" "$target" || { rm -f "$tmp_target"; err "cannot replace $target"; }

  say "Installed $("$target" --version </dev/null) to $target"

  # --- PATH ----------------------------------------------------------------------
  case ":${PATH:-}:" in
    *":$BIN_DIR:"* | *":${BIN_DIR%/}:"*)
      found="$(command -v "$BIN_NAME" 2>/dev/null || true)"
      if [ -n "$found" ] && [ "$found" != "$target" ]; then
        say "warning: '$BIN_NAME' in PATH resolves to $found, not $target."
      fi
      ;;
    *)
      say ""
      say "warning: $BIN_DIR is not in PATH. Add it and open a new terminal:"
      case "${SHELL:-}" in
        */zsh) say "  echo 'export PATH=\"$BIN_DIR:\$PATH\"' >> ~/.zshrc" ;;
        */bash)
          if [ "$os" = Darwin ]; then
            say "  echo 'export PATH=\"$BIN_DIR:\$PATH\"' >> ~/.bash_profile"
          else
            say "  echo 'export PATH=\"$BIN_DIR:\$PATH\"' >> ~/.bashrc"
          fi
          ;;
        */fish) say "  fish_add_path '$BIN_DIR'" ;;
        *) say "  echo 'export PATH=\"$BIN_DIR:\$PATH\"' >> ~/.profile" ;;
      esac
      ;;
  esac

  say ""
  say "Next: set up the mailbox and the mail policy, then register the server"
  say "in an MCP client, for example:"
  say "  $BIN_NAME ui"
  say "  $BIN_NAME connect claude-code"
}

main "$@"
