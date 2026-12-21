#!/usr/bin/env bash
set -Eeuo pipefail

# Install Wardriver Lite's safe core runtime dependencies on Debian-family Linux.
# Hashcat/HCXTools and other wireless-audit utilities are intentionally excluded:
# Wardriver inventories those tools only and does not need them to run.

if [[ "${EUID}" -eq 0 ]]; then
  SUDO=""
elif command -v sudo >/dev/null 2>&1; then
  SUDO="sudo"
else
  echo "ERROR: Run as root or install sudo first." >&2
  exit 1
fi

if [[ ! -r /etc/os-release ]]; then
  echo "ERROR: Cannot identify this Linux distribution." >&2
  exit 1
fi
# shellcheck disable=SC1091
source /etc/os-release
case "${ID:-}" in
  debian|ubuntu|parrot|kali|linuxmint|pop) ;;
  *)
    case " ${ID_LIKE:-} " in
      *" debian "*|*" ubuntu "*) ;;
      *) echo "ERROR: This installer supports Debian-family distributions only." >&2; exit 1 ;;
    esac
    ;;
esac

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
PACKAGE_FILE="${SCRIPT_DIR}/requirements-system.txt"
if [[ ! -r "${PACKAGE_FILE}" ]]; then
  echo "ERROR: Missing system package list: ${PACKAGE_FILE}" >&2
  exit 1
fi

mapfile -t PACKAGES < <(grep -Ev '^[[:space:]]*(#|$)' "${PACKAGE_FILE}")
if [[ "${#PACKAGES[@]}" -eq 0 ]]; then
  echo "ERROR: No system packages listed in ${PACKAGE_FILE}" >&2
  exit 1
fi

echo "Installing Wardriver Lite core dependencies: ${PACKAGES[*]}"
${SUDO} apt-get update
${SUDO} apt-get install -y "${PACKAGES[@]}"

echo
echo "Dependency installation complete."
echo "Launch GUI: python3 wardriver.py --widget"
echo "Launch TUI: python3 wardriver.py"
echo "Note: NetworkManager must be installed and running for Wi-Fi discovery."
