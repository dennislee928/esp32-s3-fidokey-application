#!/usr/bin/env bash
# Build and flash the firmware through the board's USB-UART ("config") port.
# Usage: ./flash.sh [/dev/cu.usbserial-XXXX]
set -euo pipefail
cd "$(dirname "$0")"
PORT="${1:-$(ls /dev/cu.usbserial-* /dev/ttyUSB* 2>/dev/null | head -1)}"
[ -n "$PORT" ] || { echo "No USB-UART port found; plug the key into its UART port." >&2; exit 1; }
[ -f "$HOME/export-esp.sh" ] && source "$HOME/export-esp.sh"
cargo build --release
espflash flash --chip esp32s3 --port "$PORT" target/xtensa-esp32s3-none-elf/release/esp32s3-fidokey
