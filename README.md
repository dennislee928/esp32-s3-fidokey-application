# ESP32-S3 FIDO2 Key: firmware + PIN manager app

This repository contains:

- **`firmware/`**: Rust (no_std, esp-hal + embassy) firmware that turns an ESP32-S3 board into a FIDO2 / CTAP 2.0 security key, with a PIN, passkeys, and a serial config console.
- **The desktop app** (Go + Wails): **ESP32-S3 Key PIN Manager**. Plug in the key, enter the current PIN and choose a new one. If the key has no PIN yet, it sets the first one.
- **Installers**: `.dmg` and `.pkg` for macOS (universal), and a setup `.exe` and `.msi` for Windows x64. GitHub Actions builds them.

## The key

| Port / control | Purpose |
| --- | --- |
| Native USB port (GPIO19/20) | FIDO HID security key (`303a:82f1`, "ESP32-S3 FIDO2 Key"). Browsers and the app use this port. |
| USB-UART port (CH340, 115200 8N1) | Config console and flashing |
| **BOOT button**, short press | Approve a FIDO/CTAP request (user presence) |
| **BOOT button**, hold ≥ 10 s while powered | **Factory reset**: erases the PIN and all passkeys |

> The board's RST/EN button hard-resets the chip, so firmware can't read it. All button gestures use BOOT (GPIO0).

Firmware features:
- CTAP 2.0 commands `getInfo`, `makeCredential`, `getAssertion`, `getNextAssertion`, `clientPIN` (PIN protocol 1) and `reset`.
- ES256 credentials. Non-resident credential IDs are wrapped by a device master secret.
- Up to 40 resident (discoverable) passkeys.
- The PIN gets 8 tries. After 3 wrong PINs in a row, the key must be replugged.

### Config console (UART port, 115200 baud)

```
status                  PIN state, retries, stored passkeys
setpin <pin>            set the PIN (only when no PIN is set)
changepin <old> <new>   change the PIN
factory-reset           erase everything (confirm with a short press on BOOT)
reboot
```

For example, `screen /dev/cu.usbserial-10 115200`.

### Build and flash the firmware

You need the Espressif Rust toolchain (`espup install`) and `espflash` (`cargo install espflash`).

```sh
cd firmware
./flash.sh /dev/cu.usbserial-10     # builds, then flashes through the UART port
```

After flashing, the key has no PIN. Set one in the app, or with `setpin` on the console.

## The PIN manager app

The app finds ESP32-S3 keys (USB vendor 0x303a) and shows how many PIN attempts are left. It changes the PIN with the standard CTAP2 `clientPIN changePIN` command, so the key itself checks the current PIN and counts wrong attempts.

- **macOS**: the app has an ad-hoc signature and is not notarized. On first launch, right-click the app → **Open**.
- **Windows**: the app asks for administrator rights, because Windows only lets elevated programs talk to FIDO keys directly. Both installers need the Microsoft Edge WebView2 runtime, which is built into Windows 10/11. The setup `.exe` installs it if it's missing.

### Build locally (macOS)

```sh
go install github.com/wailsapp/wails/v2/cmd/wails@v2.17.2
./scripts/package-macos.sh          # → dist/*.dmg, dist/*.pkg
```

### CLI (`cmd/pinctl`)

```sh
go run ./cmd/pinctl info
FIDO_CUR_PIN=… FIDO_NEW_PIN=… go run ./cmd/pinctl change
FIDO_NEW_PIN=… go run ./cmd/pinctl set-pin
go run ./cmd/pinctl reset --yes-erase-everything   # CTAP reset, within 10 s of plug-in
```

### CI / releases

`.github/workflows/build.yml` builds:
- the macOS `.dmg` and `.pkg`,
- the Windows setup `.exe` (NSIS) and `.msi` (WiX 5),
- the firmware image (`.bin` / `.elf`).

Pushing a `v*` tag attaches everything to a GitHub Release.
