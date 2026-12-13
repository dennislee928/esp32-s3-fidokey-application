# ESP32-S3 FIDO2 Security Key

**[English](#english) · [繁體中文](#繁體中文)**

---

<a id="english"></a>

## English

An ESP32-S3 board running this repository's firmware is a **FIDO2 / CTAP 2.0 USB security key**. You can use it for passkeys and two-step sign-in on any website that supports security keys (WebAuthn). The **ESP32-S3 Key PIN Manager** app (macOS and Windows) sets and changes the key's PIN.

### Contents
1. [Key characteristics](#1-key-characteristics)
2. [Hardware: ports and button](#2-hardware-ports-and-button)
3. [Get the apps](#3-get-the-apps)
4. [First-time setup: set a PIN](#4-first-time-setup-set-a-pin)
5. [Use the key on websites](#5-use-the-key-on-websites)
6. [Change the PIN with the PIN Manager app](#6-change-the-pin-with-the-pin-manager-app)
7. [Factory reset](#7-factory-reset)
8. [Other compatible tools](#8-other-compatible-tools)
9. [Config console (serial)](#9-config-console-serial)
10. [Troubleshooting](#10-troubleshooting)
11. [Security notes](#11-security-notes)
12. [For developers: build, flash, CI](#12-for-developers-build-flash-ci)

### 1. Key characteristics

| Item | Value |
| --- | --- |
| Standard | **FIDO2**, **CTAP 2.0** (`FIDO_2_0`), used by browsers through **WebAuthn** |
| Transport | USB HID, **CTAPHID** (64-byte reports, FIDO usage page `0xF1D0`). No NFC/BLE. |
| USB IDs | VID `0x303A`, PID `0x82F1`. Product "ESP32-S3 FIDO2 Key", manufacturer "esp32s3-fido2-key" |
| CTAP2 commands | `authenticatorGetInfo`, `MakeCredential`, `GetAssertion`, `GetNextAssertion`, `ClientPIN`, `Reset` |
| Algorithm | **ES256** (ECDSA P-256 + SHA-256) |
| Attestation | `packed` **self-attestation** (no vendor certificate). AAGUID `7a1e5f0d-3c9b-4e21-8d52-e32f1d0c0de5` |
| Passkeys (discoverable / resident) | Up to **40** on the key |
| Non-discoverable credentials | Unlimited. The credential ID is wrapped by a master secret on the key, so nothing extra is stored. |
| User presence (UP) | **Short press** of the BOOT button (within 30 s) |
| User verification (UV) | **PIN** only (clientPIN, PIN protocol 1). No fingerprint. |
| PIN rules | 4–63 characters (UTF-8). **8 tries** in total, and the key locks when they run out. After **3 wrong in a row**, unplug and replug before trying again. |
| Not supported | U2F / CTAP1 (legacy-only sites), CTAP 2.1 extras (credential management, hmac-secret, large blobs), enterprise attestation |

### 2. Hardware: ports and button

| Port / control | What it does |
| --- | --- |
| **Native USB port** (labelled `USB`/`OTG`, GPIO19/20) | **The security key itself.** Plug this into the computer to use the key with browsers or the app. |
| **USB-UART port** (labelled `UART`/`COM`, CH340 chip) | Config console (115200 baud) and firmware flashing. You don't need it for everyday use. |
| **BOOT button**, short press | **Approve** a FIDO request (registration, sign-in, reset) |
| **BOOT button**, hold **10 s** while powered | **Factory reset**: erases the PIN and **all** passkeys |
| RST / EN button | Restarts the chip (hardware reset). Firmware can't read it. |

### 3. Get the apps

Download the installers from the GitHub **Releases** page:
<https://github.com/dennislee928/esp32-s3-fidokey-application/releases>

Before the first tagged release, take them from the newest green run under **Actions** → *Build installers* → **Artifacts** (sign-in required): `macos-installers`, `windows-installers`, `firmware`.

| Platform | File | Install |
| --- | --- | --- |
| macOS 13+ (Intel and Apple Silicon) | `ESP32-S3-Key-PIN-Manager-<ver>-macos-universal.dmg` | Open the .dmg and drag the app into **Applications** |
| macOS 13+ | `ESP32-S3-Key-PIN-Manager-<ver>-macos-universal.pkg` | Double-click and follow the installer. The app goes into /Applications. |
| Windows 10/11 x64 | `ESP32-S3-Key-PIN-Manager-<ver>-windows-x64-setup.exe` | Run the installer. It installs WebView2 if it's missing. |
| Windows 10/11 x64 | `ESP32-S3-Key-PIN-Manager-<ver>-windows-x64.msi` | Double-click, or `msiexec /i <file>.msi` (also works for managed deployment) |

**First launch:**
- **macOS**: the app is not notarized by Apple. Right-click the app → **Open** → **Open**. On some versions you need *System Settings → Privacy & Security → Open Anyway*.
- **Windows**: the app asks for **administrator** rights (UAC prompt) because Windows only lets elevated programs talk to FIDO keys directly. SmartScreen may warn about an unknown publisher: choose *More info → Run anyway*.

### 4. First-time setup: set a PIN

A freshly flashed or factory-reset key has **no PIN**. Set one before registering on websites.

1. Plug the key in by its **native USB** port.
2. Open **ESP32-S3 Key PIN Manager**. The top card shows *ESP32-S3 FIDO2 Key* with a green dot.
3. If the key has no PIN, the app is in **Set PIN** mode. Enter the new PIN twice and click **Set PIN**.

You can also set it in Chrome (`chrome://settings/securityKeys` → *Create a PIN*), in Windows Settings, or on the [config console](#9-config-console-serial).

### 5. Use the key on websites

The key works on any site that supports **security keys / passkeys**, such as Google, GitHub, Microsoft, Apple ID, Cloudflare, AWS, Dropbox and Bitwarden.

**Register the key:**
1. In the site's security settings, choose *Add security key*, *Add passkey*, or *Use a security key / another device*.
2. When the browser asks, plug in the key (native USB port).
3. Enter the key's **PIN** if asked.
4. When the browser says *touch your security key*, **short-press BOOT**.
5. Give the key a name on the site, such as "ESP32 key".

**Sign in:** choose *Use security key* or *Use passkey*, enter the PIN if asked, then **short-press BOOT**.

Browser and OS notes:
- **Chrome / Edge / Brave** on macOS, Windows and Linux are fully supported.
- **Safari** (macOS): pick *Security key* / *Other options* in the passkey dialog.
- **Firefox**: supported in current versions (macOS, Windows, Linux).
- **Windows**: browsers go through the built-in Windows security-key dialog, and no administrator rights are needed (only the PIN Manager app needs them).
- **Linux**: you may need udev rules for FIDO devices; the `libfido2` package ships them.

### 6. Change the PIN with the PIN Manager app

1. Plug in the key (native USB port) and open the app. It shows the serial number and **PIN attempts left**.
2. Fill in **Current PIN**, **New PIN** and **Confirm new PIN**.
3. Click **Change PIN**.

The key itself checks the current PIN (CTAP2 `clientPIN changePIN`), and the app never stores it.
- A wrong current PIN shows *"the current PIN is wrong (N attempts left)"*.
- After 3 wrong PINs in a row, **unplug and replug** the key.
- When all 8 attempts are used up, the PIN is **blocked**, and the only way back is a [factory reset](#7-factory-reset). That erases all passkeys.

### 7. Factory reset

This erases the PIN and **every passkey and credential** on the key. Sites where the key was registered can no longer sign in with it, so remove it from those sites and register again.

Any one of these resets the key:
- **Button**: with the key powered, **hold BOOT for 10 seconds**.
- **Browser**: Chrome `chrome://settings/securityKeys` → *Reset your security key*. This has to happen within 10 s of plugging the key in, then short-press BOOT.
- **Console**: `factory-reset`, then short-press BOOT within 10 s.
- **CLI**: `pinctl reset --yes-erase-everything` (see §12).

### 8. Other compatible tools

The key speaks standard CTAP2, so these tools also work with it:

| Tool | What you can do |
| --- | --- |
| Chrome / Edge, `chrome://settings/securityKeys` | Create or change the PIN, reset the key, view sign-in data |
| Windows Settings → Accounts → Sign-in options → **Security key** → Manage | Change the PIN, reset |
| **libfido2** (`brew install libfido2`, or `apt install fido2-tools`) | `fido2-token -L` lists keys; `fido2-token -I <dev>` shows info; `fido2-token -C <dev>` changes the PIN |
| `pinctl` (in this repo) | Scriptable info, change, set-pin and reset |

### 9. Config console (serial)

Connect the **UART port** and open a serial terminal at **115200 8N1**. For example, macOS `screen /dev/cu.usbserial-XXXX 115200`, Windows PuTTY on the COM port, or Linux `screen /dev/ttyUSB0 115200`.

```
status                  PIN set?, retries left, passkeys stored, signature counter
setpin <pin>            set the PIN (only when no PIN is set)
changepin <old> <new>   change the PIN (wrong attempts count against the 8 tries)
factory-reset           erase everything (confirm with a short press on BOOT)
reboot                  restart the key
```

PIN characters are echoed as `*`.

### 10. Troubleshooting

| Problem | Fix |
| --- | --- |
| App says *No ESP32-S3 key connected* | Use the **native USB** port, not UART. Use a data cable, not a charge-only one. Then click **Refresh**. |
| Windows app can't open the key | Run it as administrator; the installed shortcut already asks for this. |
| *Too many wrong PINs in a row* | Unplug and replug the key. |
| *PIN is blocked* | [Factory reset](#7-factory-reset), then set a new PIN. |
| Browser waits forever on *touch your key* | **Short-press** BOOT (under 2 s). A long hold does not count as approval. |
| Site says the key isn't supported | The site may require U2F-only or attested keys, which this key doesn't support. |
| macOS: "app can't be opened" | Right-click → Open, or *Privacy & Security → Open Anyway*. |

### 11. Security notes

- This is a **hobby/DIY key**. Flash encryption and secure boot are **not** enabled, so anyone who has the board physically can read its secrets with a flasher. Don't use it as your only factor for high-value accounts, and always register a backup method.
- The PIN is stored as a truncated SHA-256 hash, as CTAP2 requires, and has 8 tries.
- The serial console works only with physical access. It can set a PIN only when none is set, and changing the PIN requires the old PIN.

### 12. For developers: build, flash, CI

The repository layout:

```
firmware/            Rust no_std firmware (esp-hal 1.2 + embassy + embassy-usb)
internal/ctaphid     Go CTAPHID transport (hidapi)
internal/ctap2       Go CTAP2 client: getInfo, clientPIN (v1/v2), reset
internal/keyservice  High-level operations shared by the app and the CLI
cmd/pinctl           CLI
main.go, app.go, frontend/dist   Wails desktop app
scripts/package-macos.sh         .app → .pkg + .dmg
build/windows/       Windows manifest (requireAdministrator), NSIS script, WiX .wxs
```

**Flash the firmware.** You need the Espressif Rust toolchain (`espup install`) and `cargo install espflash`. Connect the **UART** port.

```sh
cd firmware && ./flash.sh /dev/cu.usbserial-XXXX
# or flash a CI image to offset 0:
espflash write-bin 0x0 esp32s3-fidokey-firmware-merged.bin --port /dev/cu.usbserial-XXXX
```

**Build the macOS installers:**

```sh
go install github.com/wailsapp/wails/v2/cmd/wails@v2.17.2
./scripts/package-macos.sh          # → dist/*.dmg, dist/*.pkg
```

**CLI:**

```sh
go run ./cmd/pinctl info
FIDO_CUR_PIN=… FIDO_NEW_PIN=… go run ./cmd/pinctl change
FIDO_NEW_PIN=… go run ./cmd/pinctl set-pin
go run ./cmd/pinctl reset --yes-erase-everything   # waits for replug, then resets
```

**CI:** `.github/workflows/build.yml` builds the macOS .dmg and .pkg, the Windows setup .exe (NSIS) and .msi (WiX 5), and the firmware image on every push. Pushing a tag like `v1.0.0` publishes them all to a GitHub Release.

---

<a id="繁體中文"></a>

## 繁體中文

燒錄本專案韌體的 ESP32-S3 開發板就是一支 **FIDO2 / CTAP 2.0 USB 實體安全金鑰**。凡是支援安全金鑰（WebAuthn）的網站，都能用它登入密碼金鑰（Passkey）或做兩步驟驗證。**ESP32-S3 Key PIN Manager** 應用程式（macOS / Windows）可以設定與變更金鑰的 PIN 碼。

### 目錄
1. [金鑰特性](#1-金鑰特性)
2. [硬體：連接埠與按鈕](#2-硬體連接埠與按鈕)
3. [取得應用程式](#3-取得應用程式)
4. [首次設定：設定 PIN](#4-首次設定設定-pin)
5. [在網站上使用金鑰](#5-在網站上使用金鑰)
6. [用 PIN Manager 變更 PIN](#6-用-pin-manager-變更-pin)
7. [恢復原廠設定](#7-恢復原廠設定)
8. [其他相容工具](#8-其他相容工具)
9. [設定主控台（序列埠）](#9-設定主控台序列埠)
10. [疑難排解](#10-疑難排解)
11. [安全性說明](#11-安全性說明)
12. [開發者：建置、燒錄、CI](#12-開發者建置燒錄ci)

### 1. 金鑰特性

| 項目 | 內容 |
| --- | --- |
| 標準 | **FIDO2**、**CTAP 2.0**（`FIDO_2_0`），瀏覽器透過 **WebAuthn** 使用 |
| 傳輸方式 | USB HID，**CTAPHID**（64 位元組報告，FIDO usage page `0xF1D0`），不支援 NFC/BLE |
| USB ID | VID `0x303A`、PID `0x82F1`，產品名稱「ESP32-S3 FIDO2 Key」，製造商「esp32s3-fido2-key」 |
| CTAP2 指令 | `authenticatorGetInfo`、`MakeCredential`、`GetAssertion`、`GetNextAssertion`、`ClientPIN`、`Reset` |
| 演算法 | **ES256**（ECDSA P-256 + SHA-256） |
| 認證聲明（Attestation） | `packed` **自我認證**（無廠商憑證），AAGUID `7a1e5f0d-3c9b-4e21-8d52-e32f1d0c0de5` |
| 密碼金鑰（可探索 / 常駐憑證） | 金鑰內最多 **40** 組 |
| 不可探索憑證 | 數量不限。憑證 ID 由金鑰內的主密鑰封裝，不必另外儲存。 |
| 使用者在場（UP） | **短按** BOOT 按鈕（30 秒內） |
| 使用者驗證（UV） | 僅支援 **PIN**（clientPIN，PIN 協定 1），沒有指紋 |
| PIN 規則 | 4–63 個字元（UTF-8）。總共可試 **8 次**，用完即鎖定。**連續錯 3 次**須拔插金鑰才能再試。 |
| 不支援 | U2F / CTAP1（只支援舊標準的網站）、CTAP 2.1 擴充功能（憑證管理、hmac-secret、large blob）、企業認證 |

### 2. 硬體：連接埠與按鈕

| 連接埠 / 按鈕 | 功能 |
| --- | --- |
| **原生 USB 埠**（標示 `USB`/`OTG`，GPIO19/20） | **安全金鑰本體。** 在瀏覽器或應用程式中使用時，請插這個埠。 |
| **USB-UART 埠**（標示 `UART`/`COM`，CH340 晶片） | 設定主控台（115200 鮑率）與燒錄韌體，日常使用不需要 |
| **BOOT 按鈕**，短按 | **核准** FIDO 請求（註冊、登入、重設） |
| **BOOT 按鈕**，通電時長按 **10 秒** | **恢復原廠設定**：清除 PIN 及**所有**密碼金鑰 |
| RST / EN 按鈕 | 重新啟動晶片（硬體重置），韌體無法讀取 |

### 3. 取得應用程式

請到 GitHub **Releases** 頁面下載安裝檔：
<https://github.com/dennislee928/esp32-s3-fidokey-application/releases>

在第一個正式版本發布之前，請到 **Actions** → *Build installers* → 最新一次成功的執行 → **Artifacts** 下載（須登入）：`macos-installers`、`windows-installers`、`firmware`。

| 平台 | 檔案 | 安裝方式 |
| --- | --- | --- |
| macOS 13 以上（Intel 與 Apple Silicon） | `ESP32-S3-Key-PIN-Manager-<版本>-macos-universal.dmg` | 開啟 .dmg，把 App 拖進「應用程式」 |
| macOS 13 以上 | `ESP32-S3-Key-PIN-Manager-<版本>-macos-universal.pkg` | 點兩下依指示安裝，App 會裝到 /Applications |
| Windows 10/11 x64 | `ESP32-S3-Key-PIN-Manager-<版本>-windows-x64-setup.exe` | 執行安裝程式，缺少 WebView2 時會自動安裝 |
| Windows 10/11 x64 | `ESP32-S3-Key-PIN-Manager-<版本>-windows-x64.msi` | 點兩下，或執行 `msiexec /i <檔名>.msi`（也適合集中部署） |

**第一次開啟：**
- **macOS**：本 App 未經 Apple 公證。請在 App 上按右鍵 → **打開** → **打開**。部分版本須到「系統設定 → 隱私權與安全性 → 強制打開」。
- **Windows**：App 會要求**系統管理員**權限（UAC 提示），因為 Windows 只允許提升權限的程式直接存取 FIDO 金鑰。若 SmartScreen 警告「未知的發行者」，請選「其他資訊 → 仍要執行」。

### 4. 首次設定：設定 PIN

剛燒錄或剛恢復原廠設定的金鑰**沒有 PIN**。請先設定 PIN，再到網站註冊。

1. 用**原生 USB 埠**連接金鑰。
2. 開啟 **ESP32-S3 Key PIN Manager**，上方卡片會出現綠點與「ESP32-S3 FIDO2 Key」。
3. 金鑰沒有 PIN 時，App 會自動切換到**設定 PIN** 模式。輸入兩次新 PIN，按 **Set PIN**。

也可以用 Chrome（`chrome://settings/securityKeys` → 建立 PIN）、Windows 設定，或[設定主控台](#9-設定主控台序列埠)來設定。

### 5. 在網站上使用金鑰

凡是支援**安全金鑰 / 密碼金鑰**的網站都能使用，例如 Google、GitHub、Microsoft、Apple ID、Cloudflare、AWS、Dropbox、Bitwarden。

**註冊金鑰：**
1. 在網站的安全性設定中，選「新增安全金鑰」、「新增密碼金鑰」或「使用安全金鑰／其他裝置」。
2. 瀏覽器提示時，插入金鑰（原生 USB 埠）。
3. 若被要求，輸入金鑰的 **PIN**。
4. 瀏覽器顯示「請觸碰安全金鑰」時，**短按 BOOT**。
5. 在網站上替金鑰命名，例如「ESP32 金鑰」。

**登入：** 選「使用安全金鑰」或「使用密碼金鑰」，必要時輸入 PIN，再**短按 BOOT**。

瀏覽器與作業系統說明：
- **Chrome / Edge / Brave**（macOS、Windows、Linux）完整支援。
- **Safari**（macOS）：在密碼金鑰對話框選「安全金鑰」或「其他選項」。
- **Firefox**：目前版本皆支援（macOS、Windows、Linux）。
- **Windows**：瀏覽器會使用 Windows 內建的安全金鑰對話框，不需要系統管理員權限（只有 PIN Manager App 需要）。
- **Linux**：可能需要 FIDO 裝置的 udev 規則，`libfido2` 套件已內附。

### 6. 用 PIN Manager 變更 PIN

1. 插入金鑰（原生 USB 埠）並開啟 App。畫面會顯示序號與**剩餘 PIN 嘗試次數**。
2. 填寫「**Current PIN**（目前 PIN）」、「**New PIN**（新 PIN）」與「**Confirm new PIN**（確認新 PIN）」。
3. 按 **Change PIN**。

目前 PIN 由金鑰本身驗證（CTAP2 `clientPIN changePIN`），App 不會儲存 PIN。
- 目前 PIN 輸入錯誤時，會顯示「the current PIN is wrong (N attempts left)」。
- 連續錯 3 次後，請**拔掉再插回**金鑰。
- 8 次全部用完後 PIN 會被**封鎖**，只能[恢復原廠設定](#7-恢復原廠設定)，而這會清除所有密碼金鑰。

### 7. 恢復原廠設定

這會清除 PIN 以及金鑰上**所有的密碼金鑰與憑證**。已註冊此金鑰的網站將無法再用它登入，請到那些網站移除舊金鑰，再重新註冊。

以下任一方式都能重設：
- **按鈕**：金鑰通電時，**按住 BOOT 10 秒**。
- **瀏覽器**：Chrome `chrome://settings/securityKeys` →「重設安全金鑰」。須在插入金鑰後 10 秒內操作，再短按 BOOT。
- **主控台**：輸入 `factory-reset`，並在 10 秒內短按 BOOT。
- **CLI**：`pinctl reset --yes-erase-everything`（見第 12 節）。

### 8. 其他相容工具

金鑰使用標準 CTAP2，因此以下工具也能使用：

| 工具 | 用途 |
| --- | --- |
| Chrome / Edge 的 `chrome://settings/securityKeys` | 建立或變更 PIN、重設金鑰、查看登入資料 |
| Windows 設定 → 帳戶 → 登入選項 → **安全性金鑰** → 管理 | 變更 PIN、重設 |
| **libfido2**（`brew install libfido2` 或 `apt install fido2-tools`） | `fido2-token -L` 列出金鑰；`fido2-token -I <裝置>` 顯示資訊；`fido2-token -C <裝置>` 變更 PIN |
| 本專案的 `pinctl` | 可寫成腳本的查詢、變更、設定 PIN 與重設 |

### 9. 設定主控台（序列埠）

連接 **UART 埠**，用 **115200 8N1** 開啟序列終端機。例如 macOS 用 `screen /dev/cu.usbserial-XXXX 115200`，Windows 用 PuTTY 連到對應的 COM 埠，Linux 用 `screen /dev/ttyUSB0 115200`。

```
status                  PIN 是否已設定、剩餘次數、已存密碼金鑰數、簽章計數器
setpin <pin>            設定 PIN（僅限尚未設定時）
changepin <舊> <新>     變更 PIN（輸錯會計入 8 次限制）
factory-reset           清除全部資料（短按 BOOT 確認）
reboot                  重新啟動金鑰
```

輸入的 PIN 會以 `*` 顯示。

### 10. 疑難排解

| 問題 | 解決方式 |
| --- | --- |
| App 顯示「No ESP32-S3 key connected」 | 請插**原生 USB 埠**而非 UART 埠，並使用傳輸線（不要用純充電線），再按 **Refresh**。 |
| Windows 上 App 無法開啟金鑰 | 以系統管理員身分執行；安裝後的捷徑已會要求此權限。 |
| 「Too many wrong PINs in a row」 | 拔掉再插回金鑰。 |
| 「PIN is blocked」 | [恢復原廠設定](#7-恢復原廠設定)後重新設定 PIN。 |
| 瀏覽器一直停在「請觸碰金鑰」 | **短按** BOOT（2 秒內放開）。長按不算核准。 |
| 網站顯示不支援此金鑰 | 該網站可能只接受 U2F 金鑰或要求廠商認證，本金鑰不支援。 |
| macOS 顯示「無法打開 App」 | 右鍵 → 打開，或到「隱私權與安全性 → 強制打開」。 |

### 11. 安全性說明

- 這是 **DIY／愛好者等級**的金鑰。開發板**未啟用**快閃記憶體加密與安全開機，拿到實體開發板的人可以用燒錄工具讀出機密。請勿把它當成高價值帳號的唯一驗證方式，並務必註冊備援方式。
- PIN 依 CTAP2 規範以截短的 SHA-256 雜湊儲存，總共可試 8 次。
- 序列主控台必須實體連接才能使用。只有在尚未設定 PIN 時才能直接設定，變更 PIN 必須提供舊 PIN。

### 12. 開發者：建置、燒錄、CI

專案結構：

```
firmware/            Rust no_std 韌體（esp-hal 1.2 + embassy + embassy-usb）
internal/ctaphid     Go CTAPHID 傳輸層（hidapi）
internal/ctap2       Go CTAP2 用戶端：getInfo、clientPIN（v1/v2）、reset
internal/keyservice  App 與 CLI 共用的高階操作
cmd/pinctl           命令列工具
main.go, app.go, frontend/dist   Wails 桌面 App
scripts/package-macos.sh         .app → .pkg + .dmg
build/windows/       Windows manifest（requireAdministrator）、NSIS 腳本、WiX .wxs
```

**燒錄韌體：** 需要 Espressif Rust 工具鏈（`espup install`）及 `cargo install espflash`，並連接 **UART** 埠。

```sh
cd firmware && ./flash.sh /dev/cu.usbserial-XXXX
# 或把 CI 產生的映像檔燒到位址 0：
espflash write-bin 0x0 esp32s3-fidokey-firmware-merged.bin --port /dev/cu.usbserial-XXXX
```

**建置 macOS 安裝檔：**

```sh
go install github.com/wailsapp/wails/v2/cmd/wails@v2.17.2
./scripts/package-macos.sh          # → dist/*.dmg、dist/*.pkg
```

**CLI：**

```sh
go run ./cmd/pinctl info
FIDO_CUR_PIN=… FIDO_NEW_PIN=… go run ./cmd/pinctl change
FIDO_NEW_PIN=… go run ./cmd/pinctl set-pin
go run ./cmd/pinctl reset --yes-erase-everything   # 等待拔插後執行重設
```

**CI：** 每次 push 時，`.github/workflows/build.yml` 會建置 macOS .dmg 與 .pkg、Windows setup .exe（NSIS）與 .msi（WiX 5），以及韌體映像檔。推送如 `v1.0.0` 的標籤會把它們全部發布到 GitHub Release。
