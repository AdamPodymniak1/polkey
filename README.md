# Polkey

> Swiss Knife for all your cybersecurity needs

Polkey is an advanced, hardware-based cybersecurity multitool built on the ESP32-S3. It serves as a secure password vault, a FIDO2/WebAuthn authenticator (passes open-source FIDO2 compliance tests, not FIDO Certified), and a TOTP generator, over USB and optionally over Bluetooth LE, with a browser extension, an Android app and a desktop app for Windows and Linux. The extension, the desktop app and the Android app (on Android 14 or later) can act as a passkey provider, so passkeys work over Bluetooth too. Featuring biometric authentication, True Random Number Generation (TRNG), AES-GCM encryption, and cutting-edge Post-Quantum Cryptography (ML-DSA), Polkey provides enterprise-grade security in a portable, self-contained hardware token.

---

## Key Features

### Chrome Extension Integration

* **WebSerial and Web Bluetooth Link:** Establishes an authenticated, encrypted connection with the ESP32-S3 board through `dashboard.html`, over USB (Web Serial) or Bluetooth LE (Web Bluetooth). The device signs the ECDH P-256 key exchange with its own identity key, the extension remembers that key after you compare the pairing code shown on the OLED, and every message is protected with AES-256-GCM with separate keys and counters per direction.


* **Passkey Provider:** With **Use Polkey for passkeys on websites** turned on, website registration and sign-in go to the key through the extension's encrypted tunnel, over USB or Bluetooth. A window shows the site, asks for the key's PIN (or fingerprint) and lets you choose the account, or hand the request back to the browser. See [Passkeys over Bluetooth](#passkeys-over-bluetooth).


* **Popup Control:** Connecting, pairing, autofill for the open page and every other function except typed terminal commands are available from the popup. Over USB the extension offers and opens only the key's own port (vendor `0x303A`), not the board's UART port. See [Chrome Extension Installation](#chrome-extension-installation) for Bluetooth.


* **Context Menu Autofill:** Right-click context menu options to autofill saved credentials or automatically generate and save new passwords for the active domain.


* **Live TOTP Dashboard:** Displays dynamic 6-digit TOTP codes with a 30-second progress timer and one-click copy-to-clipboard functionality.


* **Vault & Key Management:** Search, add, and delete stored passwords, FIDO2 passkeys, and TOTP secrets directly from the browser popup. Site icons are generated locally; the extension does not ask any external service for them.


* **Biometric & Hardware Notifications:** Prompts badge alerts (`TOUCH`) and open popups whenever physical approval is required by the ESP32 hardware, and shows why a request failed (timeout, conflict, PIN delay, modified storage).


* **Hardware Administration & Diagnostics:** Trigger fingerprint enrollments, change default FIDO2 cryptographic algorithms, or run automated subsystem diagnostics from the settings tab.



### Advanced Cryptography & FIDO2

* **FIDO2 & WebAuthn:** Supports MakeCredential and GetAssertion flows, Resident Passkeys, and the CTAP2 HID protocol. Passes the open-source [`solokeys/fido2-tests`](https://github.com/solokeys/fido2-tests) compliance suite (194 passed, 8 skipped as Trezor- or NFC-only; run on 2026-11-30 with the `pm-fp-oled-test` build, which simulates user presence, using a locally adjusted copy of the suite). It is **not certified** by the FIDO Alliance and has not been run against the official FIDO Alliance Conformance Tools.


* **Post-Quantum Ready:** Implements ML-DSA (44, 65, 87) alongside standard algorithms (ES256, Ed25519, RS256), using [mldsa-native](https://github.com/pq-code-package/mldsa-native) v2.1.0 in its reduced-RAM mode, so it works with Bluetooth enabled. Only a 32-byte seed is stored per ML-DSA credential.


* **FIDO2 Extensions:** Supports `hmac-secret` (used for offline login environments like Windows Hello), `credProtect`, `credBlob` and large blobs. PIN/UV tokens obtained with permissions are limited to those permissions, bound to the relying party, and short-lived.


* **Per-Credential Signature Counters:** Each credential has its own counter, so services cannot correlate activity.


* **Backwards Compatibility:** Includes support for legacy U2F protocols.


* **Fixed AAGUID:** Every device reports the same model identifier (`2bdfc868-9311-6a28-ec2a-83dbb1d42ad7`), so websites cannot use it to tell units apart.



### Bluetooth LE

* **FIDO2/U2F over BLE:** The CTAP 2.1 Bluetooth transport (service `0xFFFD`). LE Secure Connections with a passkey shown on the key, bonding, pairing only in a 60-second window, at most three paired devices, private addresses. Bluetooth is **off by default**.
* **Password manager over BLE:** The same JSON protocol and encrypted tunnel as over USB, on a separate GATT service. One session at a time, USB takes priority. Factory reset, the first PIN and the FIDO reset work over USB only.
* **Operating system support:** The password manager works over Bluetooth in the extension and the Android app. **Android 14 and Windows 11 do not offer Bluetooth security keys in their sign-in dialogs.** A passkey provider replaces them (below): the extension or the desktop app on a computer, the Android app on a phone with Android 14 or later. Without a provider, use USB for FIDO logins on Android.


### NFC

* **FIDO2/CTAP2 over NFC:** A PN532 module (SPI) makes the key readable by Windows 11 (PC/SC reader) and Android, whose sign-in dialogs offer USB and NFC keys. Own driver, no extra library; builds with `-nonfc` leave it out. Tested on hardware with an Android phone (Chrome, webauthn.io): registration and sign-in with a PIN. Windows with an NFC reader has not been tested yet.
* **Limits of the chip:** The PN532 accepts frames of about 250 bytes only, so over NFC only ES256 and Ed25519 credentials work (RS256 and ML-DSA are refused on registration and skipped on sign-in; they still work over USB and Bluetooth), `getInfo` is shortened, registration uses attestation format `none`, and only `makeCredential`, `getAssertion`, `getInfo`, `clientPIN`, `getNextAssertion` and `selection` are served. Holding the phone to the reader counts as the touch (user presence) and the PIN is the verification; the fingerprint is not used over NFC.
* **Use:** Keep the phone on the reader for the whole operation, including typing the PIN. The "no app can open this NFC tag" message of Android is harmless.
* **Full FIDO over NFC with the Android app:** In the app press **Connect over NFC** and hold the key to the back of the phone. The app then reads the key itself and carries the same encrypted tunnel as over USB and Bluetooth through a second NFC applet, so all algorithms (RS256, ML-DSA), `packed` attestation and large responses work. Holding the phone counts as the touch, the PIN is the verification (no fingerprint), and the phone vibrates when you may move it away (while you type the PIN and at the end). The password manager works too, but `FACTORY_RESET`, `CREATE_PIN` and `set_pin` stay USB-only, and after three wrong PINs a touch on the key is required.


### Passkeys over Bluetooth

Browsers and operating systems do not let programs use the key's FIDO Bluetooth service, so the providers carry CTAP2 inside the same authenticated tunnel as the password manager (`CTAP` and `CTAP_CANCEL` commands; makeCredential, getAssertion, getInfo, clientPIN token operations, getNextAssertion and selection only; no vault login needed). The private keys never leave the device, and registration and sign-in still need a touch.

| Provider | Where it works |
|---|---|
| Browser extension | websites in Chromium-based browsers; off by default |
| Desktop app on Windows 11 | browsers and programs that use the Windows passkey dialog |
| Desktop app on Linux | programs that support USB security keys, through a virtual key |
| Android app on Android 14 or later | websites in trusted browsers on the phone, such as Chrome, Firefox, Brave and Edge |

Signing in to the operating system itself is not supported. Any program that can open the key's serial port, or a paired Bluetooth device, can send these requests, so touch only for operations you started.


### Secure Vault & Storage

* **Hardware Password Manager:** Store credentials encrypted with AES-GCM; each ciphertext is bound to its site and login. Generated passwords are drawn without modulo bias.


* **TOTP Authenticator:** Generate time-based 6-digit codes via a standard HMAC-SHA1 moving counter (secrets of up to 64 bytes).


* **Protected Storage:** Pure binary and JSON-based EEPROM/SPIFFS storage for FIDO2 keys and passwords. Hashes kept in NVS detect files changed outside the firmware; the device then accepts only a reset.


* **PBKDF2 Derivation:** Master PIN securely derived using PBKDF2 with strict iteration limits.



### Biometric & Hardware Security

* **Biometric User Verification (UV):** Fingerprint enrollment and verification tied directly to credential access and FIDO2 assertions. Enrolling stores the finger in a free slot and keeps the existing ones; adding another finger first requires a touch with an enrolled one. A fingerprint cannot obtain permission to manage fingerprints or change authenticator settings; that needs the PIN. After 8 failed attempts fingerprint verification is blocked until the correct PIN is entered; a touch is still accepted to select the key, so that the PIN prompt can be reached.


* **Brute-Force Protection:** An attempt is counted before it is checked. Over serial, after 3 wrong PINs every further attempt is delayed (up to 30 s) and needs a touch, and the screen warns before the attempt that can wipe the device. A secure wipe is triggered after 10 invalid PIN attempts. Every reset, including this wipe, invalidates all previously registered FIDO credentials.


* **Physical Confirmation:** Releasing, changing, deleting, exporting and importing data, changing the PIN, purging and factory reset all require a touch. Only one operation can wait for the sensor at a time; if a FIDO request and a serial request collide, both are cancelled. The OLED shows the operation and the site.


* **Hardware TRNG:** Keys, salts, nonces and secrets come from the ESP32-S3 hardware random number generator (`esp_random` / `esp_fill_random`). `setup()` calls `bootloader_random_enable()` before any key material is generated, which feeds the generator with internal noise sampled by the SAR ADC. When Bluetooth is enabled that source is switched off right before the radio starts, and radio noise feeds the generator instead. The chip also mixes in its always-on 8 MHz internal oscillator as a secondary source.



---

## How It Works

1. **Hardware Connection & Pairing:** Connect from the popup or from the terminal tab; the tab holds the WebSerial or Web Bluetooth connection with the ESP32-S3, and both sides set up an encrypted tunnel. On the first connection, or after a factory reset, compare the pairing code in the popup or the terminal tab with the one on the device and confirm. Plain-text commands are rejected.


2. **Authentication:** The user unlocks the vault by submitting the master PIN in the popup or the app; a fingerprint cannot unlock it. Fingerprint (or button) approval on the device is requested separately for sensitive operations. The session ends after 5 minutes of inactivity, when the port is closed or when the Bluetooth connection is lost.


3. **Password Autofill:** When visiting a website, right-clicking on an input field allows you to select **Autofill Saved Password** or **Generate Polkey Password & Save**. The extension requests the credential from the ESP32-S3 over the secure tunnel and automatically fills in the password input on the active page. Autofill works only on HTTPS pages, `localhost` and local files, fills the form that was right-clicked, and is abandoned if the tab has moved to another page before the password arrives.


4. **TOTP Generation:** Opening the TOTP tab retrieves current epoch-synchronized 6-digit codes from the hardware, automatically updating the countdown timer every second.


5. **Bluetooth:** Set a PIN over USB, then enable Bluetooth in the extension or the app (the key restarts) and open pairing. Pair the phone or computer with the code shown on the OLED. On builds with a display you can also hold the button on **GPIO15** for 3 seconds and confirm with a touch. The serial commands are `BLE_STATUS`, `BLE_ENABLE`, `BLE_DISABLE`, `BLE_PAIR` and `BLE_FORGET`. Every reset removes the pairings and turns Bluetooth off.


6. **Passkeys:** Turn the provider on in the extension popup (reload pages that were already open), connect the key, then register or sign in on a website and choose **Use Polkey** in the window that opens. Browsers may list the key as an unknown Bluetooth device, because it advertises no name outside pairing. Connecting over Bluetooth can take from a few seconds to a few minutes with some adapters; the connection is retried automatically, but an attempt may still fail and has to be repeated. If every attempt fails on Windows, turn Bluetooth off and on. For passkeys on a phone see [Android App](#android-app).



---

## Chrome Extension Installation

1. Open Google Chrome (or any Chromium-based browser like Brave or Edge).
2. Navigate to `chrome://extensions/` in your address bar.
3. Enable **Developer mode** using the toggle switch in the top-right corner.
4. Click the **Load unpacked** button in the top-left menu.
5. Select the extension directory containing `manifest.json`, `background.js`, `popup.html`, and `dashboard.html`.


6. Click the extension icon in your browser toolbar, then **Connect over USB**, or **Connect over Bluetooth** after pairing the key in the system Bluetooth settings. The first time, the browser asks for access to the device on the terminal tab; the popup leads you there.
7. Chrome cannot show its device list in the popup. To connect over Bluetooth without leaving the popup, set `chrome://flags/#enable-web-bluetooth-new-permissions-backend` (**Use the new permissions backend for Web Bluetooth**) to **Enabled**, restart the browser and choose the key once. The flag is experimental and applies to the whole browser; without it every Bluetooth connection requires choosing the key on the terminal tab.



---

## Desktop App

The app in `desktop/` (Rust and Tauri 2, English interface) connects to the key over USB or Bluetooth and offers it to the system as a passkey provider. Pair the key in the system Bluetooth settings first, connect, compare the pairing code, then click **Turn on**.

**Windows 11.** The app registers as a Windows passkey plugin. Turn on developer mode, then install it as a package and enable **Polkey** under Settings > Accounts > Passkeys > Advanced options:

```powershell
powershell -ExecutionPolicy Bypass -File desktop\windows\install.ps1 -Executable <path to polkey-desktop.exe>
```

Add `-Remove` to uninstall. Turn the extension's provider off while you use the app, otherwise the extension takes browser requests first. Windows lists in its picker the passkeys created through the app.

**Linux.** The app creates a virtual FIDO HID key through `/dev/uhid`. Give your user access with the rule in `desktop/linux/70-polkey-uhid.rules` and the `polkey` group, then run `sudo modprobe uhid`. Note that members of that group can create any virtual input device, including keyboards.

**Building.**

```bash
cd desktop
cargo test -p polkey-core
cargo build --release -p polkey-desktop          # Linux: needs GTK 3, WebKitGTK 4.1 and D-Bus development packages
XWIN_ACCEPT_LICENSE=1 cargo xwin build --release --target x86_64-pc-windows-msvc -p polkey-desktop
```

---

## Android App

The Flutter app in `app/` (Android 8 or later) manages the vault, passkeys, TOTP codes, settings, backups and the key's Bluetooth settings, over USB (with a data cable) or Bluetooth, and can act as an autofill service for passwords in supported browsers (HTTPS pages only). It locks as soon as it goes to the background.

```
cd app
flutter test
flutter build apk --release
```

The tests of the passkey provider use a software key in `tests/extension/` and need Node.js. The package is signed with the debug key of the build machine.

**Passkeys on the phone (Android 14 or later).** The sign-in dialog of Android offers security keys over USB or NFC only, so the app registers as a passkey provider and carries CTAP2 through the encrypted tunnel, over Bluetooth, USB or NFC.

1. Connect to the key in the app, compare the pairing code and sign in with the PIN.
2. Open **Settings** in the app, choose **Passkey provider settings** and enable **Polkey** on the system screen. If the browser does not offer it, check which password and autofill service the browser uses.
3. On a website or in an app start registration or sign-in and pick **Polkey security key** in the system dialog.
4. The app connects to the last used key by itself, asks for the PIN or a fingerprint and for a touch on the key, and lets you choose the account. Over NFC (pick **Connect over NFC** in the app once) you hold the key to the phone instead: only the PIN is asked and no touch is needed.

Browsers have to be on Google's list of trusted browsers; a copy of the list is built into the app. A native app is served only when Android has verified the passkey's domain for it (its app links), because the app has no Internet permission and cannot download the domain's `assetlinks.json`; apps that list the domain only in that file are refused. A small test app is in `tests/android_app`. A key that has not been paired in the app is refused on the passkey screen.

---

## Hardware Requirements & Wiring

This project is built for the ESP32-S3 microcontroller. It requires an SSD1306 SPI OLED display and an Adafruit/Synochip optical fingerprint scanner.

### Pinout Configuration

**Fingerprint Scanner (UART):**

* Green -> GND


* Orange -> PIN 17 (TX)


* Yellow -> PIN 16 (RX)


* White -> 3V3


* Red -> Not Connected


* Black -> 3V3



**OLED Display (SSD1306 - SPI):**

* GND -> GND


* VCC -> 3V3


* SCK -> PIN 12


* SDA -> PIN 11


* RES -> PIN 13


* DC -> PIN 9


* CS -> PIN 10


**Bluetooth pairing button (optional, builds with OLED):**

* One side -> PIN 15


* Other side -> GND


**NFC reader (optional, PN532 module, SPI; module switches SEL0 = OFF, SEL1 = ON):**

* SCK -> PIN 14


* MISO -> PIN 46


* MOSI -> PIN 7


* SS -> PIN 6


* IRQ -> PIN 5


* VCC -> 3V3, GND -> GND


* RSTO -> Not Connected (it is an output of the module)



---

## Firmware Variants (choose at flash time)

Each variant is a PlatformIO environment named `<fido|pm>-<fp|btn>-<oled|nooled>` (with Bluetooth) or the same name with `-noble` (without Bluetooth, smaller image and more free RAM). Add `-nonfc` at the end to build without NFC (for example `pm-fp-oled-nonfc`, `pm-fp-oled-noble-nonfc`):

| Choice | Option A | Option B |
|---|---|---|
| Features | `pm` = FIDO2 + password manager/TOTP | `fido` = FIDO2 only |
| User auth | `fp` = fingerprint sensor (UP + UV) | `btn` = push button on **GPIO8** to GND (UP only) |
| Display | `oled` = SSD1306 fitted | `nooled` = headless |
| Bluetooth | (no suffix) = BLE available, off by default | `-noble` = Bluetooth not compiled in |
| NFC | (no suffix) = PN532 driver compiled in, used when the module answers | `-nonfc` = NFC not compiled in |

```
pio run -e fido-btn-nooled -t upload     # example: FIDO-only, button, no OLED
pio run -e pm-fp-oled -t upload          # full device (same as the default esp32s3 env)
```

`esp32s3` is the full device. The flags are defined in `include/FeatureConfig.h`.

The remaining environments are **not releases** and show `TEST` or `DEV` on the screen:

| Environment | Purpose |
|---|---|
| `esp32s3-bench` | full device plus the attestation provisioning command |
| `pm-fp-oled-test`, `pm-btn-oled-test`, `pm-fp-oled-noble-test` | automated tests: touch and fingerprint checks are skipped |
| `esp32s3-debug` | FIDO debug logs on the USB serial port |

The test, provisioning and debug flags are refused (`#error`) outside these environments, so a stray `PLATFORMIO_BUILD_FLAGS` variable cannot weaken a release.

Before every build `scripts/check_dependencies.py` compares the libraries in `lib/` and the downloaded dependencies with `scripts/dependency_hashes.json`. After a deliberate library update run `python scripts/check_dependencies.py --update`.

The brownout detector is enabled. If a particular board reset-loops because of its power supply, fix the supply or, as a last resort, build with `-D POLKEY_DISABLE_BROWNOUT`.

**Button variant behaviour:** a button press is *user presence only*. The firmware never sets the UV flag, does not advertise `uv`, `alwaysUv` or `bioEnroll` in `authenticatorGetInfo`, rejects `uv=true` requests with `CTAP2_ERR_UNSUPPORTED_OPTION`, treats credProtect level 2/3 credentials that need UV as unavailable, honours `up=false` (no press required, UP flag clear), and requires a fresh press for every assertion. Fingerprint enrollment commands are not available.
**FIDO-only variant:** the `SAVE/GET/SHOW/UPDATE/DELETE/LIST_PASS` and `*_TOTP` commands are not compiled in. `help` reports the active `features`.

## Storage Security

What the firmware does by itself:

- **Passkey key:** passkeys are AES-GCM encrypted with a key that is no longer derived from the MAC address. A random per-device secret stored in NVS is used (an HMAC key already present in eFuse would be used instead, the firmware never writes eFuses). Existing devices are migrated automatically at boot (`fido_ks` in NVS records the active key source, migration is idempotent and restart-safe).
- **PIN:** stored as `P2$<salt>$PBKDF2-HMAC-SHA256(SHA256(pin)[:16], salt)` with a random per-device salt. The 16-byte prehash is what CTAP `clientPin` sends, so FIDO and serial PIN checks share one record. Old unsalted hashes are upgraded on the next successful PIN check.
- **Vault key:** `PBKDF2-HMAC-SHA256(SHA256(pin)[:16], vault salt)` with a random per-device salt stored in NVS. Changing the PIN, through `UPDATE_PIN` or CTAP `changePIN`, re-encrypts the vault under a fresh salt. The new vault files and PIN record are committed together through temp files and a single NVS write, and the change is finished or discarded at boot after a power loss. A vault stored in an older format is converted at the first unlock over serial; until then CTAP `changePIN` is refused so that no data is lost. Older firmware cannot read converted data.
- **Binding and integrity:** every encrypted record is authenticated together with its site, login or credential identifier. NVS holds a hash of each protected file; a mismatch locks the device down to a reset. Restoring a complete flash image, NVS included, is not detected, and site names and logins are stored unencrypted.
- **ML-DSA keys:** an ML-DSA credential stores its 32-byte seed, from which the signing key is rebuilt for every login and wiped afterwards.
- **Bluetooth:** bonding keys and the private address key are stored unencrypted in NVS and removed by every reset.
- Release builds print no FIDO debug logs and have no core dump partition (`partitions_polkey.csv`), so a crash does not leave secrets in flash. Use the `esp32s3-debug` environment to get logs on the USB serial port.
- `SECURITY_STATUS` reports `flash_encryption`, `secure_boot`, `efuse_hmac_key` and the active passkey key source.

Flash encryption and Secure Boot are not enabled. Both work by programming eFuses, which this project does not do, and the Arduino core bootloader is built without them. Until they are enabled, anyone with a flash dump can read the NVS secret that protects the passkey key, so the at-rest protection is weaker than with hardware-backed keys. Enabling them is planned as the very last step, once no further functionality is going to be added, to keep the firmware easy to test until then.

## FIDO2 Attestation Certificate Provisioning

Polkey presents an X.509 batch attestation certificate during legacy U2F/CTAP1 registration, so relying parties can verify the credential came from genuine Polkey hardware rather than an arbitrary software authenticator. The certificate chain and its matching EC P-256 private key are stored in the ESP32's NVS (`fido_attest` namespace) — **never compiled into the firmware source**, and never committed to this repository.

### Why there's no cert in this repo

An attestation private key only means something if it's secret. Baking a real batch key into source that's built into every unit (and potentially into a public repo) means anyone who reads the code owns the key, and can forge "genuine hardware" attestations against it, the opposite of what attestation is for. This repo's `.gitignore` explicitly excludes generated key/cert material (`*.pem`, `*.der`, `attestation_test/`, `provisioning*.bin`, `provisioning*.csv`) so a locally-generated test identity can never end up in a commit by accident.

Devices ship with **no attestation identity provisioned by default**, and the firmware enforces this. A release build checks for a provisioned identity before USB is started and, if none is found, shows `PROVISIONING / REQUIRED` on the OLED and halts: an unprovisioned unit will not boot into normal operation. The bench build (`esp32s3-bench`) instead starts in provisioning mode, where the serial interface works and FIDO stays disabled until an identity has been provisioned.

### Generating your own (test / bench identity)

For local development and bench testing, generate a self-signed P-256 identity with OpenSSL:

```bash
./gen_test_attestation.sh ./attestation_test 3650
```

This produces `attest_key.pem` (EC private key), `attest_cert.pem`, and `attest_cert.der` (what actually gets stored on-device). This is a self-signed test cert, not a real CA-issued batch chain — fine for bring-up, not for units you intend to ship.

### Provisioning a device

Provisioning is deliberately kept out of the normal, always-available command set. It is bench-only:

**Dev-only serial command** (`AttestationProvisioningCmd.cpp`, built with `-D ALLOW_ATTESTATION_PROVISIONING_CMD` - see the `esp32s3-bench` environment in `platformio.ini`) — adds a `PROVISION_ATTESTATION` command to the normal PIN-authenticated command router, for faster bench iteration without reflashing.

From the host side:

```bash
pip install pyserial cryptography
python provision_device.py --key attestation_test/attest_key.pem --cert attestation_test/attest_cert.der --port COM19
```

**`ALLOW_ATTESTATION_PROVISIONING_CMD` must never be defined in a release build**, and the build refuses it there. With it enabled, anyone who obtains the device PIN can rewrite the attestation identity at runtime over USB, which defeats the purpose of provisioning once at manufacture time. Keep it strictly to a separate PlatformIO environment used only for your own bench hardware.

### Production batch identity

For units that will actually ship, generate a real batch key/cert offline (ideally chained to an offline root CA you control, not self-signed), and flash it onto each unit at manufacture time using the provisioning path above, on infrastructure that never touches the shared/public firmware build.

---



## Completed Milestones

### Core Cryptography & Security
* [x] **Key Exchange:** Implemented ECDH on P-256 for the serial tunnel and the CTAP2 PIN/UV protocol.
* [x] **PBKDF2 Integration:** Added Password-Based Key Derivation Function 2 for master PIN handling and storage key derivation.
* [x] **AES-GCM Encryption:** Integrated hardware AES Accelerator for authenticated file encryption (GCM mode).
* [x] **True Random Number Generator (TRNG):** Hardware RNG with the SAR ADC entropy source enabled at boot, or the radio while Bluetooth runs.
* [x] **Side-Channel Protection (partial):** Constant-time comparison is used for stored PIN records, credential MACs, `pinUvAuthParam` and PIN/UV token checks. No side-channel analysis of the hardware has been done.
* [x] **Memory Sanitization (partial):** Many code paths wipe keys and passwords after use; copies held in Arduino `String` objects and some buffers can remain in RAM.
* [x] **Core Architecture:** Established the core system design.
* [x] **Serial Link Encryption:** The serial protocol runs only inside an encrypted tunnel (ECDH P-256 signed by the device identity key, AES-256-GCM). The first pairing relies on comparing the code on the OLED (variants without a display have to trust it), and the tunnel does not protect against keyloggers, spoofed prompts or malware that already knows the PIN.

### Hardware & Peripherals
* [x] **Command Prompt Optimization:** Refined command input parsing routines for credential extraction to accelerate operations.
* [x] **Modular Architecture:** Refactored the monolithic codebase into separate, maintainable source files.
* [x] **OLED Notification Interface:** Integrated a dedicated OLED screen and hardware button for asynchronous confirmation workflows (e.g., verifying password transmission).
* [x] **Biometric Authentication:** Restored fingerprint scanner integration.
* [x] **Emergency Wipe Mechanism:** Implemented secure credential wiping after 10 consecutive failed PIN attempts, including full list deletion, preceded by delays, touch confirmation and an on-screen warning.
* [x] **Peripheral Fallbacks:** Included support for alternative physical input (button fallback) and display options (OLED vs. LCD).

### USB & FIDO2 / U2F Integration
* [x] **Dual-Interface USB Stack:** Implemented a USB Composite Stack supporting simultaneous HID and CDC/COM port operation.
* [x] **Host Validation:** Verified device enumeration and stability via Windows Device Manager.
* [x] **FIDO HID Compliance:** Injected the official FIDO HID Report Descriptor and corrected CTAP2 HID framing mechanics.
* [x] **P-256 ECC Support:** Expanded the cryptographic engine to support ECDSA P-256 with dedicated test suites in `SelfTestManager.cpp`.
* [x] **CBOR Parser Engine:** Integrated and tested a robust CBOR parsing engine validated against the official FIDO2 Python library.
* [x] **Resident Passkeys:** Updated storage architecture to manage resident passkey records and credential objects.
* [x] **Session Management:** Implemented transaction timeouts, keepalive signals, and a 500ms channel lockout mechanism for stalled multi-packet transactions.
* [x] **User Verification Routing:** Tied FIDO2 user verification directly to the biometric fingerprint scanner loop.
* [x] **FIDO2 Core Flows:** Fully operational `MakeCredential` and `GetAssertion` pipelines, including authenticator data structuring, signature generation, and authentication.
* [x] **Compatibility & Attestation:** Added FIDO U2F backward compatibility, fixed double-reading edge cases, and implemented attestation signing options.
* [x] **FIDO Management Tools:** Added routines to list registered FIDO2 origins and selectively manage or delete individual credentials.
* [x] **Request Filters:** Implemented strict validation for `excludeList` (preventing duplicate registrations) and `allowList` (rejecting unknown credentials prior to biometric prompts).
* [x] **Asynchronous Cancellation:** Implemented robust handling for the `CTAPHID_CANCEL` (0x91) command.

### Post-Quantum Cryptography (PQC)
* [x] **Dynamic Heap & PQC Integration:** Introduced dynamic heap buffering and architectural support for Post-Quantum algorithms.
* [x] **ML-DSA Implementation:** ML-DSA (44, 65 and 87) through mldsa-native within the FIDO2 stack, with seed-based storage, working with and without Bluetooth.
* [x] **Performance & Stability Fixes:** Resolved memory exhaustion bugs causing ESP32-S3 lockups during ML-DSA-65/87 registrations and optimized RS256 performance.

### Password Manager & Dashboard
* [x] **Core Refactoring:** Unified and stabilized the password manager architecture.
* [x] **Storage Optimization:** Migrated key storage from JSON format to a high-efficiency binary structure.
* [x] **Dual-Threaded Architecture:** Implemented task offloading and dual-threading to segregate crypto/USB handling from UI tasks.
* [x] **User Interface & Feedback:** Implemented smooth left-to-right text scrolling for long strings on the OLED display and automated screen-clearing timeouts.
* [x] **Web Dashboard:** Developed a comprehensive web-based interface for testing all system capabilities, managing vault statistics, adding new records via popup, and adjusting hardware settings.
* [x] **Dashboard Password Masking:** The dashboard terminal masks passwords in its log. The extension has not been security-audited and does not guarantee that other software or web pages cannot obtain passwords.
* [x] **TOTP Integration:** Added Time-based One-Time Password generation with an enhanced management interface.
* [x] **Autofill & Parsing:** Refined browser integration scripts, registration interception, login detection, and resolved intermittent auto-fill failure bugs.
* [x] **Code Quality:** Comprehensive cleanup of inline documentation, comments, and project licensing for GitHub publication.

### Security Auditing & Hardening
* [x] **Nonce Security:** Ensure strict entropy separation to prevent AES-GCM nonce reuse vulnerabilities.
* [x] **Parser Hardening:** Conduct fuzz testing and defensive hardening for CBOR and WebAuthn packet parsing pipelines against malformed inputs.
* [x] **Credential Health Audit:** Implement security auditing for `/passwords.json` to flag weak, reused, or compromised passwords.

### Hardware & Protocol Expansion
* [x] **Device Detection:** Implement automatic detection routines to verify when the ESP32-S3 is plugged in for browser plugin communication.
* [x] **Connection Broadcasting:** Broadcast FIDO2 connection status messages when requested by web applications.
* [x] **Advanced CTAP2 Commands:**
  * [x] Client PIN (Command `0x06`)
  * [x] GetNextAssertion (Command `0x08`)
  * [x] Authenticator Reset (Command `0x07`)
  * [x] Credential Management API (Command `0x0A`)
  * [x] Bio Enrollment (Command `0x09`)
  * [x] Stateless Credentials (Non-Resident Keys support)
* [x] **CTAP 2.1 Extensions:** Implement support for modern extensions including `largeBlob`, `credProtect` and `credBlob` (`alwaysUv` is not advertised).
* [x] **PQC Protocol Alignment:** Align the existing ML-DSA implementation (`algId == -48`) with finalized FIDO Alliance Post-Quantum Cryptography drafts.
* [x] **X.509 certificate:** Save a verifiable X.509 batch certificate chain to NVS. Added to `.gitignore` and documented below under [FIDO2 Attestation Certificate Provisioning](#fido2-attestation-certificate-provisioning).

### Bluetooth & Mobile
* [x] **Bluetooth LE:** FIDO2/U2F transport and the password manager channel.
* [x] **NFC:** PN532 driver and CTAP2 over NFC for Android (tested) and Windows (not tested yet); `-nonfc` builds leave it out.
* [x] **Full passkeys over NFC on Android:** the app reads the key as an NFC reader and carries the encrypted tunnel (all algorithms, PIN only, vibration cues).
* [x] **Android App:** Vault, passkeys, TOTP, settings, backups and autofill over USB and Bluetooth.
* [x] **Passkeys over Bluetooth on the computer:** CTAP2 through the encrypted tunnel, with a provider in the browser extension and a desktop app (Windows passkey plugin, Linux virtual security key).
* [x] **Passkeys over Bluetooth on Android:** The app is an Android credential provider for trusted browsers and for native apps whose domain Android has verified.

## Pending Roadmap & Future Tasks

### Backup, Recovery, & Others
* [x] **Encrypted Backup Solutions:** Architect a secure, user-controlled export/import mechanism for offline backup and recovery.
* [x] **Rethinking communication with ESP32:** Adding better communication protocols (instead of simple text).
* [x] **Custom PCB:** Design a custom Printed Circuit Board (PCB).
* [ ] **Browser Extension Security:** Audit the browser extension pipeline against malicious script injections and clickjacking vectors.

---

## License

This project is licensed under the GNU GPL License. See the LICENSE file for details.

The interfaces use the bundled JetBrains Mono typeface, licensed under the SIL Open Font License 1.1 (`OFL.txt` next to the font files).
