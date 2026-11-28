# Polkey

> Swiss Knife for all your cybersecurity needs

Polkey is an advanced, hardware-based cybersecurity multitool built on the ESP32-S3. It serves as a secure password vault, a FIDO2/WebAuthn authenticator (passes open-source FIDO2 compliance tests, not FIDO Certified), and a TOTP generator. Featuring biometric authentication, True Random Number Generation (TRNG), AES-GCM encryption, and cutting-edge Post-Quantum Cryptography (ML-DSA), Polkey provides enterprise-grade security in a portable, self-contained hardware token.

---

## Key Features

### Chrome Extension Integration

* **WebSerial Hardware Link:** Establishes an encrypted WebSerial connection directly with the ESP32-S3 board through `dashboard.html` using ECDH P-256 key exchange and AES-GCM encryption.


* **Context Menu Autofill:** Right-click context menu options to autofill saved credentials or automatically generate and save new passwords for the active domain.


* **Live TOTP Dashboard:** Displays dynamic 6-digit TOTP codes with a 30-second progress timer and one-click copy-to-clipboard functionality.


* **Vault & Key Management:** Search, add, and delete stored passwords, FIDO2 passkeys, and TOTP secrets directly from the browser popup.


* **Biometric & Hardware Notifications:** Prompts badge alerts (`TOUCH`) and open popups whenever physical fingerprint approval is required by the ESP32 hardware.


* **Hardware Administration & Diagnostics:** Trigger fingerprint enrollments, change default FIDO2 cryptographic algorithms, or run automated subsystem diagnostics from the settings tab.



### Advanced Cryptography & FIDO2

* **FIDO2 & WebAuthn:** Supports MakeCredential and GetAssertion flows, Resident Passkeys, and the CTAP2 HID protocol. Passes the open-source [`solokeys/fido2-tests`](https://github.com/solokeys/fido2-tests) compliance suite (194 passed, 8 skipped as Trezor- or NFC-only; run on 2026-11-29 with a fingerprint-variant test build that simulates user presence, using a locally adjusted copy of the suite). It is **not certified** by the FIDO Alliance and has not been run against the official FIDO Alliance Conformance Tools.


* **Post-Quantum Ready:** Implements ML-DSA (44, 65, 87), using the C implementation from the [PQClean](https://github.com/PQClean/PQClean) project (archived upstream, kept deliberately), alongside standard algorithms (ES256, Ed25519, RS256).


* **FIDO2 Extensions:** Supports the `hmac-secret` extension for offline login environments like Windows Hello.


* **Backwards Compatibility:** Includes support for legacy U2F protocols.


* **Dynamic Custom AAGUID:** Hardware-derived Authenticator Attestation GUID.



### Secure Vault & Storage

* **Hardware Password Manager:** Store credentials encrypted with AES-GCM.


* **TOTP Authenticator:** Generate time-based 6-digit codes via a standard HMAC-SHA1 moving counter (secrets of up to 64 bytes).


* **Protected Storage:** Pure binary and JSON-based EEPROM/SPIFFS storage for FIDO2 keys and passwords.


* **PBKDF2 Derivation:** Master PIN securely derived using PBKDF2 with strict iteration limits.



### Biometric & Hardware Security

* **Biometric User Verification (UV):** Fingerprint enrollment and verification tied directly to credential access and FIDO2 assertions. Enrolling stores the finger in a free slot and keeps the existing ones. After 8 failed attempts fingerprint verification is blocked until the correct PIN is entered; a touch is still accepted to select the key, so that the PIN prompt can be reached.


* **Brute-Force Protection:** Secure wipe triggered automatically after 10 invalid PIN attempts. Every reset, including this wipe, invalidates all previously registered FIDO credentials.


* **Hardware TRNG:** Keys, salts, nonces and secrets come from the ESP32-S3 hardware random number generator (`esp_random` / `esp_fill_random`). The firmware does not use Wi-Fi or Bluetooth, so radio noise is **not** an entropy source here. Instead, `setup()` calls `bootloader_random_enable()` before any key material is generated, which feeds the generator with internal noise sampled by the SAR ADC and stays enabled while the firmware runs. The chip also mixes in its always-on 8 MHz internal oscillator as a secondary source. The SAR ADC is therefore reserved: call `bootloader_random_disable()` before adding any code that uses the ADC, Wi-Fi or Bluetooth (see the [ESP-IDF RNG documentation](https://docs.espressif.com/projects/esp-idf/en/v5.5/esp32s3/api-reference/system/random.html)). Output quality has not been independently measured on this hardware.



---

## How It Works

1. **Hardware Connection & Handshake:** Opening the terminal establishes a WebSerial serial connection with the ESP32-S3. The extension and hardware execute an ECDH key exchange to encrypt all serial communication with AES-GCM.


2. **Authentication:** The user unlocks the vault by submitting the master PIN in the popup; a fingerprint cannot unlock it. Fingerprint (or button) approval on the device is requested separately for operations such as releasing a password.


3. **Password Autofill:** When visiting a website, right-clicking on an input field allows you to select **Autofill Saved Password** or **Generate ESP32 Password & Save**. The extension requests the credential from the ESP32-S3 over the secure tunnel and automatically fills in the password input on the active page. Autofill works only on HTTPS pages, `localhost` and local files, fills the form that was right-clicked, and is abandoned if the tab has moved to another page before the password arrives.


4. **TOTP Generation:** Opening the TOTP tab retrieves current epoch-synchronized 6-digit codes from the hardware, automatically updating the countdown timer every second.



---

## Chrome Extension Installation

1. Open Google Chrome (or any Chromium-based browser like Brave or Edge).
2. Navigate to `chrome://extensions/` in your address bar.
3. Enable **Developer mode** using the toggle switch in the top-right corner.
4. Click the **Load unpacked** button in the top-left menu.
5. Select the extension directory containing `manifest.json`, `background.js`, `popup.html`, and `dashboard.html`.


6. Click the extension icon in your browser toolbar, then click **Open Hardware Terminal** to connect your ESP32-S3 board over WebSerial.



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


---

## Firmware Variants (choose at flash time)

Each variant is a PlatformIO environment named `<fido|pm>-<fp|btn>-<oled|nooled>`:

| Choice | Option A | Option B |
|---|---|---|
| Features | `pm` = FIDO2 + password manager/TOTP | `fido` = FIDO2 only |
| User auth | `fp` = fingerprint sensor (UP + UV) | `btn` = push button on **GPIO8** to GND (UP only) |
| Display | `oled` = SSD1306 fitted | `nooled` = headless |

```
pio run -e fido-btn-nooled -t upload     # example: FIDO-only, button, no OLED
pio run -e pm-fp-oled -t upload          # full device (same as the default esp32s3 env)
```

`esp32s3` is the full device; `esp32s3-bench` is the full device plus the bench-only attestation provisioning command.
The flags are defined in `include/FeatureConfig.h` and can also be passed as `-D` options.

**Button variant behaviour:** a button press is *user presence only*. The firmware never sets the UV flag, does not advertise `uv`, `alwaysUv` or `bioEnroll` in `authenticatorGetInfo`, rejects `uv=true` requests with `CTAP2_ERR_UNSUPPORTED_OPTION`, treats credProtect level 2/3 credentials that need UV as unavailable, honours `up=false` (no press required, UP flag clear), and requires a fresh press for every assertion. Fingerprint enrollment commands are not available.
**FIDO-only variant:** the `SAVE/GET/SHOW/UPDATE/DELETE/LIST_PASS` and `*_TOTP` commands are not compiled in. `help` reports the active `features`.

## Storage Security

What the firmware does by itself:

- **Passkey key:** passkeys are AES-GCM encrypted with a key that is no longer derived from the MAC address. A random per-device secret stored in NVS is used (an HMAC key already present in eFuse would be used instead, the firmware never writes eFuses). Existing devices are migrated automatically at boot (`fido_ks` in NVS records the active key source, migration is idempotent and restart-safe).
- **PIN:** stored as `P2$<salt>$PBKDF2-HMAC-SHA256(SHA256(pin)[:16], salt)` with a random per-device salt. The 16-byte prehash is what CTAP `clientPin` sends, so FIDO and serial PIN checks share one record. Old unsalted hashes are upgraded on the next successful PIN check.
- **Vault key:** `PBKDF2-HMAC-SHA256(SHA256(pin)[:16], vault salt)` with a random per-device salt stored in NVS. Changing the PIN, through `UPDATE_PIN` or CTAP `changePIN`, re-encrypts the vault under a fresh salt. The new vault files and PIN record are committed together through temp files and a single NVS write, and the change is finished or discarded at boot after a power loss. A vault stored in an older format is converted at the first unlock over serial; until then CTAP `changePIN` is refused so that no data is lost. Older firmware cannot read a converted vault.
- Release builds print no FIDO debug logs and have no core dump partition (`partitions_polkey.csv`), so a crash does not leave secrets in flash. Build with `-D FIDO_DEBUG_CDC` to get logs on the USB serial port.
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

**`ALLOW_ATTESTATION_PROVISIONING_CMD` must never be defined in a release build.** With it enabled, anyone who obtains the device PIN can rewrite the attestation identity at runtime over USB, which defeats the purpose of provisioning once at manufacture time. Keep it strictly to a separate PlatformIO environment used only for your own bench hardware.

### Production batch identity

For units that will actually ship, generate a real batch key/cert offline (ideally chained to an offline root CA you control, not self-signed), and flash it onto each unit at manufacture time using the provisioning path above, on infrastructure that never touches the shared/public firmware build.

---



## Completed Milestones

### Core Cryptography & Security
* [x] **Key Exchange:** Implemented ECDH on P-256 for the serial tunnel and the CTAP2 PIN/UV protocol.
* [x] **PBKDF2 Integration:** Added Password-Based Key Derivation Function 2 for master PIN handling and storage key derivation.
* [x] **AES-GCM Encryption:** Integrated hardware AES Accelerator for authenticated file encryption (GCM mode).
* [x] **True Random Number Generator (TRNG):** Hardware RNG with the SAR ADC entropy source enabled at boot (no radio is used).
* [x] **Side-Channel Protection (partial):** Constant-time comparison is used for stored PIN records, credential MACs and the PIN/UV token checks. Not every comparison in the firmware is constant-time (for example, the CTAP `setPIN` and `changePIN` authentication checks use `memcmp`).
* [x] **Memory Sanitization (partial):** Many code paths wipe keys and passwords after use; copies held in Arduino `String` objects and some buffers can remain in RAM.
* [x] **Core Architecture:** Established the core system design.
* [x] **Serial Link Encryption:** The serial protocol can be encrypted (ECDH P-256 + AES-256-GCM) against passive sniffing. The key exchange is not authenticated, so it does not protect against an active man-in-the-middle, malware on the host, keyloggers or spoofed prompts.

### Hardware & Peripherals
* [x] **Command Prompt Optimization:** Refined command input parsing routines for credential extraction to accelerate operations.
* [x] **Modular Architecture:** Refactored the monolithic codebase into separate, maintainable source files.
* [x] **OLED Notification Interface:** Integrated a dedicated OLED screen and hardware button for asynchronous confirmation workflows (e.g., verifying password transmission).
* [x] **Biometric Authentication:** Restored fingerprint scanner integration.
* [x] **Emergency Wipe Mechanism:** Implemented secure credential wiping after 10 consecutive failed PIN attempts, including full list deletion.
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
* [x] **ML-DSA Implementation:** Integrated working implementations of ML-DSA (44, 65, and 87, from PQClean) within the FIDO2 stack.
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

## Pending Roadmap & Future Tasks

### Backup, Recovery, & Others
* [x] **Encrypted Backup Solutions:** Architect a secure, user-controlled export/import mechanism for offline backup and recovery.
* [x] **Rethinking communication with ESP32:** Adding better communication protocols (instead of simple text).
* [x] **Custom PCB:** Design a custom Printed Circuit Board (PCB).
* [ ] **Browser Extension Security:** Audit the browser extension pipeline against malicious script injections and clickjacking vectors.

---

## License

This project is licensed under the GNU GPL License. See the LICENSE file for details.
