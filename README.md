# Post-Quantum Secure OTA Firmware Updates for the ESP32



A secure over-the-air (OTA) firmware update system for the ESP32. The device checks that the update comes from the real publisher, receives the firmware encrypted, rejects tampered or old images, and keeps running its current firmware if anything fails. It uses **ML-KEM-512**, **ML-DSA-44**, **HKDF-SHA-256** and either **AES-256-GCM** or **Ascon-AEAD128**, chosen by a signed byte in the update manifest.

![Architecture](docs/images/architecture.png)

## Contents
1. [The problem and the project phases](#1-the-problem-and-the-project-phases)
2. [How the secure update works](#2-how-the-secure-update-works)
3. [Attack tests and results](#3-attack-tests-and-results)
4. [Performance measurements](#4-performance-measurements)
5. [Repository layout](#5-repository-layout)
6. [How to run it](#6-how-to-run-it)
7. [Limitations](#7-limitations)
8. [Documents](#8-documents)

## 1. The problem and the project phases
An update channel that is not protected allows four attacks. We built the insecure version, ran all four, then secured it and ran them again.

| Attack | What the attacker does |
|---|---|
| Eavesdropping | Reads the firmware while it travels over the network |
| Malicious firmware | Pretends to be the server and gives the board their own program |
| Rollback | Gives the board an old, genuine version |
| Tampering | Changes bytes of the firmware in transit |

| Phase | Work |
|---|---|
| 1 | Literature review (five sources) on what a secure update needs |
| 2 | An insecure baseline on purpose, with the four attacks working against it |
| 3 | The secure system with post-quantum algorithms and two ciphers |
| 4 | Attack tests on the secure system, five-run measurements, and an IEEE-style paper |

The Phase 2 insecure code is not in this repository. In that system the board flashed whatever it downloaded: the firmware was readable in Wireshark, the board ran an attacker's image that printed `HACKED BY ATTACKER!!`, accepted an old image (Firmware v1.0), and went into a boot loop after ten bytes of the image were deleted.

## 2. How the secure update works
Each step closes one attack. The device only moves on if the previous step passed.

1. **Authenticate the server.** The board sends a nonce and a fresh ML-KEM-512 public key. The server replies with the KEM ciphertext and an **ML-DSA-44 signature** over the nonce, key and ciphertext. The board verifies the signature **before** decapsulating, because a key exchange alone only gives a secret with whoever answered.
2. **Derive a key.** Both sides get the same shared secret and turn it into a session key with HKDF-SHA-256 (32 bytes for AES-GCM, 16 for Ascon).
3. **Check the signed manifest.** A 48-byte manifest holds a magic string, a cipher byte (1 = AES-256-GCM, 2 = Ascon-AEAD128), the version, the length and the SHA-256 of the plaintext image. Its signature is verified, and the cipher choice cannot be changed by an attacker because it is signed.
4. **Block rollback.** The version must be strictly greater than the accepted version stored in the board's NVS. A signature alone cannot stop this, since old images are genuinely signed.
5. **Decrypt and check.** The image arrives as `nonce | ciphertext | tag`. The board decrypts it in 1 KiB chunks (the image is over 1 MB and free heap is about 146 kB) and writes it to the inactive OTA partition. The associated data binds the ciphertext to the signed manifest.
6. **Commit safely.** The authentication tag and the SHA-256 hash are checked, and only then is the boot partition switched. The new version becomes the accepted version after the new firmware boots. On any failure the update is aborted and the running firmware is untouched.

## 3. Attack tests and results
All four attacks were repeated against the final two-cipher build on the real board. After each secure test the board reported: running version 4, accepted version 4, nothing pending.

| Attack | Insecure system (Phase 2) | Secure system | What stopped it |
|---|---|---|---|
| Eavesdropping | 1,025,312-byte firmware readable in a Wireshark TCP stream | Capture of the 1,064,380-byte package is unreadable; searching it for a string that is inside the image finds 0 packets | ML-KEM + HKDF key, AES-256-GCM encryption |
| Malicious firmware | Board ran the attacker's image | Attacker server with its own keys rejected after 294 ms: `HANDSHAKE SIGNATURE INVALID` | ML-DSA-44 signature against the key stored on the board |
| Rollback | Board went back to Firmware v1.0 | Validly signed older version rejected after 245 ms: `ROLLBACK DETECTED` | Signed version vs the accepted version in NVS |
| Tampering | 10 bytes deleted, board flashed it and boot-looped | Modified package rejected after the full download: `AES-GCM AUTHENTICATION FAILED` (5.83 s), `ASCON AUTHENTICATION FAILED` (7.42 s); boot partition not switched | AEAD tag and SHA-256 in the signed manifest |

![Attack evidence](docs/images/attack_evidence.png)

Full screenshots, per attack:
- Eavesdropping: [Wireshark stream](docs/images/A1a_encrypted_stream.png), [string search, 0 packets](docs/images/A1c_string_search_zero_packets.png)
- Malicious firmware: [board rejects](docs/images/A2a_board_rejects.png), [attacker server](docs/images/A2b_server.png), [status afterwards](docs/images/A2c_status.png)
- Rollback: [rejection](docs/images/A3a_rollback.png), [status afterwards](docs/images/A3b_status.png)
- Tampering: [AES-GCM](docs/images/A4a_board_tamper.png), [Ascon](docs/images/A4c_board_tamper_ason.png), [status afterwards](docs/images/A4b_board_status.png)

A PC self-test (`secure/server/pc_selftest_client.py`) also runs 30 attack scenarios against the server code for both ciphers, all rejected as expected. The board tests above are the main evidence.

## 4. Performance measurements
One ESP32 DevKit, one Wi-Fi network, image size 1,064,352 bytes, five full updates per cipher, alternating AES and Ascon. Values are mean ± sample standard deviation, timed by the board.

| Measurement | AES-256-GCM | Ascon-AEAD128 |
|---|---|---|
| Key exchange, ML-KEM-512 keygen + decapsulation (ms) | 16.1 ± 0.0 | 16.1 ± 0.0 |
| Signature verification, handshake + manifest (ms) | 29.3 ± 0.1 | 29.3 ± 0.1 |
| Firmware decryption (ms) | 653.1 ± 0.9 | 829.8 ± 0.5 |
| Total update time (ms) | 6,494.5 ± 285.8 | 8,098.2 ± 485.0 |
| Compiled binary size (bytes) | 1,064,352 (one binary, both ciphers) | same binary |
| Free heap at start (bytes) | 146,118 ± 189 | 146,224 ± 108 |
| Lowest free heap during update (bytes) | median 105,056, min 67,892 | median 104,816, min 104,576 |

![Where the time goes](docs/images/ota_breakdown.png)

- **AES-GCM is faster at decryption** because the ESP32 has an AES hardware block. Ascon runs in software: about 177 ms slower on this image.
- **The Ascon total includes about 1.4 s of server work.** Our Python server encrypts the whole image before answering the handshake (handshake step: 1,619 ms for Ascon, 186 ms for AES). Subtracting the difference gives an estimated Ascon total of about 6.67 s. This is an estimate, not a separate measurement.
- **Flash writing dominates** (about 3.3 s of each update). Cipher choice changes the total by well under a second.
- **The post-quantum parts are cheap:** about 45 ms for key exchange and signature checks together.
- **AES heap dips:** the AES minimum free heap fell to 67,892 and 75,748 bytes in two of five runs (about 105,000 in the other three). Ascon stayed at about 105,000 every time. We did not find the cause, so this does not show that either cipher needs less memory.
- The binary uses 81.2% of the 1,310,720-byte OTA partition.

Raw data: [`phase4/phase4_results.csv`](phase4/phase4_results.csv), [`phase4/phase4_table.md`](phase4/phase4_table.md), the ten run logs in [`phase4/logs/`](phase4/logs), and the earlier single-run Phase 3 logs in [`phase3/logs/`](phase3/logs) (AES-GCM v2 to v3, Ascon v3 to v4). Earlier primitive benchmarks are in [`phase3/benchmarks/`](phase3/benchmarks).

![Runner output](docs/images/B4_runner_done.png)

## 5. Repository layout
```
secure/server/                 update server (Python), Ascon implementation, PC self-test
secure/esp32/SecureOTA_Secure/ ESP32 Arduino sketch, Ascon streaming code, public key header
secure/PHASE3_STEPS.md         the original Phase 3 run notes
phase4/tools/                  five-run measurement script and key helper scripts
phase4/logs/, phase4/*.csv/md  raw run logs and results
phase3/                        Phase 3 serial logs and benchmark data
paper/                         IEEE-style paper (LaTeX source)
docs/                          screenshots and the D3.2, D4.1, D4.2 documents
```
No private keys or Wi-Fi credentials are in this repository (see `.gitignore`).

## 6. How to run it
**Needs:** an ESP32 DevKit, Arduino IDE with ESP32 core 3.3.x and the PQCMicro and mldsa-esp32 libraries, Python 3 with `pqcrypto` and `cryptography`.

1. **Make keys.** Run `python phase4/tools/new_publisher_keys.py <server folder> <sketch folder>`. It writes the publisher keys, creates the public key header for the sketch and refuses to overwrite existing keys. Keep the private key safe: the board trusts only the public key built into it, so a lost key means re-flashing every device.
2. **Set up the sketch.** Copy `secrets.h.example` to `secrets.h` and enter your Wi-Fi name, password and the laptop's IP. Open `SecureOTA_Secure.ino`, select the ESP32 board, and upload over USB. Then use *Sketch > Export Compiled Binary* to get the firmware image for the server.
3. **Start the server.**
   ```
   python pqota_secure_server.py --firmware <image.bin> --version 5 --cipher aes --keys-dir <keys folder> --mode none --port 8000
   ```
   The console accepts `cipher aes|ascon`, `mode <name>`, `ver <n>`, `modes`, `status`, `quit`.
4. **Update.** Open the Serial Monitor at 115200 with Newline. `U` starts an update, `S` shows the status, `H` shows help.
5. **Try the attacks.** Set `mode rollback`, `mode bad_firmware` or `mode bad_tag` in the server console and press `U`. For the malicious-server test run `python phase4/tools/make_attacker_keys.py`, then start the server with `--keys-dir attacker_keys`.
6. **Repeat the measurements.** `python phase4/tools/phase4_runner.py --port COM3 --runs 5 --version 5`.

The board stays on the same binary during repeated tests and drops an unconfirmed pending version when it restarts, so the same update can be repeated.

## 7. Limitations
- HTTP is used, not TLS. The manifest is signed but not encrypted, so version, size and hash are visible.
- The anti-rollback counter is in NVS, not eFuses. Secure boot and flash encryption are off.
- The private signing key sits on a laptop, not in a hardware module.
- A tampered image is only caught after the whole download, after about 1 MB was written to the inactive partition.
- Five runs per cipher on one board and one network; each attack test ran once on the final build. The Ascon build was tested for tampering on hardware; the other attacks used AES and the rest were covered by the PC self-test.
- A power cut was tested once, on an earlier AES-only build.
- The firmware has a developer reset command (`ALLOW_DEV_RESET`) that must be set to 0 for a release build.
- **A group project** for Fundamentals of Security of Embedded Systems. This version was slightly improved over the original course submission and tested under different conditions. It could be improved further by testing different attacks or an a real industrial system.

## 8. Documents
- IEEE-style paper: LaTeX source in `paper/`

## Credits
Developed as a group project for CEN 455, Fundamentals of Security of Embedded Systems. This version was slightly improved over the original course submission and tested under different conditions.

This is a course project and a prototype, not production software.
