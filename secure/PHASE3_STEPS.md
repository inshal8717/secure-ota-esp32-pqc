# secure - Phase 3 post-quantum secure OTA (ESP32 + Python server)

Two cipher options chosen by ONE byte in the signed manifest: 1 = AES-256-GCM, 2 = Ascon-AEAD128.

    secure/
      server/   pqota_secure_server.py   update server (ML-KEM-512, ML-DSA-44, HKDF, AES-GCM / Ascon)
                ascon_aead.py            Ascon-AEAD128 for Python (checked against the reference C code)
                pc_selftest_client.py    PC emulation of the ESP32 - 30 tests (15 per cipher)
                test_ascon_vs_c.py       Ascon cross-check against the reference C implementation
      esp32/SecureOTA_Secure/            Arduino sketch (SecureOTA_Secure.ino, src/ascon_stream.*,
                                         mldsa_public_key.h, secrets.h.example)

## Protocol in one screen
1. ESP32 -> server: nonce[32] || ML-KEM-512 encapsulation key[800]            (POST /handshake)
2. Server -> ESP32: ML-KEM ciphertext[768] || ML-DSA-44 signature[2420] over
   "ESP32-KEM-HANDSHAKE-v1" || nonce || ek || ciphertext. ESP32 verifies BEFORE decapsulating.
3. Both sides: shared secret (32 B) -> HKDF-SHA-256 -> session key (AES: 32 B, Ascon: 16 B,
   cipher-specific info string).
4. Server -> ESP32: 48-byte manifest "ESPOTA2" | cipher[1] | version[4 LE] | length[4 LE] |
   SHA-256(plain image)[32], plus its ML-DSA-44 signature[2420] (GET /manifest.bin, /manifest.sig).
   Verified, then version checked against NVS (must be strictly greater).
5. Server -> ESP32: nonce (12 B AES / 16 B Ascon) || encrypted image || 16-byte tag (GET /firmware.enc).
   AAD = per-cipher domain string || manifest. The ESP32 decrypts in 1 KiB chunks into the inactive
   OTA partition, checks the tag, then the SHA-256 of the plaintext against the signed manifest;
   only then is the boot partition switched. The new version becomes "accepted" after it boots and confirms.

## Steps on your laptop
0. One-time: copy `publisher_secret_key.bin` and `publisher_public_key.bin` (your existing ML-DSA keys)
   into `server/`. Copy `secrets.h.example` to `secrets.h` in the sketch folder and fill it in.
   The included `mldsa_public_key.h` is the public key matching those keys.
1. PC test (no board needed):   cd server;  python pc_selftest_client.py      -> ALL TESTS PASSED
2. Build the payload (V3):  in the sketch set `#define FIRMWARE_VERSION 3`, Sketch > Export Compiled Binary.
   Copy `SecureOTA_Secure.ino.bin` (the plain one, NOT *.merged.bin / *.bootloader.bin) from the sketch's
   build folder to `server/v3_firmware.bin`.
3. Install V2 over USB: set `#define FIRMWARE_VERSION 2`, upload. LED blinks SLOWLY (1 s on / 1 s off).
4. Start the server:  python pqota_secure_server.py --firmware v3_firmware.bin --version 3 --cipher aes
5. Serial Monitor (115200, Newline): send  U . The board handshakes, verifies, decrypts, installs, reboots,
   confirms version 3 and blinks FAST (150 ms). Save the serial log + a short phone clip.
6. Ascon run: upload V2 again over USB, send D in the serial monitor (dev reset), restart the server with
   --cipher ascon, send U. (The server console also accepts `cipher ascon` / `cipher aes` without restart.)
7. Attack tests (optional): in the server console `mode bad_tag`, `mode rollback`, ... (`modes` lists them), then U.

Serial commands: U start OTA, S status, D dev reset of version store, H help.
HTTP only (no TLS) by design; see the design description for limits.
