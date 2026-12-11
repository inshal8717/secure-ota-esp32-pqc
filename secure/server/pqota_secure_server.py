"""
Post-quantum secure OTA server  (CEN 455, Phase 3)  -- AES-256-GCM or Ascon-AEAD128

  POST /handshake      832 B  : nonce[32] || ML-KEM-512 public key[800]
                       3188 B : ML-KEM ciphertext[768] || ML-DSA-44 signature[2420]
  GET  /manifest.bin   48 B   : "ESPOTA2" | cipher[1] | version[4 LE] | size[4 LE] | SHA-256(image)[32]
  GET  /manifest.sig   2420 B : ML-DSA-44 signature over the 48-byte manifest
  GET  /firmware.enc   nonce || ciphertext || tag
                       AES-GCM: 12 + N + 16 B     Ascon: 16 + N + 16 B

The cipher identifier (1 = AES-256-GCM, 2 = Ascon-AEAD128) is inside the signed manifest.

Run (from this folder; publisher_*_key.bin must be next to it, or use --keys-dir):
    python pqota_secure_server.py --firmware v3_firmware.bin --version 3 --cipher aes
    python pqota_secure_server.py --firmware v3_firmware.bin --version 3 --cipher ascon

While it runs, type commands in the server console (no restart needed):
    cipher <aes|ascon>   which cipher the next session uses
    mode <name>          change behaviour  (type 'modes' for the list)
    ver <n>              change the firmware version put in the signed manifest
    status | quit

Local control endpoint (127.0.0.1 only):  GET /control?mode=bad_tag&ver=4
"""
import argparse
import csv
import hashlib
import os
import socket
import struct
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Lock
from urllib.parse import urlparse, parse_qs

from pqcrypto.kem.ml_kem_512 import encaps
from pqcrypto.sign.ml_dsa_44 import sign, verify
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import ascon_aead

# ---------------------------------------------------------------- config
WORK_DIR = Path(__file__).resolve().parent
DEFAULT_FIRMWARE = WORK_DIR / "firmware.bin"

# These values MUST match the ESP32 sketch.
KEM_DOMAIN = b"ESP32-KEM-HANDSHAKE-v1"
KEM_SIGN_CONTEXT = b"ESP32-KEM-HANDSHAKE-v1"
MANIFEST_MAGIC = b"ESPOTA2"                 # 7 bytes, byte 7 = cipher identifier
CIPHER_AES, CIPHER_ASCON = 1, 2
MANIFEST_SIGN_CONTEXT = b"ESP32-OTA-MANIFEST-v1"
HKDF_SALT = bytes(range(0xA0, 0xB0))
CIPHERS = {   # name -> (id, key bytes, nonce bytes, HKDF info, AAD domain)
    "aes":   (CIPHER_AES,   32, 12, b"ESP32-PQ-OTA-v2|AES-256-GCM",   b"ESP32-PQ-OTA-AESGCM-v2"),
    "ascon": (CIPHER_ASCON, 16, 16, b"ESP32-PQ-OTA-v2|Ascon-AEAD128", b"ESP32-PQ-OTA-ASCON-v2"),
}

HANDSHAKE_REQUEST_SIZE = 32 + 800
HANDSHAKE_RESPONSE_SIZE = 768 + 2420

MODES = {
    "none":          "Normal, valid session (expect: ESP32 ACCEPTS)",
    "bad_hs_sig":    "Flip 1 byte of the handshake ML-DSA signature (expect: REJECT at handshake)",
    "bad_kem_ct":    "Flip 1 byte of ML-KEM ciphertext AFTER signing (expect: REJECT at handshake signature)",
    "wrong_key":     "Flip 1 byte of ML-KEM ciphertext BEFORE signing (valid sig, implicit rejection -> wrong AES key; expect: GCM tag FAIL)",
    "bad_manifest_sig": "Flip 1 byte of the manifest signature (expect: REJECT manifest signature)",
    "bad_manifest":  "Flip 1 byte of the manifest body after signing (expect: REJECT manifest signature)",
    "bad_tag":       "Flip 1 byte of the GCM tag (expect: GCM AUTHENTICATION FAILED)",
    "bad_firmware":  "Flip 1 byte in the middle of the encrypted firmware (expect: GCM AUTHENTICATION FAILED)",
    "bad_aad":       "Encrypt with the AAD of a different manifest (expect: GCM AUTHENTICATION FAILED)",
    "bad_hash":      "Validly signed manifest carrying a wrong SHA-256, GCM itself valid (expect: PLAINTEXT HASH MISMATCH)",
    "short_package": "Drop the last 100 bytes of firmware.enc (expect: length/HTTP error, REJECT)",
    "rollback":      "Valid signed manifest with version 1 (expect: ROLLBACK DETECTED)",
    "bad_cipher_id": "Validly signed manifest with an unknown cipher id 9 (expect: UNSUPPORTED CIPHER)",
    "cipher_swap":   "Manifest says one cipher, image encrypted with the other (expect: REJECT, length/tag error)",
}

cfg = {
    "firmware": DEFAULT_FIRMWARE,
    "keys_dir": WORK_DIR,
    "version": 3,
    "mode": "none",
    "cipher": "aes",
}
state_lock = Lock()
active_state = None
log_path = WORK_DIR / "server_log.csv"


def flip(b: bytes, index: int) -> bytes:
    index %= len(b)
    return b[:index] + bytes([b[index] ^ 0x01]) + b[index + 1:]


def log_row(event, value_ms="", extra=""):
    new = not log_path.exists()
    with open(log_path, "a", newline="") as f:
        w = csv.writer(f)
        if new:
            w.writerow(["timestamp", "event", "ms", "detail"])
        w.writerow([time.strftime("%Y-%m-%d %H:%M:%S"), event, value_ms, extra])


def load_keys():
    sk_f = Path(cfg["keys_dir"]) / "publisher_secret_key.bin"
    pk_f = Path(cfg["keys_dir"]) / "publisher_public_key.bin"
    if not sk_f.is_file() or not pk_f.is_file():
        raise FileNotFoundError(f"publisher_secret_key.bin / publisher_public_key.bin not found in {cfg['keys_dir']}")
    sk, pk = sk_f.read_bytes(), pk_f.read_bytes()
    if len(sk) != 2560 or len(pk) != 1312:
        raise ValueError("Unexpected ML-DSA-44 key sizes")
    return sk, pk


def make_manifest(version: int, size: int, digest: bytes, cipher_id: int) -> bytes:
    return MANIFEST_MAGIC + bytes([cipher_id]) + struct.pack("<I", version) + struct.pack("<I", size) + digest


def encrypt_image(cipher_name: str, key: bytes, firmware: bytes, manifest: bytes):
    """Return (nonce || ciphertext || tag). AAD = per-cipher domain string || manifest."""
    cid, _, nlen, _, aad_domain = CIPHERS[cipher_name]
    nonce = os.urandom(nlen)
    if cipher_name == "aes":
        return nonce + AESGCM(key).encrypt(nonce, firmware, aad_domain + manifest)
    return nonce + ascon_aead.encrypt(key, nonce, aad_domain + manifest, firmware)


class Handler(BaseHTTPRequestHandler):
    server_version = "PQOTA-SecureServer/3.0"

    def log_message(self, fmt, *args):
        print("[HTTP]", fmt % args)

    def send_bytes(self, status, payload, ctype="application/octet-stream"):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(payload)

    # ------------------------------------------------------------ POST
    def do_POST(self):
        global active_state
        if self.path != "/handshake":
            self.send_error(404)
            return
        try:
            length = int(self.headers.get("Content-Length", "-1"))
        except ValueError:
            self.send_error(400, "Invalid Content-Length")
            return
        if length != HANDSHAKE_REQUEST_SIZE:
            self.send_error(400, f"Handshake body must be {HANDSHAKE_REQUEST_SIZE} bytes")
            return
        request = self.rfile.read(length)
        if len(request) != HANDSHAKE_REQUEST_SIZE:
            self.send_error(400, "Incomplete handshake request")
            return

        t_start = time.perf_counter()
        nonce, kem_pk = request[:32], request[32:]
        mode, version, cipher = cfg["mode"], cfg["version"], cfg["cipher"]
        if mode == "rollback":
            version = 1
        try:
            fw_file = Path(cfg["firmware"])
            if not fw_file.is_file():
                raise FileNotFoundError(f"Place the plaintext firmware at {fw_file}")
            firmware = fw_file.read_bytes()
            sk, pk = load_keys()

            cipher_id, key_len, _, hkdf_info, _ = CIPHERS[cipher]
            print(f"\n[HANDSHAKE] ESP32 {self.client_address[0]} connected | mode={mode} version={version} cipher={cipher}")
            t = time.perf_counter()
            kem_ct, shared = encaps(kem_pk)
            t_encaps = (time.perf_counter() - t) * 1000

            if mode == "wrong_key":
                kem_ct = flip(kem_ct, 100)         # signed AFTER modification
            transcript = KEM_DOMAIN + nonce + kem_pk + kem_ct
            t = time.perf_counter()
            hs_sig = sign(sk, transcript, KEM_SIGN_CONTEXT)
            t_sign_hs = (time.perf_counter() - t) * 1000
            verify(pk, transcript, hs_sig, KEM_SIGN_CONTEXT)   # self-check

            t = time.perf_counter()
            aes_key = HKDF(algorithm=hashes.SHA256(), length=key_len, salt=HKDF_SALT,
                           info=hkdf_info).derive(shared)
            t_hkdf = (time.perf_counter() - t) * 1000

            print(f"[KEY]     {cipher} session key SHA-256 fingerprint: {hashlib.sha256(aes_key).hexdigest()}")
            digest = hashlib.sha256(firmware).digest()
            if mode == "bad_hash":
                digest = hashlib.sha256(firmware + b"x").digest()
            manifest_cipher_id = 9 if mode == "bad_cipher_id" else cipher_id
            manifest = make_manifest(version, len(firmware), digest, manifest_cipher_id)
            t = time.perf_counter()
            man_sig = sign(sk, manifest, MANIFEST_SIGN_CONTEXT)
            t_sign_man = (time.perf_counter() - t) * 1000

            aad_manifest = manifest
            if mode == "bad_aad":
                aad_manifest = make_manifest(version + 100, len(firmware), digest, manifest_cipher_id)
            enc_cipher = cipher
            if mode == "cipher_swap":                       # image encrypted with the OTHER cipher
                enc_cipher = "ascon" if cipher == "aes" else "aes"
                other = CIPHERS[enc_cipher]
                aes_key = HKDF(algorithm=hashes.SHA256(), length=other[1], salt=HKDF_SALT, info=other[3]).derive(shared)
            t = time.perf_counter()
            package = encrypt_image(enc_cipher, aes_key, firmware, aad_manifest)
            t_enc = (time.perf_counter() - t) * 1000

            # ---- apply tampering modes (after everything is valid) ----
            if mode == "bad_hs_sig":
                hs_sig = flip(hs_sig, 500)
            elif mode == "bad_kem_ct":
                kem_ct = flip(kem_ct, 100)
            elif mode == "bad_manifest_sig":
                man_sig = flip(man_sig, 500)
            elif mode == "bad_manifest":
                manifest = flip(manifest, 16)
            elif mode == "bad_tag":
                package = flip(package, len(package) - 1)
            elif mode == "bad_firmware":
                package = flip(package, len(package) // 2)
            elif mode == "short_package":
                package = package[:-100]

            response = kem_ct + hs_sig
            assert len(response) == HANDSHAKE_RESPONSE_SIZE

            with state_lock:
                active_state = {
                    "created": time.time(), "manifest": manifest,
                    "manifest_signature": man_sig, "encrypted_package": package,
                    "t_handshake_start": t_start, "t_first_get": None,
                }
            total = (time.perf_counter() - t_start) * 1000
            print(f"[PACKAGE] cipher={cipher} version={version} plain={len(firmware)} B encrypted={len(package)} B "
                  f"(overhead {len(package) - len(firmware)} B)")
            print(f"[TIMING]  ML-KEM encaps {t_encaps:.1f} ms | ML-DSA sign(handshake) {t_sign_hs:.1f} ms | "
                  f"HKDF {t_hkdf:.2f} ms | ML-DSA sign(manifest) {t_sign_man:.1f} ms | "
                  f"{cipher} encrypt {t_enc:.1f} ms | server prep total {total:.1f} ms")
            log_row("server_prepare", f"{total:.1f}",
                    f"mode={mode} cipher={cipher} ver={version} fw={len(firmware)} enc={len(package)} "
                    f"encaps={t_encaps:.1f} sign_hs={t_sign_hs:.1f} sign_man={t_sign_man:.1f} "
                    f"hkdf={t_hkdf:.2f} enc={t_enc:.1f}")
            self.send_bytes(200, response)
        except Exception as exc:
            print("[ERROR]", repr(exc))
            self.send_error(500, str(exc))

    # ------------------------------------------------------------ GET
    def do_GET(self):
        global active_state
        url = urlparse(self.path)

        if url.path == "/control":
            if self.client_address[0] not in ("127.0.0.1", "::1"):
                self.send_error(403, "control endpoint is local only")
                return
            q = parse_qs(url.query)
            msg = apply_command(q.get("mode", [None])[0], q.get("ver", [None])[0], q.get("cipher", [None])[0])
            self.send_bytes(200, (msg + "\n").encode(), "text/plain")
            return

        routes = {"/manifest.bin": "manifest", "/manifest.sig": "manifest_signature",
                  "/firmware.enc": "encrypted_package"}
        if url.path not in routes:
            self.send_error(404)
            return
        with state_lock:
            snap = active_state
        if snap is None:
            self.send_error(409, "No active handshake. ESP32 must POST /handshake first.")
            return
        if time.time() - snap["created"] > 600:
            with state_lock:
                active_state = None
            self.send_error(410, "Handshake session expired")
            return

        payload = snap[routes[url.path]]
        t0 = time.perf_counter()
        self.send_bytes(200, payload)
        if url.path == "/firmware.enc":
            # Wait until the ESP32 has really received everything and closed the
            # connection (otherwise we only time the OS socket buffer filling).
            try:
                self.wfile.flush()
                self.connection.shutdown(socket.SHUT_WR)
                self.connection.settimeout(120)
                while self.connection.recv(4096):
                    pass
            except OSError:
                pass
        dt = (time.perf_counter() - t0) * 1000
        if url.path == "/firmware.enc":
            span = (time.perf_counter() - snap["t_handshake_start"]) * 1000
            rate = len(payload) / 1024 / max(dt / 1000, 1e-6)
            print(f"[TIMING]  firmware.enc sent: {len(payload)} B in {dt:.0f} ms ({rate:.0f} KiB/s)")
            print(f"[TIMING]  handshake start -> firmware fully sent: {span:.0f} ms")
            log_row("firmware_sent", f"{dt:.0f}", f"bytes={len(payload)} handshake_to_end_ms={span:.0f}")


def apply_command(mode=None, ver=None, cipher=None):
    if cipher is not None:
        if cipher not in CIPHERS:
            return "Cipher must be 'aes' or 'ascon'"
        cfg["cipher"] = cipher
    if mode is not None:
        if mode not in MODES:
            return f"Unknown mode '{mode}'. Type 'modes' for the list."
        cfg["mode"] = mode
    if ver is not None:
        try:
            cfg["version"] = int(ver)
        except ValueError:
            return "Version must be an integer"
    return f"[CONFIG] cipher={cfg['cipher']}  mode={cfg['mode']}  version={cfg['version']}  ({MODES[cfg['mode']]})"


def console():
    for line in sys.stdin:
        parts = line.strip().split()
        if not parts:
            continue
        c = parts[0].lower()
        if c == "mode" and len(parts) == 2:
            print(apply_command(mode=parts[1]))
        elif c == "cipher" and len(parts) == 2:
            print(apply_command(cipher=parts[1].lower()))
        elif c == "ver" and len(parts) == 2:
            print(apply_command(ver=parts[1]))
        elif c == "modes":
            for k, v in MODES.items():
                print(f"  {k:17s} {v}")
        elif c == "status":
            print(apply_command())
        elif c in ("quit", "exit"):
            os._exit(0)
        else:
            print("Commands: cipher <aes|ascon> | mode <name> | ver <n> | modes | status | quit")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8000)
    ap.add_argument("--bind", default="0.0.0.0")
    ap.add_argument("--firmware", type=Path, default=DEFAULT_FIRMWARE)
    ap.add_argument("--keys-dir", type=Path, default=WORK_DIR)
    ap.add_argument("--version", type=int, default=3)
    ap.add_argument("--mode", default="none", choices=list(MODES))
    ap.add_argument("--cipher", default="aes", choices=list(CIPHERS))
    a = ap.parse_args()
    cfg.update(firmware=a.firmware, keys_dir=a.keys_dir, version=a.version, mode=a.mode, cipher=a.cipher)

    print("=" * 63)
    print("POST-QUANTUM SECURE OTA SERVER  (AES-256-GCM / Ascon-AEAD128)")
    print("=" * 63)
    print(f"Bind {a.bind}:{a.port} | firmware {a.firmware} | keys {a.keys_dir}")
    print(apply_command())
    print("Console: cipher <aes|ascon> | mode <name> | ver <n> | modes | status | quit")
    print("HTTP research prototype - not production transport security.")
    print("=" * 63)
    load_keys()
    if not Path(a.firmware).is_file():
        raise FileNotFoundError(f"Missing firmware input: {a.firmware}")

    threading.Thread(target=console, daemon=True).start()
    srv = ThreadingHTTPServer((a.bind, a.port), Handler)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping server...")
    finally:
        srv.server_close()


if __name__ == "__main__":
    main()
