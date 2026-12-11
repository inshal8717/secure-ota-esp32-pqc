"""
PC-only self-test: emulates the ESP32 receiver (same checks, same order) against
pqota_secure_server.py, for every test mode and for BOTH ciphers (AES-256-GCM, Ascon-AEAD128).
Run it BEFORE touching the hardware.

    python pc_selftest_client.py
    python pc_selftest_client.py --firmware v3_firmware.bin --keys-dir .
"""
import argparse
import hashlib
import os
import struct
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

from pqcrypto.kem.ml_kem_512 import keygen, decaps
from pqcrypto.sign.ml_dsa_44 import verify
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag

import ascon_aead

HERE = Path(__file__).resolve().parent
KEM_DOMAIN = b"ESP32-KEM-HANDSHAKE-v1"
MAGIC = b"ESPOTA2"
SALT = bytes(range(0xA0, 0xB0))
CIPHERS = {1: ("AES-256-GCM", 32, 12, b"ESP32-PQ-OTA-v2|AES-256-GCM", b"ESP32-PQ-OTA-AESGCM-v2"),
           2: ("Ascon-AEAD128", 16, 16, b"ESP32-PQ-OTA-v2|Ascon-AEAD128", b"ESP32-PQ-OTA-ASCON-v2")}


def http(url, data=None):
    req = urllib.request.Request(url, data=data, method="POST" if data is not None else "GET")
    with urllib.request.urlopen(req, timeout=30) as r:
        body = r.read()
        return body, int(r.headers.get("Content-Length", -1))


def esp32_ota(base, pk_pub, accepted):
    """Return (accepted?, reason). Mirrors performEncryptedOTA() in the sketch."""
    nonce = os.urandom(32)
    kem_pk, kem_sk = keygen()
    try:
        resp, _ = http(base + "/handshake", nonce + kem_pk)
    except Exception as e:
        return False, f"handshake HTTP error: {e}"
    if len(resp) != 768 + 2420:
        return False, "handshake response length invalid"
    ct, sig = resp[:768], resp[768:]
    try:
        verify(pk_pub, KEM_DOMAIN + nonce + kem_pk + ct, sig, KEM_DOMAIN)
    except Exception:
        return False, "REJECT: handshake signature invalid"
    shared = decaps(kem_sk, ct)

    manifest, _ = http(base + "/manifest.bin")
    if manifest[:7] != MAGIC or len(manifest) != 48:
        return False, "REJECT: invalid manifest magic"
    msig, _ = http(base + "/manifest.sig")
    try:
        verify(pk_pub, manifest, msig, b"ESP32-OTA-MANIFEST-v1")
    except Exception:
        return False, "REJECT: manifest signature invalid"
    cid = manifest[7]
    if cid not in CIPHERS:
        return False, f"REJECT: UNSUPPORTED CIPHER id {cid}"
    cname, klen, nlen, info, aad_domain = CIPHERS[cid]
    key = HKDF(algorithm=hashes.SHA256(), length=klen, salt=SALT, info=info).derive(shared)
    ver, size = struct.unpack("<II", manifest[8:16])
    digest = manifest[16:]
    if ver <= accepted:
        return False, f"REJECT: ROLLBACK DETECTED (offered v{ver}, accepted v{accepted})"
    try:
        pkg, clen = http(base + "/firmware.enc")
    except Exception as e:
        return False, f"REJECT: firmware.enc HTTP error {e}"
    if len(pkg) != size + nlen + 16 or clen != size + nlen + 16:
        return False, "REJECT: encrypted package length mismatch"
    nonce_i, body = pkg[:nlen], pkg[nlen:]
    try:
        if cid == 1:
            plain = AESGCM(key).decrypt(nonce_i, body, aad_domain + manifest)
        else:
            plain = ascon_aead.decrypt(key, nonce_i, aad_domain + manifest, body)
    except (InvalidTag, ascon_aead.InvalidTag):
        return False, f"REJECT: {cname} AUTHENTICATION FAILED"
    if hashlib.sha256(plain).digest() != digest:
        return False, "REJECT: PLAINTEXT FIRMWARE HASH MISMATCH"
    return True, f"ACCEPT [{cname}]: version {ver}, {len(plain)} bytes verified"


# mode -> (expect accepted, substring of reason). accepted version used = 2
EXPECT = {
    "none": (True, "ACCEPT"),
    "bad_hs_sig": (False, "handshake signature"),
    "bad_kem_ct": (False, "handshake signature"),
    "wrong_key": (False, "AUTHENTICATION FAILED"),
    "bad_manifest_sig": (False, "manifest signature"),
    "bad_manifest": (False, "manifest signature"),
    "bad_tag": (False, "AUTHENTICATION FAILED"),
    "bad_firmware": (False, "AUTHENTICATION FAILED"),
    "bad_aad": (False, "AUTHENTICATION FAILED"),
    "bad_hash": (False, "HASH MISMATCH"),
    "short_package": (False, "length mismatch"),
    "rollback": (False, "ROLLBACK"),
    "bad_cipher_id": (False, "UNSUPPORTED CIPHER"),
    "cipher_swap": (False, "length mismatch"),
}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--firmware", type=Path, default=None)
    ap.add_argument("--port", type=int, default=8099)
    ap.add_argument("--keys-dir", type=Path, default=HERE)
    a = ap.parse_args()

    fw = a.firmware
    if fw is None:
        fw = HERE / "selftest_firmware.bin"
        fw.write_bytes(b"\xe9" + os.urandom(300_000))
        print(f"(no --firmware given; using random 300 KB test image {fw.name})")
    pub = (a.keys_dir / "publisher_public_key.bin").read_bytes()

    srv = subprocess.Popen(
        [sys.executable, str(HERE / "pqota_secure_server.py"), "--port", str(a.port),
         "--firmware", str(fw), "--keys-dir", str(a.keys_dir), "--version", "3"],
        stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    base = f"http://127.0.0.1:{a.port}"
    for _ in range(50):
        try:
            http(base + "/control?mode=none"); break
        except Exception:
            time.sleep(0.2)
    else:
        print("Server did not start"); srv.kill(); sys.exit(2)

    fails = 0
    for cipher in ("aes", "ascon"):
        print(f"\n=== cipher: {cipher} ===")
        print(f"{'MODE':18s} {'EXPECTED':9s} RESULT")
        print("-" * 78)
        for mode, (want_ok, needle) in EXPECT.items():
            http(base + f"/control?mode={mode}&ver=3&cipher={cipher}")
            ok, why = esp32_ota(base, pub, accepted=2)
            good = (ok == want_ok) and needle in why
            fails += 0 if good else 1
            print(f"{mode:18s} {'ACCEPT' if want_ok else 'REJECT':9s} {'PASS' if good else 'FAIL'}  -> {why}")
        http(base + f"/control?mode=none&ver=3&cipher={cipher}")
        ok, why = esp32_ota(base, pub, accepted=3)
        good = (not ok) and "ROLLBACK" in why
        fails += 0 if good else 1
        print(f"{'replay v3 on v3':18s} {'REJECT':9s} {'PASS' if good else 'FAIL'}  -> {why}")
    srv.kill()
    print("-" * 78)
    print("ALL TESTS PASSED" if fails == 0 else f"{fails} TEST(S) FAILED")
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()
