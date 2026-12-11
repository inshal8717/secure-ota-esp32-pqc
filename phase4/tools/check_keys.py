"""
Checks whether a pair of key files is the right one for your board.

    python check_keys.py <folder with publisher_*_key.bin> <path to mldsa_public_key.h>
    e.g. python check_keys.py C:\\path\\to\\secure\\server C:\\path\\to\\secure\\esp32\\SecureOTA_Secure\\mldsa_public_key.h

Test 1: the public key file is identical to the key written inside the sketch header
        (that is the key the board trusts).
Test 2: the secret key really belongs to that public key (it signs a message and the public key verifies it).
Both must say OK for the pair to work with your board.
"""
import re, sys
from pathlib import Path
import pqcrypto.sign.ml_dsa_44 as mldsa

folder, header = Path(sys.argv[1]), Path(sys.argv[2])
pk = (folder / "publisher_public_key.bin").read_bytes()
sk = (folder / "publisher_secret_key.bin").read_bytes()
print(f"public key file: {len(pk)} bytes, secret key file: {len(sk)} bytes")
hdr = bytes(int(x, 16) for x in re.findall(r"0x([0-9a-fA-F]{2})", header.read_text()))
print("Test 1 (public key == key in the sketch header):", "OK" if pk == hdr else "NO - different key")
msg = b"phase4 key check"
try:
    sig = mldsa.sign(sk, msg)
    ok = mldsa.verify(pk, msg, sig) is not False
except Exception:
    ok = False
print("Test 2 (secret key matches public key)       :", "OK" if ok else "NO - they do not belong together")
