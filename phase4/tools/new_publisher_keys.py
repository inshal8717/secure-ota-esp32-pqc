"""
Creates a NEW ML-DSA-44 publisher key pair and the matching sketch header. Use this ONLY if the original
publisher_secret_key.bin is really lost (the board trusts the old public key, so a new pair means the
board must be re-flashed over USB once).

    python new_publisher_keys.py <server folder> <sketch folder>
    e.g. python new_publisher_keys.py C:\\...\\secure\\server C:\\...\\secure\\esp32\\SecureOTA_Secure

It refuses to overwrite existing key files. It writes:
    <server folder>\\publisher_secret_key.bin, publisher_public_key.bin
    <sketch folder>\\mldsa_public_key.h
    KEYS_BACKUP\\ (a copy of both .bin files in the current folder - copy this folder somewhere safe)
"""
import shutil, sys
from pathlib import Path
import pqcrypto.sign.ml_dsa_44 as mldsa

server, sketch = Path(sys.argv[1]), Path(sys.argv[2])
sk_f, pk_f = server / "publisher_secret_key.bin", server / "publisher_public_key.bin"
if sk_f.exists() or pk_f.exists():
    sys.exit("Key files already exist in the server folder. Move or rename them first (this script never overwrites keys).")
gen = getattr(mldsa, "generate_keypair", None) or getattr(mldsa, "keygen")
pk, sk = gen()
sk_f.write_bytes(sk); pk_f.write_bytes(pk)
rows = []
for i in range(0, len(pk), 16):
    rows.append("  " + ", ".join(f"0x{b:02x}" for b in pk[i:i + 16]) + ",")
hdr = ("#pragma once\n#include <Arduino.h>\n\n// Trusted ML-DSA-44 publisher public key\n"
       "// Never replace with an untrusted downloaded key\n\n"
       f"static const uint8_t MLDSA_PUBLIC_KEY[{len(pk)}] = {{\n" + "\n".join(rows) + "\n};\n")
(sketch / "mldsa_public_key.h").write_text(hdr)
bk = Path("KEYS_BACKUP"); bk.mkdir(exist_ok=True)
shutil.copy(sk_f, bk); shutil.copy(pk_f, bk)
print("New keys written to", server)
print("New header written to", sketch / "mldsa_public_key.h")
print("Backup copy in", bk.resolve(), "- copy it to OneDrive/USB NOW.")
