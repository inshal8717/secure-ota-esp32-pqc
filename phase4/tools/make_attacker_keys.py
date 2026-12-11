"""Creates an ML-DSA-44 key pair for a FAKE publisher (the attacker). Used for Phase 4 attack 2
(malicious firmware): the attacker's server has no access to the real private key.
    python make_attacker_keys.py            -> writes attacker_keys/publisher_*_key.bin
Then run the server with:  --keys-dir attacker_keys  --firmware hacked.bin
"""
from pathlib import Path
import pqcrypto.sign.ml_dsa_44 as mldsa

gen = getattr(mldsa, 'generate_keypair', None) or getattr(mldsa, 'keygen')

out = Path("attacker_keys"); out.mkdir(exist_ok=True)
pk, sk = gen()
(out / "publisher_public_key.bin").write_bytes(pk)
(out / "publisher_secret_key.bin").write_bytes(sk)
print("Attacker keys written to", out.resolve(), "(public", len(pk), "B, secret", len(sk), "B)")
