Runs used: AES-GCM n=5, Ascon n=5 (mean ± standard deviation).

| Measurement | AES-256-GCM | Ascon-AEAD128 |
|---|---|---|
| Key exchange, ML-KEM compute (keygen + decaps), ms | 16.1 ± 0.0 | 16.1 ± 0.0 |
| Handshake round trip incl. server work, ms | 185.8 ± 49.7 | 1,619.2 ± 330.5 |
| Signature verification (handshake + manifest), ms | 29.3 ± 0.1 | 29.3 ± 0.1 |
| Decryption of the image, ms | 653.1 ± 0.9 | 829.8 ± 0.5 |
| Total update time, ms | 6,494.5 ± 285.8 | 8,098.2 ± 485.0 |
| Free heap at start of update, B | 146,118.4 ± 188.8 | 146,224.0 ± 108.0 |
| Lowest free heap during update, B | 91,768.0 ± 18,420.6 | 104,808.0 ± 228.1 |

Compiled binary size: 1,064,352 bytes (one binary contains both ciphers); see compile_size.txt.

Note: the lowest-free-heap row is a mean over runs where AES dipped to 67,892 and 75,748 B in two runs and was about 105,000 B in the other three, so the mean hides that spread. Medians: AES 105,056 B, Ascon 104,816 B.