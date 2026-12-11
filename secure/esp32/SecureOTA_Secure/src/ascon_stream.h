// Streaming Ascon-AEAD128 decryption (single message, arbitrary chunk sizes).
// Built on the reference permutation from ascon-c (round.h / permutations.h),
// and bit-for-bit equivalent to crypto_aead_decrypt() of the reference code,
// but it never needs the whole firmware image in RAM.
#ifndef ASCON_STREAM_H_
#define ASCON_STREAM_H_

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ASCON_STREAM_KEY_BYTES   16
#define ASCON_STREAM_NONCE_BYTES 16
#define ASCON_STREAM_TAG_BYTES   16

typedef struct {
  uint64_t x[5];
  uint64_t k0, k1;
  uint8_t  buf[16];
  uint8_t  buflen;
} ascon_dec_ctx;

void   ascon_dec_init(ascon_dec_ctx* c, const uint8_t key[16], const uint8_t nonce[16],
                      const uint8_t* ad, size_t adlen);
// Decrypts only complete 16-byte blocks. 'out' must have room for inlen + 15 bytes.
// Returns the number of plaintext bytes written.
size_t ascon_dec_update(ascon_dec_ctx* c, const uint8_t* in, size_t inlen, uint8_t* out);
// Decrypts the last (partial) block, writes up to 15 plaintext bytes to 'out' and
// the tag that the received ciphertext produces to 'tag'. Compare it with the received tag.
size_t ascon_dec_final(ascon_dec_ctx* c, uint8_t* out, uint8_t tag[16]);

#ifdef __cplusplus
}
#endif
#endif
