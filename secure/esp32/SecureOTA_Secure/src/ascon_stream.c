#include "ascon_stream.h"
#include <string.h>
#include "ascon.h"
#include "constants.h"
#include "permutations.h"
#include "word.h"

void ascon_dec_init(ascon_dec_ctx* c, const uint8_t key[16], const uint8_t nonce[16],
                    const uint8_t* ad, size_t adlen) {
  const uint64_t K0 = LOADBYTES(key, 8), K1 = LOADBYTES(key + 8, 8);
  const uint64_t N0 = LOADBYTES(nonce, 8), N1 = LOADBYTES(nonce + 8, 8);
  ascon_state_t s;
  s.x[0] = ASCON_128A_IV;
  s.x[1] = K0; s.x[2] = K1; s.x[3] = N0; s.x[4] = N1;
  P12(&s);
  s.x[3] ^= K0; s.x[4] ^= K1;
  if (adlen) {
    while (adlen >= ASCON_128A_RATE) {
      s.x[0] ^= LOADBYTES(ad, 8);
      s.x[1] ^= LOADBYTES(ad + 8, 8);
      P8(&s);
      ad += ASCON_128A_RATE; adlen -= ASCON_128A_RATE;
    }
    if (adlen >= 8) {
      s.x[0] ^= LOADBYTES(ad, 8);
      s.x[1] ^= LOADBYTES(ad + 8, adlen - 8);
      s.x[1] ^= PAD(adlen - 8);
    } else {
      s.x[0] ^= LOADBYTES(ad, adlen);
      s.x[0] ^= PAD(adlen);
    }
    P8(&s);
  }
  s.x[4] ^= DSEP();
  memcpy(c->x, s.x, sizeof(c->x));
  c->k0 = K0; c->k1 = K1; c->buflen = 0;
}

static void dec_block(ascon_dec_ctx* c, const uint8_t* in, uint8_t* out) {
  ascon_state_t s;
  memcpy(s.x, c->x, sizeof(s.x));
  uint64_t c0 = LOADBYTES(in, 8), c1 = LOADBYTES(in + 8, 8);
  STOREBYTES(out, s.x[0] ^ c0, 8);
  STOREBYTES(out + 8, s.x[1] ^ c1, 8);
  s.x[0] = c0; s.x[1] = c1;
  P8(&s);
  memcpy(c->x, s.x, sizeof(s.x));
}

size_t ascon_dec_update(ascon_dec_ctx* c, const uint8_t* in, size_t inlen, uint8_t* out) {
  size_t w = 0;
  while (inlen) {
    if (c->buflen == 0 && inlen >= 16) {
      dec_block(c, in, out);
      in += 16; inlen -= 16; out += 16; w += 16;
      continue;
    }
    size_t n = 16 - c->buflen;
    if (n > inlen) n = inlen;
    memcpy(c->buf + c->buflen, in, n);
    c->buflen += (uint8_t)n; in += n; inlen -= n;
    if (c->buflen == 16) {
      dec_block(c, c->buf, out);
      out += 16; w += 16; c->buflen = 0;
    }
  }
  return w;
}

size_t ascon_dec_final(ascon_dec_ctx* c, uint8_t* out, uint8_t tag[16]) {
  ascon_state_t s;
  memcpy(s.x, c->x, sizeof(s.x));
  const uint8_t* in = c->buf;
  size_t clen = c->buflen;
  if (clen >= 8) {
    uint64_t c0 = LOADBYTES(in, 8);
    uint64_t c1 = LOADBYTES(in + 8, clen - 8);
    STOREBYTES(out, s.x[0] ^ c0, 8);
    STOREBYTES(out + 8, s.x[1] ^ c1, clen - 8);
    s.x[0] = c0;
    s.x[1] = CLEARBYTES(s.x[1], clen - 8);
    s.x[1] |= c1;
    s.x[1] ^= PAD(clen - 8);
  } else {
    uint64_t c0 = LOADBYTES(in, clen);
    STOREBYTES(out, s.x[0] ^ c0, clen);
    s.x[0] = CLEARBYTES(s.x[0], clen);
    s.x[0] |= c0;
    s.x[0] ^= PAD(clen);
  }
  s.x[2] ^= c->k0; s.x[3] ^= c->k1;
  P12(&s);
  s.x[3] ^= c->k0; s.x[4] ^= c->k1;
  STOREBYTES(tag, s.x[3], 8);
  STOREBYTES(tag + 8, s.x[4], 8);
  memset(c->buf, 0, sizeof(c->buf));
  return clen;
}
