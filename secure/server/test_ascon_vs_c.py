"""Checks ascon_aead.py and src/ascon_stream.c (the code that runs on the ESP32) against the
reference ascon-c crypto_aead_encrypt/decrypt. Needs gcc and the reference aead.c (ascon-c
v1.3 'asconaead128'; the file is the same one used by the benchmark sketch).
    python test_ascon_vs_c.py            (needs gcc; uses the reference code in ascon_ref/)
"""
import os, subprocess, sys, tempfile
from pathlib import Path
import ascon_aead

HERE = Path(__file__).resolve().parent
SRC = (HERE.parent / "esp32" / "SecureOTA_Secure" / "src")
REF = Path(sys.argv[1]) if len(sys.argv) > 1 else HERE / "ascon_ref"

C_TEST = r'''
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "crypto_aead.h"
#include "ascon_stream.h"
static void hex(const unsigned char*b,size_t n){for(size_t i=0;i<n;i++)printf("%02x",b[i]);printf("\n");}
static size_t unhex(const char*h,unsigned char*o){size_t n=strlen(h)/2;for(size_t i=0;i<n;i++){unsigned v;sscanf(h+2*i,"%2x",&v);o[i]=v;}return n;}
int main(int argc,char**argv){
  /* argv: key nonce ad plaintext chunk */
  unsigned char k[16],n[16],ad[256],m[70000],c[70100],o[70100],o2[70100],t[16]; size_t adl,ml;
  unsigned long long clen,mlen;
  unhex(argv[1],k);unhex(argv[2],n);adl=unhex(argv[3],ad);ml=unhex(argv[4],m);size_t chunk=atoi(argv[5]);
  crypto_aead_encrypt(c,&clen,m,ml,ad,adl,NULL,n,k);
  hex(c,clen);                                   /* reference ciphertext||tag */
  /* streaming decrypt in 'chunk'-sized pieces */
  ascon_dec_ctx ctx; ascon_dec_init(&ctx,k,n,ad,adl);
  size_t w=0,pos=0,body=clen-16;
  while(pos<body){size_t cn=body-pos<chunk?body-pos:chunk; w+=ascon_dec_update(&ctx,c+pos,cn,o+w); pos+=cn;}
  w+=ascon_dec_final(&ctx,o+w,t);
  printf("%s\n",(w==ml&&memcmp(o,m,ml)==0)?"PLAIN_OK":"PLAIN_BAD");
  printf("%s\n",memcmp(t,c+body,16)==0?"TAG_OK":"TAG_BAD");
  return 0;}
'''

def main():
    tmp = Path(tempfile.mkdtemp())
    (tmp / "t.c").write_text(C_TEST)
    exe = tmp / "t"
    subprocess.check_call(["gcc", "-O2", "-I", str(REF), "-I", str(SRC), str(tmp / "t.c"),
                           str(REF / "aead.c"), str(SRC / "ascon_stream.c"), "-o", str(exe)])
    fails = 0
    lens = list(range(0, 50)) + [63, 64, 65, 127, 128, 129, 1000, 1024, 1025, 5000, 65537 % 60000]
    for adlen in (0, 5, 8, 16, 22 + 48):
        for ml in lens:
            for chunk in (1, 7, 16, 1024):
                if ml > 300 and chunk < 16:
                    continue
                key, nonce = os.urandom(16), os.urandom(16)
                ad, m = os.urandom(adlen), os.urandom(ml)
                out = subprocess.run([str(exe), key.hex(), nonce.hex(), ad.hex() or "", m.hex() or "", str(chunk)],
                                     capture_output=True, text=True).stdout.split()
                py = ascon_aead.encrypt(key, nonce, ad, m).hex()
                back = ascon_aead.decrypt(key, nonce, ad, bytes.fromhex(py)) == m
                ok = out and out[0] == py and out[1] == "PLAIN_OK" and out[2] == "TAG_OK" and back
                if not ok:
                    fails += 1
                    print("FAIL", adlen, ml, chunk, out[:1] == [py] if out else out)
    print("ascon: python == C reference == C streaming decrypt:", "ALL OK" if not fails else f"{fails} FAILED")
    sys.exit(1 if fails else 0)

main()
