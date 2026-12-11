// ============================================================================
// CEN 455 Phase 3 - Post-quantum secure OTA receiver (ESP32-WROOM-32)
//
//   ML-KEM-512 (FIPS 203)  key establishment
//   ML-DSA-44  (FIPS 204)  signed handshake + signed firmware manifest
//   HKDF-SHA-256           key derivation (cipher-specific info string)
//   AES-256-GCM  or  Ascon-AEAD128   authenticated firmware encryption; the cipher is
//                          chosen by ONE byte in the signed manifest (1 = AES-GCM, 2 = Ascon)
//   SHA-256                plaintext firmware digest from the signed manifest
//   NVS                    application-level anti-rollback + pending confirmation
//   LED (GPIO2)            blink pattern depends on FIRMWARE_VERSION (visible proof of the update)
//
// Serial Monitor (115200, "Newline" line ending):
//   U = start encrypted OTA     S = status     D = dev reset of version store
//   H = help
//
// Build for core 3.3.x (mbedTLS 3.x API):
//   mbedtls_gcm_update(ctx, in, in_len, out, out_size, &out_len)
//   mbedtls_gcm_finish(ctx, out, out_size, &out_len, tag, tag_len)
// ============================================================================

#define PQCMICRO_DISABLE_MLDSA   // avoid duplicate ML-DSA symbols with mldsa-esp32

#include <WiFi.h>
#include <HTTPClient.h>
#include <Update.h>
#include <Preferences.h>
#include <PQCMicro.h>
#include <MLDSA44.h>
#include <mbedtls/sha256.h>
#include <mbedtls/gcm.h>
#include <mbedtls/hkdf.h>
#include <mbedtls/md.h>
#include "src/ascon_stream.h"
#include <esp_system.h>
#include <esp_timer.h>
#include <esp_ota_ops.h>
#include <string.h>
#include <stdlib.h>
#include "mldsa_public_key.h"
#include "secrets.h"

// ---------- USER SETTINGS ----------
#define FIRMWARE_VERSION 2        // 2 for the USB-installed receiver, 3 for the OTA payload
#define ALLOW_DEV_RESET  1        // 'D' command. Set 0 for a "final" build.
#define LED_PIN          2        // on-board LED of the DOIT ESP32 DevKit V1
#define LED_PIN_EXT      4        // external LED (330 ohm to GND); driven together with LED_PIN
const char* serverBase = SERVER_BASE;

// ---------- Protocol constants (must match pqota_aesgcm_server.py) ----------
static const uint8_t MANIFEST_MAGIC[7] = {'E','S','P','O','T','A','2'};   // byte 7 = cipher id
static const size_t MANIFEST_SIZE = 48;
static const uint8_t CIPHER_AES   = 1;
static const uint8_t CIPHER_ASCON = 2;
static const size_t KEM_PUBLIC_KEY_SIZE = 800;
static const size_t KEM_CIPHERTEXT_SIZE = 768;
static const size_t KEM_SECRET_SIZE = 32;
static const size_t HANDSHAKE_NONCE_SIZE = 32;
static const size_t GCM_NONCE_SIZE = 12;
static const size_t ASCON_NONCE_SIZE = 16;
static const size_t AEAD_TAG_SIZE = 16;
static const uint8_t HANDSHAKE_DOMAIN[]  = "ESP32-KEM-HANDSHAKE-v1";
static const uint8_t HANDSHAKE_CONTEXT[] = "ESP32-KEM-HANDSHAKE-v1";
static const uint8_t MANIFEST_CONTEXT[]  = "ESP32-OTA-MANIFEST-v1";
static const uint8_t AES_INFO[]          = "ESP32-PQ-OTA-v2|AES-256-GCM";
static const uint8_t ASCON_INFO[]        = "ESP32-PQ-OTA-v2|Ascon-AEAD128";
static const uint8_t AAD_DOMAIN_AES[]    = "ESP32-PQ-OTA-AESGCM-v2";
static const uint8_t AAD_DOMAIN_ASCON[]  = "ESP32-PQ-OTA-ASCON-v2";
static const uint8_t HKDF_SALT[16] = {
  0xa0,0xa1,0xa2,0xa3,0xa4,0xa5,0xa6,0xa7,
  0xa8,0xa9,0xaa,0xab,0xac,0xad,0xae,0xaf
};

const char* NVS_NAMESPACE = "secureota";
const char* ACCEPTED_KEY  = "accepted";
const char* PENDING_KEY   = "pending";

Preferences preferences;
PQCKyber espEndpoint;
uint32_t acceptedVersion = 0;
bool versionStoreReady = false;
volatile bool otaTaskRunning = false;

// ---------- Timing (microseconds) ----------
struct Timing {
  int64_t keygen, hsNetwork, hsVerify, decaps, hkdf;
  int64_t manifestNet, manifestVerify;
  int64_t fwNet, fwCipher, fwSha, fwFlash, finalize, total;
} T;
static inline int64_t nowUs() { return esp_timer_get_time(); }

// ---------- Helpers ----------
uint32_t readUInt32LE(const uint8_t* p) {
  return ((uint32_t)p[0]) | ((uint32_t)p[1] << 8) |
         ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

String endpoint(const char* path) { return String(serverBase) + path; }

bool ctEqual(const uint8_t* a, const uint8_t* b, size_t n) {   // constant-time compare
  uint8_t d = 0;
  for (size_t i = 0; i < n; i++) d |= a[i] ^ b[i];
  return d == 0;
}

bool readExact(WiFiClient* stream, uint8_t* out, size_t length,
               HTTPClient& http, uint32_t timeoutMs = 30000) {
  size_t done = 0;
  unsigned long lastData = millis();
  while (done < length) {
    int avail = stream->available();
    if (avail > 0) {
      size_t n = (size_t)avail;
      if (n > length - done) n = length - done;
      size_t got = stream->readBytes(out + done, n);
      if (got) { done += got; lastData = millis(); }
    } else if (!http.connected()) {
      break;
    } else if (millis() - lastData > timeoutMs) {
      Serial.println("HTTP stream timed out");
      return false;
    } else {
      vTaskDelay(pdMS_TO_TICKS(1));
    }
  }
  return done == length;
}

bool downloadFixed(const String& url, uint8_t* out, size_t length) {
  HTTPClient http;
  http.setTimeout(30000);
  if (!http.begin(url)) return false;
  int status = http.GET();
  if (status != HTTP_CODE_OK || http.getSize() != (int)length) {
    Serial.printf("GET %s -> status %d, length %d (expected %u)\n",
                  url.c_str(), status, http.getSize(), (unsigned)length);
    http.end();
    return false;
  }
  bool ok = readExact(http.getStreamPtr(), out, length, http);
  http.end();
  return ok;
}

void printMemory(const char* label) {
  Serial.printf("[MEM] %s: free heap %u B | min free heap %u B | largest block %u B\n",
                label, (unsigned)ESP.getFreeHeap(), (unsigned)ESP.getMinFreeHeap(),
                (unsigned)ESP.getMaxAllocHeap());
}

void printTiming() {
  auto ms = [](int64_t us) { return us / 1000.0; };
  Serial.println("------------- TIMING (ms) -------------");
  Serial.printf("ML-KEM-512 key generation      : %9.1f\n", ms(T.keygen));
  Serial.printf("Handshake HTTP (net + server)  : %9.1f\n", ms(T.hsNetwork));
  Serial.printf("ML-DSA-44 verify (handshake)   : %9.1f\n", ms(T.hsVerify));
  Serial.printf("ML-KEM-512 decapsulation       : %9.1f\n", ms(T.decaps));
  Serial.printf("HKDF-SHA-256                   : %9.3f\n", ms(T.hkdf));
  Serial.printf("Manifest + signature download  : %9.1f\n", ms(T.manifestNet));
  Serial.printf("ML-DSA-44 verify (manifest)    : %9.1f\n", ms(T.manifestVerify));
  Serial.printf("Firmware network wait/read     : %9.1f\n", ms(T.fwNet));
  Serial.printf("Firmware decrypt (sum)          : %9.1f\n", ms(T.fwCipher));
  Serial.printf("SHA-256 (sum)                  : %9.1f\n", ms(T.fwSha));
  Serial.printf("Flash write (sum)              : %9.1f\n", ms(T.fwFlash));
  Serial.printf("Finalize (tag+hash+Update.end) : %9.1f\n", ms(T.finalize));
  Serial.printf("TOTAL OTA duration             : %9.1f\n", ms(T.total));
  Serial.println("---------------------------------------");
}

// ---------- Version store (anti-rollback) ----------
bool initializeVersionStorage() {
  if (!preferences.begin(NVS_NAMESPACE, false)) {
    Serial.println("ERROR: Cannot open NVS");
    return false;
  }
  if (!preferences.isKey(ACCEPTED_KEY)) {
    if (preferences.putUInt(ACCEPTED_KEY, FIRMWARE_VERSION) != sizeof(uint32_t)) return false;
  }
  acceptedVersion = preferences.getUInt(ACCEPTED_KEY, 0);
  Serial.printf("Accepted firmware version (NVS): %lu\n", (unsigned long)acceptedVersion);

  if (FIRMWARE_VERSION < acceptedVersion) {
    Serial.println("ERROR: Running firmware is older than accepted version (rollback blocked)");
    return false;
  }
  if (preferences.isKey(PENDING_KEY)) {
    uint32_t pending = preferences.getUInt(PENDING_KEY, 0);
    if (pending == FIRMWARE_VERSION && pending > acceptedVersion) {
      Serial.println("New firmware awaiting startup confirmation.");
    } else if (FIRMWARE_VERSION == acceptedVersion || pending <= acceptedVersion) {
      preferences.remove(PENDING_KEY);
    } else {
      Serial.println("ERROR: Inconsistent pending version");
      return false;
    }
  } else if (FIRMWARE_VERSION > acceptedVersion) {
    Serial.println("ERROR: Firmware version is not confirmed (was it USB-flashed instead of OTA?)");
    Serial.println("       Send 'D' to reset the version store to this firmware's version.");
    return false;
  }
  return true;
}

bool confirmPendingVersion() {
  if (!preferences.isKey(PENDING_KEY)) return true;
  uint32_t pending = preferences.getUInt(PENDING_KEY, 0);
  if (pending != FIRMWARE_VERSION || pending <= acceptedVersion) return false;
  bool healthy = WiFi.status() == WL_CONNECTED &&
                 mbedtls_md_info_from_type(MBEDTLS_MD_SHA256) != NULL;
  if (!healthy) return false;
  if (preferences.putUInt(ACCEPTED_KEY, pending) != sizeof(uint32_t)) return false;
  acceptedVersion = pending;
  preferences.remove(PENDING_KEY);
  Serial.println("*****************************************");
  Serial.printf ("NEW FIRMWARE VERSION CONFIRMED!  Accepted version: %lu\n",
                 (unsigned long)acceptedVersion);
  Serial.println("*****************************************");
  return true;
}

// Derives the session key for the chosen cipher: 32 bytes for AES-256-GCM, 16 bytes for Ascon-AEAD128.
bool deriveSessionKey(const uint8_t* sharedSecret, uint8_t cipher, uint8_t* key, size_t keyLen) {
  const mbedtls_md_info_t* md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
  if (!md) return false;
  const uint8_t* info = (cipher == CIPHER_AES) ? AES_INFO : ASCON_INFO;
  size_t infoLen = (cipher == CIPHER_AES) ? sizeof(AES_INFO) - 1 : sizeof(ASCON_INFO) - 1;
  return mbedtls_hkdf(md, HKDF_SALT, sizeof(HKDF_SALT), sharedSecret, KEM_SECRET_SIZE,
                      info, infoLen, key, keyLen) == 0;
}

const char* cipherName(uint8_t cipher) {
  return cipher == CIPHER_AES ? "AES-256-GCM" : cipher == CIPHER_ASCON ? "Ascon-AEAD128" : "UNKNOWN";
}

// ---------- Authenticated ML-KEM handshake ----------
// Returns NULL on success, otherwise a human-readable failure reason.
const char* performAuthenticatedHandshake(uint8_t sharedOut[KEM_SECRET_SIZE]) {
  uint8_t nonce[HANDSHAKE_NONCE_SIZE];
  esp_fill_random(nonce, sizeof(nonce));

  Serial.println("[1/6] Generating ML-KEM-512 key pair...");
  int64_t t = nowUs();
  if (!espEndpoint.generateKeys()) return "ML-KEM key generation failed";
  T.keygen = nowUs() - t;
  const uint8_t* publicKey = espEndpoint.getPublicKey();
  if (!publicKey) return "No ML-KEM public key";

  uint8_t request[HANDSHAKE_NONCE_SIZE + KEM_PUBLIC_KEY_SIZE];
  memcpy(request, nonce, sizeof(nonce));
  memcpy(request + sizeof(nonce), publicKey, KEM_PUBLIC_KEY_SIZE);

  Serial.println("[2/6] POST /handshake (nonce + ML-KEM public key = 832 bytes)...");
  t = nowUs();
  HTTPClient http;
  http.setTimeout(60000);   // server may need a moment to encrypt the whole image (Ascon in Python)
  if (!http.begin(endpoint("/handshake"))) return "Cannot open handshake URL";
  http.addHeader("Content-Type", "application/octet-stream");
  int status = http.POST(request, sizeof(request));
  Serial.printf("      HTTP status: %d\n", status);

  const size_t responseSize = KEM_CIPHERTEXT_SIZE + MLDSA44::SIGNATURE_SIZE;
  if (status != HTTP_CODE_OK || http.getSize() != (int)responseSize) {
    Serial.printf("      response length: %d (expected %u)\n", http.getSize(), (unsigned)responseSize);
    http.end();
    return "Handshake HTTP error / bad response length";
  }
  uint8_t* response = (uint8_t*)malloc(responseSize);
  if (!response) { http.end(); return "Out of memory (response)"; }
  bool received = readExact(http.getStreamPtr(), response, responseSize, http);
  http.end();
  T.hsNetwork = nowUs() - t;
  if (!received) { free(response); return "Handshake response incomplete"; }

  const uint8_t* ciphertext = response;
  const uint8_t* signature  = response + KEM_CIPHERTEXT_SIZE;
  const size_t domainLen = sizeof(HANDSHAKE_DOMAIN) - 1;
  const size_t transcriptLen = domainLen + HANDSHAKE_NONCE_SIZE +
                               KEM_PUBLIC_KEY_SIZE + KEM_CIPHERTEXT_SIZE;
  uint8_t* transcript = (uint8_t*)malloc(transcriptLen);
  if (!transcript) { free(response); return "Out of memory (transcript)"; }
  size_t off = 0;
  memcpy(transcript + off, HANDSHAKE_DOMAIN, domainLen);              off += domainLen;
  memcpy(transcript + off, nonce, sizeof(nonce));                     off += sizeof(nonce);
  memcpy(transcript + off, publicKey, KEM_PUBLIC_KEY_SIZE);           off += KEM_PUBLIC_KEY_SIZE;
  memcpy(transcript + off, ciphertext, KEM_CIPHERTEXT_SIZE);

  Serial.println("[3/6] Verifying handshake ML-DSA-44 signature...");
  t = nowUs();
  int vr = MLDSA44::verify(signature, MLDSA44::SIGNATURE_SIZE, transcript, transcriptLen,
                           MLDSA_PUBLIC_KEY, HANDSHAKE_CONTEXT, sizeof(HANDSHAKE_CONTEXT) - 1);
  T.hsVerify = nowUs() - t;
  Serial.printf("      Handshake signature verification result: %d\n", vr);
  if (vr != 0) {
    memset(transcript, 0, transcriptLen); memset(response, 0, responseSize);
    free(transcript); free(response);
    return "HANDSHAKE SIGNATURE INVALID - server not authenticated";
  }
  Serial.println("      PASS: publisher authenticated");

  Serial.println("[4/6] ML-KEM-512 decapsulation...");
  t = nowUs();
  bool dec = espEndpoint.decapsulate(ciphertext);
  T.decaps = nowUs() - t;
  if (!dec) {
    memset(transcript, 0, transcriptLen); memset(response, 0, responseSize);
    free(transcript); free(response);
    return "ML-KEM decapsulation failed";
  }
  const uint8_t* sharedSecret = espEndpoint.getSharedSecret();
  bool have = sharedSecret != NULL;
  if (have) memcpy(sharedOut, sharedSecret, KEM_SECRET_SIZE);   // key is derived after the signed manifest names the cipher
  memset(transcript, 0, transcriptLen); memset(response, 0, responseSize);
  memset(request, 0, sizeof(request));  memset(nonce, 0, sizeof(nonce));
  free(transcript); free(response);
  return have ? NULL : "No ML-KEM shared secret";
}

// ---------- Manifest ----------
const char* fetchAndVerifyManifest(uint8_t manifest[MANIFEST_SIZE]) {
  static uint8_t signature[MLDSA44::SIGNATURE_SIZE];
  Serial.println("[5/6] Downloading + verifying signed manifest...");
  int64_t t = nowUs();
  if (!downloadFixed(endpoint("/manifest.bin"), manifest, MANIFEST_SIZE))
    return "Manifest download failed";
  if (memcmp(manifest, MANIFEST_MAGIC, sizeof(MANIFEST_MAGIC)) != 0)
    return "Invalid manifest magic";
  if (!downloadFixed(endpoint("/manifest.sig"), signature, sizeof(signature)))
    return "Manifest signature download failed";
  T.manifestNet = nowUs() - t;

  t = nowUs();
  int vr = MLDSA44::verify(signature, sizeof(signature), manifest, MANIFEST_SIZE,
                           MLDSA_PUBLIC_KEY, MANIFEST_CONTEXT, sizeof(MANIFEST_CONTEXT) - 1);
  T.manifestVerify = nowUs() - t;
  Serial.printf("      Manifest signature verification result: %d\n", vr);
  if (vr != 0) return "MANIFEST SIGNATURE INVALID - update rejected";
  Serial.println("      PASS: Manifest signature verified");
  return NULL;
}

// ---------- Encrypted firmware ----------
// Returns NULL on success (device restarts), otherwise a failure reason.
// cipher / key come from the signed manifest and the HKDF output; version, size and digest too.
const char* downloadDecryptInstall(const uint8_t* key, uint8_t cipher, const uint8_t* manifest,
                                   uint32_t newVersion, uint32_t firmwareSize) {
  const uint8_t* expectedDigest = manifest + 16;
  const size_t nonceLen = (cipher == CIPHER_AES) ? GCM_NONCE_SIZE : ASCON_NONCE_SIZE;
  const int encryptedLength = (int)(firmwareSize + nonceLen + AEAD_TAG_SIZE);

  Serial.printf("[6/6] Downloading encrypted firmware (%s)...\n", cipherName(cipher));
  HTTPClient fwHttp;
  fwHttp.setTimeout(60000);
  if (!fwHttp.begin(endpoint("/firmware.enc"))) return "Cannot open firmware URL";
  int status = fwHttp.GET();
  if (status != HTTP_CODE_OK || fwHttp.getSize() != encryptedLength) {
    Serial.printf("      HTTP %d, length %d, expected %d\n", status, fwHttp.getSize(), encryptedLength);
    fwHttp.end();
    return "Encrypted firmware HTTP/length error";
  }
  WiFiClient* stream = fwHttp.getStreamPtr();
  stream->setTimeout(10000);

  uint8_t nonce[16];
  if (!readExact(stream, nonce, nonceLen, fwHttp)) {
    fwHttp.end();
    return "Cannot read nonce";
  }

  // AAD = per-cipher domain string || signed manifest (binds the ciphertext to the signed header)
  const uint8_t* aadDomain = (cipher == CIPHER_AES) ? AAD_DOMAIN_AES : AAD_DOMAIN_ASCON;
  const size_t aadDomainLen = ((cipher == CIPHER_AES) ? sizeof(AAD_DOMAIN_AES) : sizeof(AAD_DOMAIN_ASCON)) - 1;
  uint8_t aad[sizeof(AAD_DOMAIN_AES) + 8 + MANIFEST_SIZE];
  memcpy(aad, aadDomain, aadDomainLen);
  memcpy(aad + aadDomainLen, manifest, MANIFEST_SIZE);
  const size_t aadLen = aadDomainLen + MANIFEST_SIZE;

  mbedtls_gcm_context gcm;
  ascon_dec_ctx asc;
  mbedtls_gcm_init(&gcm);
  int gr = 0;
  if (cipher == CIPHER_AES) {
    gr = mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, key, 256);
    if (gr == 0) gr = mbedtls_gcm_starts(&gcm, MBEDTLS_GCM_DECRYPT, nonce, nonceLen);
    if (gr == 0) gr = mbedtls_gcm_update_ad(&gcm, aad, aadLen);
    if (gr != 0) {
      Serial.printf("      AES-GCM init error -0x%04x\n", -gr);
      mbedtls_gcm_free(&gcm); fwHttp.end();
      return "AES-GCM initialization failed";
    }
  } else {
    ascon_dec_init(&asc, key, nonce, aad, aadLen);
  }
  if (!Update.begin((size_t)firmwareSize, U_FLASH)) {
    Update.printError(Serial);
    mbedtls_gcm_free(&gcm); fwHttp.end();
    return "OTA partition initialization failed";
  }

  mbedtls_sha256_context hash;
  mbedtls_sha256_init(&hash);
  int hr = mbedtls_sha256_starts(&hash, 0);

  static uint8_t input[1024];
  static uint8_t plaintext[1024 + 16];
  uint8_t tag[AEAD_TAG_SIZE], calculatedTag[AEAD_TAG_SIZE];
  uint32_t remaining = firmwareSize, consumed = 0, plainTotal = 0, nextPrint = 65536;
  const char* err = (hr == 0) ? NULL : "SHA-256 init failed";

  while (remaining > 0 && !err) {
    size_t want = remaining > sizeof(input) ? sizeof(input) : remaining;
    int64_t t = nowUs();
    if (!readExact(stream, input, want, fwHttp, 30000)) { err = "Encrypted firmware stream incomplete"; break; }
    T.fwNet += nowUs() - t;

    size_t outLen = 0;
    t = nowUs();
    if (cipher == CIPHER_AES) {
      gr = mbedtls_gcm_update(&gcm, input, want, plaintext, sizeof(plaintext), &outLen);
      if (gr != 0) { Serial.printf("      GCM update error -0x%04x\n", -gr); err = "AES-GCM decrypt update failed"; }
    } else {
      outLen = ascon_dec_update(&asc, input, want, plaintext);
    }
    T.fwCipher += nowUs() - t;
    if (err) break;

    t = nowUs();
    size_t written = outLen ? Update.write(plaintext, outLen) : 0;
    T.fwFlash += nowUs() - t;
    if (written != outLen) { Update.printError(Serial); err = "Flash write failed"; break; }

    t = nowUs();
    hr = mbedtls_sha256_update(&hash, plaintext, outLen);
    T.fwSha += nowUs() - t;
    if (hr != 0) { err = "SHA-256 update failed"; break; }

    remaining -= want; consumed += want; plainTotal += outLen;
    if (consumed >= nextPrint) {
      Serial.printf("      %lu / %lu bytes decrypted+written\n", (unsigned long)consumed, (unsigned long)firmwareSize);
      nextPrint += 65536;
    }
    vTaskDelay(1);
  }

  int64_t tFin = nowUs();
  if (!err && !readExact(stream, tag, sizeof(tag), fwHttp, 30000)) err = "Cannot read authentication tag";
  fwHttp.end();

  if (!err) {
    uint8_t finalBuf[16];
    size_t finalLen = 0;
    if (cipher == CIPHER_AES) {
      gr = mbedtls_gcm_finish(&gcm, finalBuf, sizeof(finalBuf), &finalLen, calculatedTag, sizeof(calculatedTag));
      if (gr != 0) err = "AES-GCM finish failed";
    } else {
      finalLen = ascon_dec_final(&asc, finalBuf, calculatedTag);
    }
    if (!err) {
      if (finalLen > 0) {
        if (Update.write(finalBuf, finalLen) != finalLen ||
            mbedtls_sha256_update(&hash, finalBuf, finalLen) != 0) err = "Final block write/hash failed";
        plainTotal += finalLen;
      }
      if (!err && !ctEqual(calculatedTag, tag, AEAD_TAG_SIZE)) {
        err = (cipher == CIPHER_AES) ? "AES-GCM AUTHENTICATION FAILED - firmware rejected"
                                     : "ASCON AUTHENTICATION FAILED - firmware rejected";
      } else if (!err) {
        Serial.printf("      PASS: %s authentication tag verified\n", cipherName(cipher));
      }
    }
    memset(finalBuf, 0, sizeof(finalBuf));
  }
  mbedtls_gcm_free(&gcm);
  memset(&asc, 0, sizeof(asc));
  memset(input, 0, sizeof(input)); memset(plaintext, 0, sizeof(plaintext));

  uint8_t digest[32];
  if (!err && plainTotal != firmwareSize) err = "Decrypted length does not match manifest";
  if (!err && mbedtls_sha256_finish(&hash, digest) != 0) err = "SHA-256 finalization failed";
  mbedtls_sha256_free(&hash);
  if (!err && !ctEqual(digest, expectedDigest, 32)) err = "PLAINTEXT FIRMWARE SHA-256 MISMATCH - firmware rejected";
  if (err) {
    Update.abort();                       // inactive partition is NOT activated
    T.finalize = nowUs() - tFin;
    return err;
  }
  Serial.println("      PASS: plaintext firmware SHA-256 matches signed manifest");

  if (preferences.putUInt(PENDING_KEY, newVersion) != sizeof(uint32_t)) {
    Update.abort();
    return "Cannot store pending firmware version";
  }
  if (!Update.end()) {                    // validates image + switches boot partition
    Update.printError(Serial);
    preferences.remove(PENDING_KEY);
    return "OTA finalization failed";
  }
  T.finalize = nowUs() - tFin;
  return NULL;
}

void performEncryptedOTA() {
  memset(&T, 0, sizeof(T));
  int64_t t0 = nowUs();
  Serial.println("\n===== ML-KEM + ML-DSA + AEAD (AES-GCM / Ascon) SECURE OTA =====");
  printMemory("start");

  const char* err = NULL;
  uint8_t shared[KEM_SECRET_SIZE] = {0};
  uint8_t key[32] = {0};
  uint8_t manifest[MANIFEST_SIZE];
  uint8_t cipher = 0;
  uint32_t newVersion = 0, firmwareSize = 0;

  if (!versionStoreReady || WiFi.status() != WL_CONNECTED) err = "Device not ready (Wi-Fi / version store)";
  else if (preferences.isKey(PENDING_KEY)) err = "An update is already pending confirmation";
  if (!err) err = performAuthenticatedHandshake(shared);
  if (!err) err = fetchAndVerifyManifest(manifest);     // signature checked BEFORE any field is used
  if (!err) {
    cipher       = manifest[7];
    newVersion   = readUInt32LE(manifest + 8);
    firmwareSize = readUInt32LE(manifest + 12);
    Serial.printf("      Cipher (signed): %u = %s\n", (unsigned)cipher, cipherName(cipher));
    Serial.printf("      Offered version: %lu | accepted version: %lu | plain size: %lu B\n",
                  (unsigned long)newVersion, (unsigned long)acceptedVersion, (unsigned long)firmwareSize);
    if (cipher != CIPHER_AES && cipher != CIPHER_ASCON) {
      err = "UNSUPPORTED CIPHER identifier in signed manifest";
    } else if (newVersion <= acceptedVersion) {
      Serial.println("      ROLLBACK DETECTED!");
      err = "ROLLBACK DETECTED - signed but not newer than accepted version";
    } else if (firmwareSize == 0 || firmwareSize > ESP.getFreeSketchSpace()) {
      err = "Firmware size invalid or exceeds OTA partition";
    }
  }
  if (!err) {
    int64_t t = nowUs();
    size_t keyLen = (cipher == CIPHER_AES) ? 32 : 16;
    bool ok = deriveSessionKey(shared, cipher, key, keyLen);
    T.hkdf = nowUs() - t;
    if (!ok) err = "HKDF key derivation failed";
    else {
      uint8_t fp[32];
      mbedtls_sha256(key, keyLen, fp, 0);
      Serial.print("      Session key SHA-256 fingerprint: ");
      for (int i = 0; i < 32; i++) Serial.printf("%02x", fp[i]);
      Serial.println();
    }
  }
  memset(shared, 0, sizeof(shared));
  if (!err) err = downloadDecryptInstall(key, cipher, manifest, newVersion, firmwareSize);
  memset(key, 0, sizeof(key));
  T.total = nowUs() - t0;

  printMemory("end");
  Serial.printf("[MEM] OTA task stack high-water mark: %u bytes never used\n",
                (unsigned)uxTaskGetStackHighWaterMark(NULL));
  printTiming();

  if (err) {
    Serial.println("#########################################");
    Serial.printf ("OTA RESULT: REJECTED - %s\n", err);
    Serial.println("FIRMWARE UPDATE REJECTED! Current firmware untouched.");
    Serial.println("#########################################");
    return;
  }
  size_t overhead = ((cipher == CIPHER_AES) ? GCM_NONCE_SIZE : ASCON_NONCE_SIZE) + AEAD_TAG_SIZE;
  Serial.println("=========================================");
  Serial.printf ("OTA RESULT: SUCCESS - %s ENCRYPTED + AUTHENTICATED OTA COMPLETE\n", cipherName(cipher));
  Serial.printf ("Plain firmware %lu B, encrypted package %lu B (+%u B overhead)\n",
                 (unsigned long)firmwareSize, (unsigned long)(firmwareSize + overhead), (unsigned)overhead);
  Serial.println("Restarting into the new firmware...");
  Serial.println("=========================================");
  delay(1500);
  ESP.restart();
}

void encryptedOTATask(void*) {
  performEncryptedOTA();
  otaTaskRunning = false;
  vTaskDelete(NULL);
}

void printStatus() {
  const esp_partition_t* run = esp_ota_get_running_partition();
  const esp_partition_t* next = esp_ota_get_next_update_partition(NULL);
  Serial.println("---------------- STATUS ----------------");
  Serial.printf("Running firmware version : %d\n", FIRMWARE_VERSION);
  Serial.printf("Accepted version (NVS)   : %lu\n", (unsigned long)acceptedVersion);
  Serial.printf("Pending version (NVS)    : %s\n", preferences.isKey(PENDING_KEY) ? "yes" : "none");
  Serial.printf("Running partition        : %s @0x%06x\n", run ? run->label : "?", run ? (unsigned)run->address : 0);
  Serial.printf("Next OTA partition       : %s @0x%06x\n", next ? next->label : "?", next ? (unsigned)next->address : 0);
  Serial.printf("Sketch size / OTA space  : %u / %u bytes\n", (unsigned)ESP.getSketchSize(), (unsigned)ESP.getFreeSketchSpace());
  Serial.printf("Chip %s rev %d, %d MHz, flash %u bytes\n", ESP.getChipModel(), ESP.getChipRevision(),
                ESP.getCpuFreqMHz(), (unsigned)ESP.getFlashChipSize());
  Serial.printf("Wi-Fi: %s  IP %s  RSSI %d dBm\n", WiFi.status() == WL_CONNECTED ? "connected" : "DOWN",
                WiFi.localIP().toString().c_str(), WiFi.RSSI());
  Serial.printf("Server: %s\n", serverBase);
  printMemory("now");
  Serial.println("----------------------------------------");
}

// ---------- LED blink pattern: different per firmware version ----------
// v2: slow (1 s on / 1 s off)   v3: fast (150 ms / 150 ms)   v4+: double pulse
static const uint16_t PATTERN_V2[] = {1000, 1000};
static const uint16_t PATTERN_V3[] = {150, 150};
static const uint16_t PATTERN_V4[] = {100, 100, 100, 700};
const uint16_t* ledPattern = PATTERN_V4;
size_t ledSteps = 4;

void ledSetup() {
  pinMode(LED_PIN, OUTPUT);
  pinMode(LED_PIN_EXT, OUTPUT);
  digitalWrite(LED_PIN, HIGH); digitalWrite(LED_PIN_EXT, HIGH);   // 1.5 s solid = LED self-test at boot
  delay(1500);
  if (FIRMWARE_VERSION <= 2)      { ledPattern = PATTERN_V2; ledSteps = 2; }
  else if (FIRMWARE_VERSION == 3) { ledPattern = PATTERN_V3; ledSteps = 2; }
  Serial.printf("LED pattern for firmware v%d: %s\n", FIRMWARE_VERSION,
                FIRMWARE_VERSION <= 2 ? "SLOW blink (1 s on / 1 s off)" :
                FIRMWARE_VERSION == 3 ? "FAST blink (150 ms on / 150 ms off)" : "DOUBLE pulse");
}

void ledUpdate() {              // non-blocking, call from loop()
  static size_t step = 0;
  static unsigned long last = 0;
  if (millis() - last >= ledPattern[step]) {
    step = (step + 1) % ledSteps;
    int lv = (step % 2 == 0) ? HIGH : LOW;
    digitalWrite(LED_PIN, lv);
    digitalWrite(LED_PIN_EXT, lv);
    last = millis();
  }
}

void setup() {
  Serial.begin(115200);
  delay(1500);
  Serial.println("\n===== SECURE PQ OTA RECEIVER =====");
  Serial.printf("Receiver firmware version: %d\n", FIRMWARE_VERSION);
  ledSetup();

  bool storeOk = initializeVersionStorage();

  WiFi.mode(WIFI_STA);
  WiFi.setSleep(false);
  WiFi.begin(WIFI_SSID, WIFI_PASSWORD);
  Serial.print("Connecting to Wi-Fi");
  unsigned long start = millis();
  while (WiFi.status() != WL_CONNECTED) {
    delay(500);
    Serial.print(".");
    if (millis() - start > 30000) { Serial.println("\nWi-Fi timeout; restarting"); ESP.restart(); }
  }
  Serial.println("\nWi-Fi connected");
  Serial.print("ESP32 IP: "); Serial.println(WiFi.localIP());

  if (!storeOk) { Serial.println("Version storage check failed; OTA disabled. (H for help)"); return; }
  if (!confirmPendingVersion()) { Serial.println("Pending firmware confirmation failed; OTA disabled."); return; }
  versionStoreReady = true;
  Serial.printf("Accepted version: %lu\n", (unsigned long)acceptedVersion);
  Serial.println("Type U + Enter to begin encrypted OTA, H for help.");
}

void loop() {
  ledUpdate();
  if (Serial.available()) {
    char c = Serial.read();
    if (c == 'U' || c == 'u') {
      if (!versionStoreReady) Serial.println("OTA disabled (version store not ready).");
      else if (otaTaskRunning) Serial.println("OTA already running.");
      else {
        otaTaskRunning = true;
        // ML-DSA / ML-KEM need a large stack; pinned to core 1 so the core-0 watchdog is not starved.
        if (xTaskCreatePinnedToCore(encryptedOTATask, "SecureOTA", 65536, NULL, 1, NULL, 1) != pdPASS) {
          otaTaskRunning = false;
          Serial.println("Could not create OTA task");
        }
      }
    } else if (c == 'S' || c == 's') {
      printStatus();
    } else if (c == 'H' || c == 'h' || c == '?') {
      Serial.println("U=start OTA  S=status  D=dev reset version store  H=help");
    } else if (c == 'D' || c == 'd') {
#if ALLOW_DEV_RESET
      preferences.putUInt(ACCEPTED_KEY, FIRMWARE_VERSION);
      preferences.remove(PENDING_KEY);
      Serial.printf("DEV RESET: accepted version set to %d. Restarting...\n", FIRMWARE_VERSION);
      delay(500);
      ESP.restart();
#else
      Serial.println("Dev reset disabled in this build.");
#endif
    }
  }
  delay(10);
}
