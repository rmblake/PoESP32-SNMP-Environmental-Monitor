#include "Encryption.h"
#include <string.h>

// ---- ChaCha20 (IETF variant: 256-bit key, 96-bit nonce) ----

static uint32_t rotl32(uint32_t x, int n) {
  return (x << n) | (x >> (32 - n));
}

#define QR(a, b, c, d)                             \
  do {                                             \
    (a) += (b); (d) ^= (a); (d) = rotl32((d), 16); \
    (c) += (d); (b) ^= (c); (b) = rotl32((b), 12); \
    (a) += (b); (d) ^= (a); (d) = rotl32((d), 8);  \
    (c) += (d); (b) ^= (c); (b) = rotl32((b), 7);  \
  } while (0)

static void chacha20Block(const uint8_t key[32], uint32_t counter,
                          const uint8_t nonce[12], uint8_t out[64]) {
  uint32_t x[16], orig[16];

  x[0] = 0x61707865;  // "expa"
  x[1] = 0x3320646e;  // "nd 3"
  x[2] = 0x79622d32;  // "2-by"
  x[3] = 0x6b206574;  // "te k"

  for (int i = 0; i < 8; i++) {
    x[4 + i] = (uint32_t)key[4 * i] |
               ((uint32_t)key[4 * i + 1] << 8) |
               ((uint32_t)key[4 * i + 2] << 16) |
               ((uint32_t)key[4 * i + 3] << 24);
  }
  x[12] = counter;
  x[13] = (uint32_t)nonce[0] | ((uint32_t)nonce[1] << 8) |
          ((uint32_t)nonce[2] << 16) | ((uint32_t)nonce[3] << 24);
  x[14] = (uint32_t)nonce[4] | ((uint32_t)nonce[5] << 8) |
          ((uint32_t)nonce[6] << 16) | ((uint32_t)nonce[7] << 24);
  x[15] = (uint32_t)nonce[8] | ((uint32_t)nonce[9] << 8) |
          ((uint32_t)nonce[10] << 16) | ((uint32_t)nonce[11] << 24);

  memcpy(orig, x, sizeof(x));

  for (int r = 0; r < 10; r++) {
    QR(x[0], x[4], x[8],  x[12]);
    QR(x[1], x[5], x[9],  x[13]);
    QR(x[2], x[6], x[10], x[14]);
    QR(x[3], x[7], x[11], x[15]);

    QR(x[0], x[5], x[10], x[15]);
    QR(x[1], x[6], x[11], x[12]);
    QR(x[2], x[7], x[8],  x[13]);
    QR(x[3], x[4], x[9],  x[14]);
  }

  for (int i = 0; i < 16; i++) {
    uint32_t v = x[i] + orig[i];
    out[4 * i]     = (uint8_t)(v & 0xFF);
    out[4 * i + 1] = (uint8_t)((v >> 8) & 0xFF);
    out[4 * i + 2] = (uint8_t)((v >> 16) & 0xFF);
    out[4 * i + 3] = (uint8_t)((v >> 24) & 0xFF);
  }
}

// Expand the shared key string to a 32-byte ChaCha20 key. Any bytes needed beyond
// the end of the string are filled by walking backwards through it (mirroring),
// rather than zero-padding, so a >=16-char key yields 32 non-trivial key bytes.
static void makeKey32(const char* key, uint8_t out[32]) {
  size_t n = strlen(key);
  size_t i = 0;
  for (; i < n && i < 32; i++) {
    out[i] = (uint8_t)key[i];                 // forward
  }
  for (; i < 32; i++) {
    out[i] = (uint8_t)key[n - 1 - (i - n)];   // walk backwards
  }
}

// Fixed nonce shared by all PoESP32 devices
static const uint8_t fixedNonce[12] = {0};

static uint8_t hexNibble(char c) {
  if (c >= '0' && c <= '9') return (uint8_t)(c - '0');
  if (c >= 'a' && c <= 'f') return (uint8_t)(c - 'a' + 10);
  if (c >= 'A' && c <= 'F') return (uint8_t)(c - 'A' + 10);
  return 0;
}

void encryptCommunity(const char* key, const char* plain, size_t len,
                      char* hexOut, size_t hexOutSize) {
  static const char hex[] = "0123456789abcdef";

  uint8_t key32[32];
  makeKey32(key, key32);
  uint8_t keystream[64];
  chacha20Block(key32, 0, fixedNonce, keystream);

  if (hexOutSize < 2 * len + 1) return;
  for (size_t i = 0; i < len; i++) {
    uint8_t c = (uint8_t)plain[i] ^ keystream[i];
    hexOut[2 * i]     = hex[c >> 4];
    hexOut[2 * i + 1] = hex[c & 0x0F];
  }
  hexOut[2 * len] = '\0';
}

uint8_t decryptCommunity(const char* key, const char* hexIn, size_t hexLen,
                         char* out, uint8_t maxLen) {
  uint8_t key32[32];
  makeKey32(key, key32);
  uint8_t keystream[64];
  chacha20Block(key32, 0, fixedNonce, keystream);

  size_t n = hexLen / 2;
  if (n > maxLen) n = maxLen;
  for (size_t i = 0; i < n; i++) {
    uint8_t c = (uint8_t)((hexNibble(hexIn[2 * i]) << 4) | hexNibble(hexIn[2 * i + 1]));
    out[i] = (char)(c ^ keystream[i]);
  }
  out[n] = '\0';
  return (uint8_t)n;
}

// ---- SNMPv3 user provisioning ----

static uint32_t crc32b(const uint8_t* d, size_t n) {
  uint32_t c = 0xFFFFFFFF;
  for (size_t i = 0; i < n; i++) {
    c ^= d[i];
    for (int b = 0; b < 8; b++) c = (c & 1) ? (c >> 1) ^ 0xEDB88320u : (c >> 1);
  }
  return ~c;
}

// XOR data with a ChaCha20 keystream. The nonce's first four bytes ("v3u1")
// keep this keystream disjoint from the community's all-zero nonce.
static void v3Xor(const char* key, const uint8_t nonce8[8], uint8_t* data, size_t len) {
  uint8_t key32[32], nonce[12] = {'v', '3', 'u', '1'}, ks[64];
  makeKey32(key, key32);
  memcpy(nonce + 4, nonce8, 8);
  for (size_t off = 0, blk = 0; off < len; off += 64, blk++) {
    chacha20Block(key32, (uint32_t)blk, nonce, ks);
    for (size_t i = 0; i < 64 && off + i < len; i++) data[off + i] ^= ks[i];
  }
  memset(key32, 0, sizeof(key32));
  memset(ks, 0, sizeof(ks));
}

bool encryptV3User(const char* key, const V3UserSecret& in, const uint8_t nonce8[8],
                   char* hexOut, size_t hexOutSize) {
  static const char hex[] = "0123456789abcdef";
  size_t ul = strlen(in.name), al = strlen(in.authPass), pl = strlen(in.privPass);
  if (ul == 0 || ul > V3SECRET_USER_MAX || al > V3SECRET_PASS_MAX || pl > V3SECRET_PASS_MAX) return false;

  uint8_t buf[8 + 4 + 2 + V3SECRET_USER_MAX + 2 * V3SECRET_PASS_MAX + 4];
  size_t n = 0;
  memcpy(buf, nonce8, 8); n = 8;
  size_t start = n;
  buf[n++] = 1;                       // record version
  buf[n++] = in.auth;
  buf[n++] = in.priv;
  buf[n++] = (uint8_t)ul; memcpy(buf + n, in.name, ul); n += ul;
  buf[n++] = (uint8_t)al; memcpy(buf + n, in.authPass, al); n += al;
  buf[n++] = (uint8_t)pl; memcpy(buf + n, in.privPass, pl); n += pl;
  uint32_t crc = crc32b(buf + start, n - start);
  buf[n++] = crc >> 24; buf[n++] = crc >> 16; buf[n++] = crc >> 8; buf[n++] = crc;
  v3Xor(key, nonce8, buf + start, n - start);

  if (hexOutSize < 2 * n + 1) return false;
  for (size_t i = 0; i < n; i++) {
    hexOut[2 * i] = hex[buf[i] >> 4];
    hexOut[2 * i + 1] = hex[buf[i] & 0x0F];
  }
  hexOut[2 * n] = '\0';
  memset(buf, 0, sizeof(buf));
  return true;
}

static bool isHex(char c) {
  return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

bool decryptV3User(const char* key, const char* hexIn, size_t hexLen, V3UserSecret& out) {
  uint8_t buf[8 + 4 + 2 + V3SECRET_USER_MAX + 2 * V3SECRET_PASS_MAX + 4];
  if (hexLen % 2 || hexLen / 2 > sizeof(buf) || hexLen / 2 < 8 + 4 + 2 + 4 + 1) return false;
  size_t n = hexLen / 2;
  for (size_t i = 0; i < n; i++) {
    if (!isHex(hexIn[2 * i]) || !isHex(hexIn[2 * i + 1])) return false;
    buf[i] = (uint8_t)((hexNibble(hexIn[2 * i]) << 4) | hexNibble(hexIn[2 * i + 1]));
  }
  uint8_t* p = buf + 8;
  size_t m = n - 8;
  v3Xor(key, buf, p, m);

  bool ok = false;
  uint32_t crc = ((uint32_t)p[m - 4] << 24) | ((uint32_t)p[m - 3] << 16) |
                 ((uint32_t)p[m - 2] << 8) | (uint32_t)p[m - 1];
  if (crc32b(p, m - 4) == crc && p[0] == 1) {
    size_t i = 3, lim = m - 4;
    memset(&out, 0, sizeof(out));
    out.auth = p[1];
    out.priv = p[2];
    char* dst[3] = { out.name, out.authPass, out.privPass };
    size_t max[3] = { V3SECRET_USER_MAX, V3SECRET_PASS_MAX, V3SECRET_PASS_MAX };
    ok = true;
    for (int f = 0; f < 3 && ok; f++) {
      if (i >= lim) { ok = false; break; }
      size_t l = p[i++];
      if (l > max[f] || l > lim - i) { ok = false; break; }
      memcpy(dst[f], p + i, l);
      dst[f][l] = '\0';
      i += l;
    }
    ok = ok && (i == lim) && out.name[0] != '\0';
  }
  memset(buf, 0, sizeof(buf));
  if (!ok) memset(&out, 0, sizeof(out));
  return ok;
}
