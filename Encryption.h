/*
 *    FILE: Encryption.h
 * PURPOSE: ChaCha20-based protection of the SNMP read community and SNMPv3
 *          user credentials so they are not broadcast in cleartext on the LAN.
 *
 *  A fixed nonce and counter are used so every PoESP32 device derives the
 *  same DHCP value. This design prevents simple community string discovery.
 */

#ifndef ENCRYPTION_H
#define ENCRYPTION_H

#include <stdint.h>
#include <stddef.h>

// Encrypt a community string to lowercase hex.
//   key              shared secret (pass COMMUNITY_KEY)
//   plain, len       cleartext community
//   hexOut, hexOutSize  output buffer (needs >= 2*len + 1 bytes)
void encryptCommunity(const char* key, const char* plain, size_t len,
                      char* hexOut, size_t hexOutSize);

// Decrypt hex back to the community.
//   key              shared secret
//   hexIn, hexLen    hex ciphertext
//   out, maxLen      cleartext output (NUL-terminated), capped at maxLen
// Returns the decrypted length.
uint8_t decryptCommunity(const char* key, const char* hexIn, size_t hexLen,
                         char* out, uint8_t maxLen);

// ---- SNMPv3 user provisioning (DHCP option 232) ----
//
// The plaintext record is packed, a CRC32 is appended, and the whole thing is
// encrypted with ChaCha20 under COMMUNITY_KEY using a random 64-bit nonce that
// is sent in front of the ciphertext. Every encryption therefore produces a
// different value (no keystream reuse), yet any device with the same key can
// decrypt it, so one value still works fleet-wide.
//
// Hex layout: nonce(8) || ChaCha20( ver(1) auth(1) priv(1) ulen(1) user
//                                   alen(1) authPass plen(1) privPass crc32(4) )

#define V3SECRET_USER_MAX 32
#define V3SECRET_PASS_MAX 32
// 8 nonce + 4 header + 2 length bytes + 96 strings + 4 CRC = 114 bytes -> 228 hex
#define V3SECRET_HEX_MAX  (2 * (8 + 4 + 2 + V3SECRET_USER_MAX + 2 * V3SECRET_PASS_MAX + 4))

struct V3UserSecret {
  uint8_t auth;                              // SnmpAuthProto value
  uint8_t priv;                              // SnmpPrivProto value
  char name[V3SECRET_USER_MAX + 1];
  char authPass[V3SECRET_PASS_MAX + 1];
  char privPass[V3SECRET_PASS_MAX + 1];
};

// Encrypt to lowercase hex. hexOut needs V3SECRET_HEX_MAX + 1 bytes.
// nonce8 must be random (e.g. esp_random()). Returns false if a field is too long.
bool encryptV3User(const char* key, const V3UserSecret& in, const uint8_t nonce8[8],
                   char* hexOut, size_t hexOutSize);

// Decrypt and verify. Returns false on bad hex, bad length, bad CRC (usually a
// COMMUNITY_KEY mismatch) or an unknown record version.
bool decryptV3User(const char* key, const char* hexIn, size_t hexLen, V3UserSecret& out);

#endif // ENCRYPTION_H
