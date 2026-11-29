/*
 *    FILE: SNMPAgent.h
 * PURPOSE: Small, allocation-free SNMP agent for the PoESP32 environmental
 *          monitor. Supports SNMPv1, SNMPv2c and SNMPv3 (User-based Security
 *          Model, RFC 3414) with:
 *            - authentication: HMAC-MD5-96, HMAC-SHA-96 (RFC 3414) and
 *              HMAC-SHA-2 (SHA-224/256/384/512, RFC 7860)
 *            - privacy: AES-128-CFB (RFC 3826)
 *          and the GetRequest, GetNextRequest and GetBulkRequest PDUs over a
 *          small, fixed, read-only MIB.
 *
 *  The agent is transport-agnostic: hand it a received UDP payload and it
 *  writes the reply (if any) into a caller-supplied buffer. Cryptography uses
 *  mbedtls, which ships with the ESP32 Arduino core (and is hardware-
 *  accelerated there).
 *
 *  Thread safety: none. The sketch serialises handle() against the
 *  configuration setters with a mutex.
 */

#ifndef SNMPAGENT_H
#define SNMPAGENT_H

#include <stdint.h>
#include <stddef.h>

// ---- SNMPv3 protocol selections ----
enum SnmpAuthProto : uint8_t {
  SNMP_AUTH_NONE   = 0,
  SNMP_AUTH_MD5    = 1,   // usmHMACMD5AuthProtocol      (legacy)
  SNMP_AUTH_SHA1   = 2,   // usmHMACSHAAuthProtocol      (legacy, widely supported)
  SNMP_AUTH_SHA224 = 3,   // usmHMAC128SHA224AuthProtocol
  SNMP_AUTH_SHA256 = 4,   // usmHMAC192SHA256AuthProtocol (recommended)
  SNMP_AUTH_SHA384 = 5,   // usmHMAC256SHA384AuthProtocol
  SNMP_AUTH_SHA512 = 6    // usmHMAC384SHA512AuthProtocol
};

enum SnmpPrivProto : uint8_t {
  SNMP_PRIV_NONE   = 0,
  SNMP_PRIV_AES128 = 1    // usmAesCfb128Protocol (RFC 3826)
};

// Values match the auth/priv bits of msgFlags.
enum SnmpSecLevel : uint8_t {
  SNMP_SEC_NOAUTH_NOPRIV = 0,
  SNMP_SEC_AUTH_NOPRIV   = 1,
  SNMP_SEC_AUTH_PRIV     = 3
};

#define SNMP_V3_MAX_USERS      4
#define SNMP_V3_USER_MAX_LEN   32   // RFC 3414 allows up to 32 octets
#define SNMP_V3_PASS_MIN_LEN   8    // RFC 3414 minimum password length
#define SNMP_V3_PASS_MAX_LEN   64
#define SNMP_ENGINE_ID_MAX_LEN 32
#define SNMP_COMMUNITY_MAX_LEN 31

// A user as configured (cleartext passwords). Passwords are only used to
// derive localized keys and are never retained by the agent.
struct SnmpV3UserConfig {
  const char*   name;
  SnmpAuthProto auth;
  const char*   authPass;
  SnmpPrivProto priv;
  const char*   privPass;   // ignored when priv == SNMP_PRIV_NONE
};

// A user with localized keys (RFC 3414 A.2), ready for the agent.
struct SnmpV3UserKeys {
  char          name[SNMP_V3_USER_MAX_LEN + 1];
  uint8_t       nameLen;
  SnmpAuthProto auth;
  SnmpPrivProto priv;
  uint8_t       authKey[64];   // localized auth key (hash output length)
  uint8_t       authKeyLen;
  uint8_t       privKey[16];   // localized priv key, truncated for AES-128
};

// ---- MIB served by the agent (sorted in OID order by the agent itself) ----
enum SnmpMibId : uint8_t {
  MIB_SYSDESCR = 0,  // 1.3.6.1.2.1.1.1.0           sysDescr (OCTET STRING)
  MIB_SYSOBJECTID,   // 1.3.6.1.2.1.1.2.0           sysObjectID (OBJECT IDENTIFIER)
  MIB_UPTIME,        // 1.3.6.1.2.1.1.3.0           sysUpTime (TimeTicks)
  MIB_SYSNAME,       // 1.3.6.1.2.1.1.5.0           sysName (OCTET STRING)
  MIB_HOSTNAME,      // 1.3.6.1.4.1.119.2.1.3.0     hostname (OCTET STRING)
  MIB_TEMP_C,        // 1.3.6.1.4.1.119.5.1.2.1.5.1 temperature, 0.1 °C (INTEGER)
  MIB_TEMP_F,        // 1.3.6.1.4.1.119.5.1.2.1.5.2 temperature, °F (INTEGER)
  MIB_HUMIDITY,      // 1.3.6.1.4.1.119.5.1.2.1.6.1 relative humidity, % (INTEGER)
  MIB_COUNT
};

// BER types used for values
#define SNMP_TYPE_INTEGER   0x02
#define SNMP_TYPE_OCTETS    0x04
#define SNMP_TYPE_OID       0x06
#define SNMP_TYPE_COUNTER32 0x41
#define SNMP_TYPE_TIMETICKS 0x43

struct SnmpValue {
  uint8_t        type   = SNMP_TYPE_INTEGER;
  int64_t        num    = 0;        // INTEGER / Counter32 / TimeTicks
  const uint8_t* str    = nullptr;  // OCTET STRING (must stay valid during handle())
  uint8_t        strLen = 0;
  const uint32_t* oid   = nullptr;  // OBJECT IDENTIFIER sub-ids (must stay valid during handle())
  uint8_t        oidLen = 0;
};

// Fill `out` for the given MIB object. Return false to flag the value as
// unreliable (e.g. sensor fault): the value is still returned, with
// error-status genErr, matching the original firmware's behaviour.
typedef bool (*SnmpGetter)(uint8_t mibId, SnmpValue& out);

// Counters reported in SNMPv3 Report PDUs (usmStats*, RFC 3414 s5).
struct SnmpUsmStats {
  uint32_t unsupportedSecLevels = 0;
  uint32_t notInTimeWindows     = 0;
  uint32_t unknownUserNames     = 0;
  uint32_t unknownEngineIDs     = 0;
  uint32_t wrongDigests         = 0;
  uint32_t decryptionErrors     = 0;
};

class SNMPAgent {
public:
  SNMPAgent();

  void setGetter(SnmpGetter g) { _getter = g; }
  void enableVersions(bool v1v2c, bool v3) { _v1v2c = v1v2c; _v3 = v3; }
  void setCommunity(const char* community, size_t len);

  // Engine identity. engineBoots must be incremented and persisted on every
  // restart (the sketch keeps it in NVS).
  void setEngine(const uint8_t* engineID, size_t len, uint32_t engineBoots);
  const uint8_t* engineID() const { return _engineID; }
  size_t engineIDLen() const { return _engineIDLen; }
  uint32_t engineBoots() const { return _engineBoots; }

  void setMinSecurityLevel(SnmpSecLevel l) { _minLevel = l; }
  void setSaltSeed(uint64_t seed) { _salt = seed; }

  // Derive localized keys for `count` users against `engineID`. This is slow
  // (two 1 MB hash passes per user), so run it outside any lock and then hand
  // the result to installUsers(). Returns false (and an explanation in err)
  // if a user is invalid or a protocol isn't available in this mbedtls build.
  static bool localizeUsers(const SnmpV3UserConfig* users, uint8_t count,
                            const uint8_t* engineID, size_t engineIDLen,
                            SnmpV3UserKeys* out, const char** err);
  void installUsers(const SnmpV3UserKeys* keys, uint8_t count);
  uint8_t userCount() const { return _userCount; }

  // Process one received datagram. Returns the number of bytes written to
  // `out` (0 = send nothing). `engineTime` is seconds since this boot.
  // `serviced` is set true only when an authorised request got a normal
  // Response (not a Report), i.e. a monitoring system is really reaching us.
  size_t handle(const uint8_t* in, size_t inLen, uint8_t* out, size_t outMax,
                uint32_t engineTime, bool& serviced);

  const SnmpUsmStats& usmStats() const { return _stats; }

  // Helpers exposed for the sketch / tests
  static const char* authName(SnmpAuthProto p);
  static const char* privName(SnmpPrivProto p);

private:
  SnmpGetter     _getter;
  bool           _v1v2c, _v3;
  char           _community[SNMP_COMMUNITY_MAX_LEN + 1];
  uint8_t        _communityLen;
  uint8_t        _engineID[SNMP_ENGINE_ID_MAX_LEN];
  uint8_t        _engineIDLen;
  uint32_t       _engineBoots;
  SnmpSecLevel   _minLevel;
  uint64_t       _salt;
  SnmpV3UserKeys _users[SNMP_V3_MAX_USERS];
  uint8_t        _userCount;
  SnmpUsmStats   _stats;

  size_t _handleCommunity(const uint8_t* in, size_t inLen, int version,
                          size_t pos, size_t end, uint8_t* out, size_t outMax,
                          bool& serviced);
  size_t _handleV3(const uint8_t* in, size_t inLen, size_t pos, size_t end,
                   uint8_t* out, size_t outMax, uint32_t engineTime,
                   bool& serviced);
};

#endif // SNMPAGENT_H
