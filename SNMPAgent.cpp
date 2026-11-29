/*
 *    FILE: SNMPAgent.cpp
 * PURPOSE: SNMPv1/v2c/v3 (USM) agent. See SNMPAgent.h.
 *
 *  References: RFC 3412 (message processing), RFC 3414 (USM), RFC 3416
 *  (PDUs), RFC 3826 (AES), RFC 7860 (HMAC-SHA-2).
 */

#include "SNMPAgent.h"
#include <string.h>
#include <mbedtls/md.h>
#include <mbedtls/aes.h>

// ---------------------------------------------------------------------------
// Limits
// ---------------------------------------------------------------------------
#define MAX_OID_LEN      40   // sub-identifiers per OID we will parse
#define MAX_REQ_VB       16   // varbinds per request
#define MAX_RESULTS      32   // varbinds per response (GetBulk)
#define MAX_MSG          1472 // largest datagram we build (fits one Ethernet frame)
#define TIME_WINDOW      150  // RFC 3414 s3.2 step 7

// PDU tags
#define PDU_GET      0xA0
#define PDU_GETNEXT  0xA1
#define PDU_RESPONSE 0xA2
#define PDU_GETBULK  0xA5
#define PDU_REPORT   0xA8

// Varbind exception tags (RFC 3416)
#define EXC_NOSUCHOBJECT  0x80
#define EXC_ENDOFMIBVIEW  0x82
#define EXC_NULL          0x05

// Error-status values
#define ERR_TOOBIG     1
#define ERR_NOSUCHNAME 2
#define ERR_GENERR     5

// msgFlags bits
#define FLAG_AUTH       0x01
#define FLAG_PRIV       0x02
#define FLAG_REPORTABLE 0x04

// ---------------------------------------------------------------------------
// MIB table (kept in lexicographic OID order for GetNext/GetBulk)
// ---------------------------------------------------------------------------
static const uint32_t OID_SYSDESCR[] = {1,3,6,1,2,1,1,1,0};
static const uint32_t OID_SYSOBJID[] = {1,3,6,1,2,1,1,2,0};
static const uint32_t OID_UPTIME[]   = {1,3,6,1,2,1,1,3,0};
static const uint32_t OID_SYSNAME[]  = {1,3,6,1,2,1,1,5,0};
static const uint32_t OID_HOSTNAME[] = {1,3,6,1,4,1,119,2,1,3,0};
static const uint32_t OID_TEMPC[]    = {1,3,6,1,4,1,119,5,1,2,1,5,1};
static const uint32_t OID_TEMPF[]    = {1,3,6,1,4,1,119,5,1,2,1,5,2};
static const uint32_t OID_HUMIDITY[] = {1,3,6,1,4,1,119,5,1,2,1,6,1};

struct MibEntry { const uint32_t* oid; uint8_t len; uint8_t id; };
#define MIBE(a, id) { a, (uint8_t)(sizeof(a) / sizeof(a[0])), id }
static const MibEntry MIB[] = {
  MIBE(OID_SYSDESCR, MIB_SYSDESCR),
  MIBE(OID_SYSOBJID, MIB_SYSOBJECTID),
  MIBE(OID_UPTIME,   MIB_UPTIME),
  MIBE(OID_SYSNAME,  MIB_SYSNAME),
  MIBE(OID_HOSTNAME, MIB_HOSTNAME),
  MIBE(OID_TEMPC,    MIB_TEMP_C),
  MIBE(OID_TEMPF,    MIB_TEMP_F),
  MIBE(OID_HUMIDITY, MIB_HUMIDITY),
};
static const int MIB_N = sizeof(MIB) / sizeof(MIB[0]);

// usmStats objects (1.3.6.1.6.3.15.1.1.X.0)
enum { USM_UNSUP_SECLEVEL = 1, USM_NOT_IN_TIME = 2, USM_UNKNOWN_USER = 3,
       USM_UNKNOWN_ENGINE = 4, USM_WRONG_DIGEST = 5, USM_DECRYPT_ERR = 6 };

// ---------------------------------------------------------------------------
// BER reader (forward)
// ---------------------------------------------------------------------------
struct BerReader {
  const uint8_t* b;
  size_t pos, end;

  BerReader(const uint8_t* buf, size_t p, size_t e) : b(buf), pos(p), end(e) {}

  bool tl(uint8_t& tag, size_t& len) {
    if (end - pos < 2 || pos >= end) return false;
    tag = b[pos++];
    uint8_t l = b[pos++];
    if (l < 0x80) {
      len = l;
    } else {
      uint8_t n = l & 0x7F;
      if (n == 0 || n > 2 || end - pos < n) return false;
      len = 0;
      while (n--) len = (len << 8) | b[pos++];
    }
    return len <= end - pos;
  }

  bool expect(uint8_t want, size_t& len) {
    uint8_t t;
    return tl(t, len) && t == want;
  }

  // Enter a constructed type: returns a reader over its contents and skips it here.
  bool enter(uint8_t want, BerReader& inner) {
    size_t len;
    if (!expect(want, len)) return false;
    inner = BerReader(b, pos, pos + len);
    pos += len;
    return true;
  }

  bool integer(int64_t& v) {
    size_t len;
    if (!expect(0x02, len) || len == 0 || len > 5) return false;
    uint64_t u = (b[pos] & 0x80) ? ~(uint64_t)0 : 0;
    for (size_t i = 0; i < len; i++) u = (u << 8) | b[pos++];
    v = (int64_t)u;
    return true;
  }

  bool octets(const uint8_t*& p, size_t& len, uint8_t tag = 0x04) {
    if (!expect(tag, len)) return false;
    p = b + pos;
    pos += len;
    return true;
  }

  bool oid(uint32_t* out, uint8_t& outLen) {
    size_t len;
    if (!expect(0x06, len) || len == 0) return false;
    size_t stop = pos + len;
    uint8_t n = 0;
    bool first = true;
    while (pos < stop) {
      uint32_t v = 0;
      uint8_t c;
      int guard = 0;
      do {
        if (pos >= stop || ++guard > 5) return false;
        c = b[pos++];
        v = (v << 7) | (c & 0x7F);
      } while (c & 0x80);
      if (first) {
        if (n + 2 > MAX_OID_LEN) return false;
        uint32_t x = v < 80 ? v / 40 : 2;
        out[n++] = x;
        out[n++] = v - 40 * x;
        first = false;
      } else {
        if (n + 1 > MAX_OID_LEN) return false;
        out[n++] = v;
      }
    }
    outLen = n;
    return true;
  }

  bool skip() {
    uint8_t t;
    size_t len;
    if (!tl(t, len)) return false;
    pos += len;
    return true;
  }
};

// ---------------------------------------------------------------------------
// BER writer (backwards: content first, then its length and tag)
// ---------------------------------------------------------------------------
struct BerWriter {
  uint8_t* b;
  size_t cap, pos;
  bool ok;

  BerWriter(uint8_t* buf, size_t c) : b(buf), cap(c), pos(c), ok(true) {}

  size_t mark() const { return pos; }
  void reset(size_t m) { pos = m; ok = true; }
  uint8_t* data() { return b + pos; }
  size_t size() const { return cap - pos; }

  void byte(uint8_t v) {
    if (pos == 0) { ok = false; return; }
    b[--pos] = v;
  }
  void raw(const uint8_t* d, size_t n) {
    if (n > pos) { ok = false; pos = 0; return; }
    pos -= n;
    if (d) memcpy(b + pos, d, n); else memset(b + pos, 0, n);
  }
  void length(size_t n) {
    if (n < 0x80) { byte((uint8_t)n); }
    else if (n < 0x100) { byte((uint8_t)n); byte(0x81); }
    else { byte((uint8_t)n); byte((uint8_t)(n >> 8)); byte(0x82); }
  }
  void wrap(uint8_t tag, size_t endMark) {
    length(endMark - pos);
    byte(tag);
  }
  void integer(int64_t v, uint8_t tag = 0x02) {
    size_t m = pos;
    for (;;) {
      byte((uint8_t)(v & 0xFF));
      bool last = (v >= -128 && v <= 127);
      v >>= 8;
      if (last) break;
    }
    wrap(tag, m);
  }
  void octets(const uint8_t* d, size_t n, uint8_t tag = 0x04) {
    size_t m = pos;
    raw(d, n);
    wrap(tag, m);
  }
  void null(uint8_t tag = 0x05) { byte(0); byte(tag); }
  void oid(const uint32_t* s, uint8_t n) {
    size_t m = pos;
    if (n < 2) { byte(0); wrap(0x06, m); return; }
    for (int i = n - 1; i >= 1; i--) {
      uint32_t v = (i == 1) ? s[0] * 40 + s[1] : s[i];
      byte(v & 0x7F);
      v >>= 7;
      while (v) { byte(0x80 | (v & 0x7F)); v >>= 7; }
      if (i == 1) break;
    }
    wrap(0x06, m);
  }
};

// ---------------------------------------------------------------------------
// Crypto helpers (mbedtls)
// ---------------------------------------------------------------------------
static const mbedtls_md_info_t* mdInfo(SnmpAuthProto p) {
  switch (p) {
    case SNMP_AUTH_MD5:    return mbedtls_md_info_from_type(MBEDTLS_MD_MD5);
    case SNMP_AUTH_SHA1:   return mbedtls_md_info_from_type(MBEDTLS_MD_SHA1);
    case SNMP_AUTH_SHA224: return mbedtls_md_info_from_type(MBEDTLS_MD_SHA224);
    case SNMP_AUTH_SHA256: return mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    case SNMP_AUTH_SHA384: return mbedtls_md_info_from_type(MBEDTLS_MD_SHA384);
    case SNMP_AUTH_SHA512: return mbedtls_md_info_from_type(MBEDTLS_MD_SHA512);
    default:               return nullptr;
  }
}

// Truncated MAC length carried in msgAuthenticationParameters.
static uint8_t macLen(SnmpAuthProto p) {
  switch (p) {
    case SNMP_AUTH_MD5:
    case SNMP_AUTH_SHA1:   return 12;
    case SNMP_AUTH_SHA224: return 16;
    case SNMP_AUTH_SHA256: return 24;
    case SNMP_AUTH_SHA384: return 32;
    case SNMP_AUTH_SHA512: return 48;
    default:               return 0;
  }
}

// RFC 3414 A.2: password -> Ku (1 MB expansion) -> localized key Kul.
static bool localizeKey(const mbedtls_md_info_t* md, const char* pass, size_t passLen,
                        const uint8_t* engineID, size_t engineIDLen,
                        uint8_t* out, uint8_t& outLen) {
  uint8_t ku[64];
  uint8_t chunk[64];
  mbedtls_md_context_t ctx;
  mbedtls_md_init(&ctx);
  bool ok = mbedtls_md_setup(&ctx, md, 0) == 0 && mbedtls_md_starts(&ctx) == 0;
  size_t idx = 0;
  for (uint32_t count = 0; ok && count < 1048576; count += 64) {
    for (int i = 0; i < 64; i++) chunk[i] = (uint8_t)pass[idx++ % passLen];
    ok = mbedtls_md_update(&ctx, chunk, 64) == 0;
  }
  ok = ok && mbedtls_md_finish(&ctx, ku) == 0;
  uint8_t hl = mbedtls_md_get_size(md);
  ok = ok && mbedtls_md_starts(&ctx) == 0
          && mbedtls_md_update(&ctx, ku, hl) == 0
          && mbedtls_md_update(&ctx, engineID, engineIDLen) == 0
          && mbedtls_md_update(&ctx, ku, hl) == 0
          && mbedtls_md_finish(&ctx, out) == 0;
  mbedtls_md_free(&ctx);
  memset(ku, 0, sizeof(ku));
  outLen = hl;
  return ok;
}

// AES-128 in CFB128 mode, built on the ECB primitive (always present in
// mbedtls, unlike the optional CFB mode). Works in place.
static bool aesCfb128(const uint8_t key[16], const uint8_t iv[16],
                      const uint8_t* in, uint8_t* out, size_t n, bool decrypt) {
  mbedtls_aes_context aes;
  mbedtls_aes_init(&aes);
  if (mbedtls_aes_setkey_enc(&aes, key, 128) != 0) { mbedtls_aes_free(&aes); return false; }
  uint8_t fb[16], ks[16];
  memcpy(fb, iv, 16);
  for (size_t off = 0; off < n; off += 16) {
    if (mbedtls_aes_crypt_ecb(&aes, MBEDTLS_AES_ENCRYPT, fb, ks) != 0) {
      mbedtls_aes_free(&aes);
      return false;
    }
    size_t m = (n - off < 16) ? n - off : 16;
    for (size_t i = 0; i < m; i++) {
      uint8_t c = in[off + i];
      uint8_t p = c ^ ks[i];
      out[off + i] = p;
      fb[i] = decrypt ? c : p;
    }
  }
  mbedtls_aes_free(&aes);
  return true;
}

static bool hmac(const SnmpV3UserKeys& u, const uint8_t* msg, size_t len, uint8_t* mac) {
  const mbedtls_md_info_t* md = mdInfo(u.auth);
  return md && mbedtls_md_hmac(md, u.authKey, u.authKeyLen, msg, len, mac) == 0;
}

static bool ctEqual(const uint8_t* a, const uint8_t* b, size_t n) {
  uint8_t d = 0;
  for (size_t i = 0; i < n; i++) d |= a[i] ^ b[i];
  return d == 0;
}

static void be32(uint8_t* p, uint32_t v) {
  p[0] = v >> 24; p[1] = v >> 16; p[2] = v >> 8; p[3] = v;
}

// ---------------------------------------------------------------------------
// PDU processing (shared by all versions)
// ---------------------------------------------------------------------------
struct ReqVarbind { uint32_t oid[MAX_OID_LEN]; uint8_t len; };
struct PduReq {
  uint8_t    type;
  int64_t    reqId, a, b;   // a/b = error-status/index, or non-repeaters/max-repetitions
  ReqVarbind vb[MAX_REQ_VB];
  uint8_t    vbCount;
};
struct VbResult { const uint32_t* oid; uint8_t len; int8_t mib; uint8_t exc; };

// Static working storage: the agent runs in one task and is not re-entrant.
static PduReq    g_req;
static VbResult  g_res[MAX_RESULTS];
static SnmpValue g_val[MAX_RESULTS];
static uint8_t   g_scratch[MAX_MSG];   // scoped PDU / v1v2c PDU build area
static uint8_t   g_work[MAX_MSG];      // auth check copy / encrypted data

static int oidCmp(const uint32_t* a, uint8_t al, const uint32_t* b, uint8_t bl) {
  uint8_t n = al < bl ? al : bl;
  for (uint8_t i = 0; i < n; i++) {
    if (a[i] != b[i]) return a[i] < b[i] ? -1 : 1;
  }
  return (al == bl) ? 0 : (al < bl ? -1 : 1);
}

static int mibExact(const uint32_t* o, uint8_t l) {
  for (int i = 0; i < MIB_N; i++) if (oidCmp(MIB[i].oid, MIB[i].len, o, l) == 0) return i;
  return -1;
}

static int mibNext(const uint32_t* o, uint8_t l) {
  for (int i = 0; i < MIB_N; i++) if (oidCmp(MIB[i].oid, MIB[i].len, o, l) > 0) return i;
  return -1;
}

// Parse a PDU TLV located at [pos, end).
static bool parsePdu(const uint8_t* buf, size_t pos, size_t end, PduReq& p) {
  BerReader r(buf, pos, end);
  size_t len;
  if (!r.tl(p.type, len)) return false;
  BerReader pdu(buf, r.pos, r.pos + len);
  if (!pdu.integer(p.reqId) || !pdu.integer(p.a) || !pdu.integer(p.b)) return false;
  BerReader list(buf, 0, 0);
  if (!pdu.enter(0x30, list)) return false;
  p.vbCount = 0;
  while (list.pos < list.end) {
    if (p.vbCount >= MAX_REQ_VB) return false;
    BerReader vb(buf, 0, 0);
    if (!list.enter(0x30, vb)) return false;
    ReqVarbind& v = p.vb[p.vbCount];
    if (!vb.oid(v.oid, v.len) || !vb.skip()) return false;
    p.vbCount++;
  }
  return true;
}

// Resolve the request into g_res[] and write the Response PDU into w.
// version: 0 = v1, 1 = v2c, 3 = v3.
static bool buildResponsePdu(int version, const PduReq& p, SnmpGetter getter, BerWriter& w) {
  bool v1 = (version == 0);
  int64_t errStatus = 0, errIndex = 0;
  int n = 0;

  if (p.type == PDU_GET || p.type == PDU_GETNEXT) {
    for (int i = 0; i < p.vbCount; i++) {
      const ReqVarbind& q = p.vb[i];
      int m = (p.type == PDU_GET) ? mibExact(q.oid, q.len) : mibNext(q.oid, q.len);
      if (m >= 0) {
        g_res[n++] = { MIB[m].oid, MIB[m].len, (int8_t)m, 0 };
      } else if (v1) {
        errStatus = ERR_NOSUCHNAME;
        errIndex = i + 1;
        break;
      } else {
        g_res[n++] = { q.oid, q.len, -1,
                       (uint8_t)(p.type == PDU_GET ? EXC_NOSUCHOBJECT : EXC_ENDOFMIBVIEW) };
      }
    }
  } else if (p.type == PDU_GETBULK && !v1) {
    int nonRep = p.a < 0 ? 0 : (p.a > p.vbCount ? p.vbCount : (int)p.a);
    int maxRep = p.b < 0 ? 0 : (p.b > MAX_RESULTS ? MAX_RESULTS : (int)p.b);
    for (int i = 0; i < nonRep && n < MAX_RESULTS; i++) {
      const ReqVarbind& q = p.vb[i];
      int m = mibNext(q.oid, q.len);
      g_res[n++] = (m >= 0) ? VbResult{ MIB[m].oid, MIB[m].len, (int8_t)m, 0 }
                            : VbResult{ q.oid, q.len, -1, EXC_ENDOFMIBVIEW };
    }
    int cols = p.vbCount - nonRep;
    if (cols > 0) {
      const uint32_t* cur[MAX_REQ_VB];
      uint8_t curLen[MAX_REQ_VB];
      for (int j = 0; j < cols; j++) { cur[j] = p.vb[nonRep + j].oid; curLen[j] = p.vb[nonRep + j].len; }
      for (int r = 0; r < maxRep; r++) {
        bool anyLive = false;
        if (n + cols > MAX_RESULTS) break;
        for (int j = 0; j < cols; j++) {
          int m = mibNext(cur[j], curLen[j]);
          if (m >= 0) {
            g_res[n++] = { MIB[m].oid, MIB[m].len, (int8_t)m, 0 };
            cur[j] = MIB[m].oid; curLen[j] = MIB[m].len;
            anyLive = true;
          } else {
            g_res[n++] = { cur[j], curLen[j], -1, EXC_ENDOFMIBVIEW };
          }
        }
        if (!anyLive) break;   // every column has run off the end of the MIB
      }
    }
  } else {
    return false;   // unsupported PDU type: no response
  }

  // v1 error: echo the request varbinds with NULL values
  if (errStatus == ERR_NOSUCHNAME) {
    n = 0;
    for (int i = 0; i < p.vbCount; i++) g_res[n++] = { p.vb[i].oid, p.vb[i].len, -1, EXC_NULL };
  }

  // Fetch values; a getter returning false flags genErr (first offender).
  for (int i = 0; i < n; i++) {
    if (g_res[i].mib < 0) continue;
    g_val[i] = SnmpValue();
    bool good = getter ? getter(MIB[g_res[i].mib].id, g_val[i]) : false;
    if (!good && errStatus == 0) { errStatus = ERR_GENERR; errIndex = i + 1; }
  }

  size_t start = w.mark();
  for (int attempt = 0; attempt < 8; attempt++) {
    w.reset(start);
    size_t listEnd = w.mark();
    for (int i = n - 1; i >= 0; i--) {
      size_t vbEnd = w.mark();
      const VbResult& r = g_res[i];
      if (r.mib >= 0) {
        const SnmpValue& v = g_val[i];
        if (v.type == SNMP_TYPE_OCTETS) w.octets(v.str, v.strLen);
        else if (v.type == SNMP_TYPE_OID) w.oid(v.oid, v.oidLen);
        else w.integer(v.num, v.type);
      } else {
        w.null(r.exc);
      }
      w.oid(r.oid, r.len);
      w.wrap(0x30, vbEnd);
    }
    w.wrap(0x30, listEnd);
    w.integer(errIndex);
    w.integer(errStatus);
    w.integer(p.reqId);
    w.wrap(PDU_RESPONSE, start);
    if (w.ok) return true;

    // Didn't fit: GetBulk may be truncated; anything else becomes tooBig.
    if (p.type == PDU_GETBULK && n > 1) {
      n = n * 3 / 4;
      if (errIndex > n) { errStatus = 0; errIndex = 0; }
    } else {
      n = 0;
      errStatus = ERR_TOOBIG;
      errIndex = 0;
    }
  }
  return false;
}

// ---------------------------------------------------------------------------
// SNMPAgent
// ---------------------------------------------------------------------------
SNMPAgent::SNMPAgent()
  : _getter(nullptr), _v1v2c(false), _v3(true), _communityLen(0),
    _engineIDLen(0), _engineBoots(1), _minLevel(SNMP_SEC_AUTH_PRIV),
    _salt(0), _userCount(0) {
  _community[0] = '\0';
}

const char* SNMPAgent::authName(SnmpAuthProto p) {
  switch (p) {
    case SNMP_AUTH_MD5:    return "MD5";
    case SNMP_AUTH_SHA1:   return "SHA";
    case SNMP_AUTH_SHA224: return "SHA-224";
    case SNMP_AUTH_SHA256: return "SHA-256";
    case SNMP_AUTH_SHA384: return "SHA-384";
    case SNMP_AUTH_SHA512: return "SHA-512";
    default:               return "none";
  }
}

const char* SNMPAgent::privName(SnmpPrivProto p) {
  return p == SNMP_PRIV_AES128 ? "AES" : "none";
}

void SNMPAgent::setCommunity(const char* c, size_t len) {
  if (len > SNMP_COMMUNITY_MAX_LEN) len = SNMP_COMMUNITY_MAX_LEN;
  memcpy(_community, c, len);
  _community[len] = '\0';
  _communityLen = (uint8_t)len;
}

void SNMPAgent::setEngine(const uint8_t* id, size_t len, uint32_t boots) {
  if (len > SNMP_ENGINE_ID_MAX_LEN) len = SNMP_ENGINE_ID_MAX_LEN;
  memcpy(_engineID, id, len);
  _engineIDLen = (uint8_t)len;
  _engineBoots = boots;
}

bool SNMPAgent::localizeUsers(const SnmpV3UserConfig* users, uint8_t count,
                              const uint8_t* engineID, size_t engineIDLen,
                              SnmpV3UserKeys* out, const char** err) {
  const char* dummy;
  if (!err) err = &dummy;
  *err = nullptr;
  if (count > SNMP_V3_MAX_USERS) { *err = "too many SNMPv3 users"; return false; }
  for (uint8_t i = 0; i < count; i++) {
    const SnmpV3UserConfig& c = users[i];
    SnmpV3UserKeys& k = out[i];
    memset(&k, 0, sizeof(k));
    size_t nl = c.name ? strlen(c.name) : 0;
    if (nl == 0 || nl > SNMP_V3_USER_MAX_LEN) { *err = "user name must be 1-32 characters"; return false; }
    if (c.auth == SNMP_AUTH_NONE) { *err = "SNMPv3 users must use authentication"; return false; }
    const mbedtls_md_info_t* md = mdInfo(c.auth);
    if (!md) { *err = "auth protocol not available in this mbedtls build"; return false; }
    size_t al = c.authPass ? strlen(c.authPass) : 0;
    if (al < SNMP_V3_PASS_MIN_LEN || al > SNMP_V3_PASS_MAX_LEN) { *err = "auth password must be 8-64 characters"; return false; }
    memcpy(k.name, c.name, nl);
    k.nameLen = (uint8_t)nl;
    k.auth = c.auth;
    k.priv = c.priv;
    if (!localizeKey(md, c.authPass, al, engineID, engineIDLen, k.authKey, k.authKeyLen)) {
      *err = "auth key derivation failed"; return false;
    }
    if (c.priv == SNMP_PRIV_AES128) {
      size_t pl = c.privPass ? strlen(c.privPass) : 0;
      if (pl < SNMP_V3_PASS_MIN_LEN || pl > SNMP_V3_PASS_MAX_LEN) { *err = "priv password must be 8-64 characters"; return false; }
      // RFC 3826: the privacy key is localized with the user's auth hash and
      // the first 16 octets are used as the AES-128 key.
      uint8_t full[64], fl;
      if (!localizeKey(md, c.privPass, pl, engineID, engineIDLen, full, fl) || fl < 16) {
        *err = "priv key derivation failed"; return false;
      }
      memcpy(k.privKey, full, 16);
      memset(full, 0, sizeof(full));
    } else if (c.priv != SNMP_PRIV_NONE) {
      *err = "unsupported privacy protocol"; return false;
    }
  }
  return true;
}

void SNMPAgent::installUsers(const SnmpV3UserKeys* keys, uint8_t count) {
  if (count > SNMP_V3_MAX_USERS) count = SNMP_V3_MAX_USERS;
  memcpy(_users, keys, sizeof(SnmpV3UserKeys) * count);
  _userCount = count;
}

size_t SNMPAgent::handle(const uint8_t* in, size_t inLen, uint8_t* out, size_t outMax,
                         uint32_t engineTime, bool& serviced) {
  serviced = false;
  if (!in || inLen < 2 || inLen > MAX_MSG) return 0;
  if (outMax > MAX_MSG) outMax = MAX_MSG;
  BerReader r(in, 0, inLen);
  BerReader msg(in, 0, 0);
  if (!r.enter(0x30, msg)) return 0;
  int64_t version;
  if (!msg.integer(version)) return 0;
  if ((version == 0 || version == 1) && _v1v2c)
    return _handleCommunity(in, inLen, (int)version, msg.pos, msg.end, out, outMax, serviced);
  if (version == 3 && _v3)
    return _handleV3(in, inLen, msg.pos, msg.end, out, outMax, engineTime, serviced);
  return 0;
}

size_t SNMPAgent::_handleCommunity(const uint8_t* in, size_t, int version,
                                   size_t pos, size_t end, uint8_t* out, size_t outMax,
                                   bool& serviced) {
  BerReader r(in, pos, end);
  const uint8_t* comm;
  size_t commLen;
  if (!r.octets(comm, commLen)) return 0;
  if (_communityLen == 0 || commLen != _communityLen ||
      !ctEqual(comm, (const uint8_t*)_community, commLen)) return 0;
  if (!parsePdu(in, r.pos, end, g_req)) return 0;

  BerWriter w(out, outMax);
  size_t m = w.mark();
  if (!buildResponsePdu(version, g_req, _getter, w)) return 0;
  w.octets(comm, commLen);
  w.integer(version);
  w.wrap(0x30, m);
  if (!w.ok) return 0;
  size_t n = w.size();
  memmove(out, w.data(), n);
  serviced = true;
  return n;
}

// Build a complete SNMPv3 message around a plaintext scoped PDU.
// userIdx < 0 = no user keys (unauthenticated report).
struct V3Out {
  int64_t        msgID;
  uint8_t        flags;          // auth/priv bits only
  const uint8_t* userName;
  size_t         userNameLen;
  int            userIdx;
};

static size_t buildV3Message(const V3Out& o, const SnmpV3UserKeys* users,
                             const uint8_t* engineID, size_t engineIDLen,
                             uint32_t boots, uint32_t engineTime, uint64_t& salt,
                             const uint8_t* scoped, size_t scopedLen,
                             uint8_t* out, size_t outMax) {
  const SnmpV3UserKeys* u = (o.userIdx >= 0) ? &users[o.userIdx] : nullptr;
  bool auth = (o.flags & FLAG_AUTH) && u;
  bool priv = auth && (o.flags & FLAG_PRIV) && u->priv == SNMP_PRIV_AES128;
  uint8_t ml = auth ? macLen(u->auth) : 0;

  BerWriter w(out, outMax);
  size_t msgEnd = w.mark();

  // msgData
  uint8_t saltBytes[8];
  if (priv) {
    salt++;
    for (int i = 0; i < 8; i++) saltBytes[i] = (uint8_t)(salt >> (56 - 8 * i));
    uint8_t iv[16];
    be32(iv, boots);
    be32(iv + 4, engineTime);
    memcpy(iv + 8, saltBytes, 8);
    if (scopedLen > sizeof(g_work)) return 0;
    if (!aesCfb128(u->privKey, iv, scoped, g_work, scopedLen, false)) return 0;
    w.octets(g_work, scopedLen);
  } else {
    w.raw(scoped, scopedLen);
  }

  // msgSecurityParameters (OCTET STRING wrapping a UsmSecurityParameters SEQUENCE)
  size_t spEnd = w.mark();
  size_t seqEnd = w.mark();
  w.octets(priv ? saltBytes : nullptr, priv ? 8 : 0);
  size_t authContentEnd = w.mark();
  w.raw(nullptr, ml);                         // placeholder, zero-filled
  size_t authOffFromEnd = outMax - w.mark();  // stable: writer only moves downward
  (void)authContentEnd;
  w.wrap(0x04, authContentEnd);
  w.octets(o.userName, o.userNameLen);
  w.integer(engineTime);
  w.integer(boots);
  w.octets(engineID, engineIDLen);
  w.wrap(0x30, seqEnd);
  w.wrap(0x04, spEnd);

  // msgGlobalData
  size_t gEnd = w.mark();
  w.integer(3);                               // msgSecurityModel = USM
  uint8_t flags = (uint8_t)(o.flags & (auth ? (FLAG_AUTH | (priv ? FLAG_PRIV : 0)) : 0));
  w.octets(&flags, 1);
  w.integer(MAX_MSG);                         // msgMaxSize
  w.integer(o.msgID);
  w.wrap(0x30, gEnd);

  w.integer(3);                               // msgVersion
  w.wrap(0x30, msgEnd);
  if (!w.ok) return 0;

  size_t n = w.size();
  size_t authOff = n - authOffFromEnd;        // offset of the MAC placeholder in the final message
  memmove(out, w.data(), n);
  if (auth) {
    uint8_t mac[64];
    if (!hmac(*u, out, n, mac)) return 0;
    memcpy(out + authOff, mac, ml);
  }
  return n;
}

// Build a scoped PDU (contextEngineID, contextName, PDU) into g_scratch.
// For reports, statIdx selects the usmStats counter to include.
static size_t buildReportScoped(const uint8_t* engineID, size_t engineIDLen,
                                int64_t reqId, int statIdx, uint32_t counter) {
  BerWriter w(g_scratch, sizeof(g_scratch));
  size_t end = w.mark();
  size_t pduEnd = w.mark();
  size_t listEnd = w.mark();
  size_t vbEnd = w.mark();
  w.integer(counter, SNMP_TYPE_COUNTER32);
  uint32_t oid[] = {1,3,6,1,6,3,15,1,1,(uint32_t)statIdx,0};
  w.oid(oid, sizeof(oid) / sizeof(oid[0]));
  w.wrap(0x30, vbEnd);
  w.wrap(0x30, listEnd);
  w.integer(0);
  w.integer(0);
  w.integer(reqId);
  w.wrap(PDU_REPORT, pduEnd);
  w.octets(nullptr, 0);                       // contextName ""
  w.octets(engineID, engineIDLen);
  w.wrap(0x30, end);
  if (!w.ok) return 0;
  size_t n = w.size();
  memmove(g_scratch, w.data(), n);
  return n;
}

// Pull request-id out of a plaintext scoped PDU (best effort, for reports).
static int64_t scopedReqId(const uint8_t* buf, size_t len) {
  BerReader r(buf, 0, len);
  BerReader s(buf, 0, 0);
  const uint8_t* p; size_t l;
  uint8_t tag; size_t pl;
  int64_t id;
  if (r.enter(0x30, s) && s.octets(p, l) && s.octets(p, l) && s.tl(tag, pl) && (tag & 0xE0) == 0xA0) {
    BerReader pdu(buf, s.pos, s.pos + pl);
    if (pdu.integer(id)) return id;
  }
  return 0;
}

size_t SNMPAgent::_handleV3(const uint8_t* in, size_t inLen, size_t pos, size_t end,
                            uint8_t* out, size_t outMax, uint32_t engineTime,
                            bool& serviced) {
  BerReader r(in, pos, end);

  // ---- msgGlobalData ----
  BerReader g(in, 0, 0);
  int64_t msgID, msgMaxSize, secModel;
  const uint8_t* flagsP;
  size_t flagsLen;
  if (!r.enter(0x30, g) || !g.integer(msgID) || !g.integer(msgMaxSize) ||
      !g.octets(flagsP, flagsLen) || flagsLen != 1 || !g.integer(secModel)) return 0;
  if (msgID < 0 || msgID > 0x7FFFFFFF || msgMaxSize < 484 || secModel != 3) return 0;
  uint8_t flags = flagsP[0];
  bool reqAuth = flags & FLAG_AUTH, reqPriv = flags & FLAG_PRIV;
  bool reportable = flags & FLAG_REPORTABLE;
  if (reqPriv && !reqAuth) return 0;            // invalid combination (snmpInvalidMsgs)
  if ((size_t)msgMaxSize < outMax) outMax = (size_t)msgMaxSize;

  // ---- msgSecurityParameters ----
  const uint8_t* sp;
  size_t spLen;
  if (!r.octets(sp, spLen)) return 0;
  BerReader s(in, (size_t)(sp - in), (size_t)(sp - in) + spLen);
  BerReader u(in, 0, 0);
  const uint8_t *eid, *uname, *authP, *privP;
  size_t eidLen, unameLen, authLen, privLen;
  int64_t boots, etime;
  if (!s.enter(0x30, u) || !u.octets(eid, eidLen) || !u.integer(boots) || !u.integer(etime) ||
      !u.octets(uname, unameLen) || !u.octets(authP, authLen) || !u.octets(privP, privLen)) return 0;
  if (eidLen > SNMP_ENGINE_ID_MAX_LEN || unameLen > SNMP_V3_USER_MAX_LEN ||
      boots < 0 || boots > 0x7FFFFFFF || etime < 0 || etime > 0x7FFFFFFF) return 0;

  // ---- msgData ----
  const uint8_t* data = in + r.pos;
  size_t dataLen = end - r.pos;

  V3Out o = { msgID, 0, uname, unameLen, -1 };
  int64_t reportReqId = reqPriv ? 0 : scopedReqId(data, dataLen);

  auto report = [&](int statIdx, uint32_t& counter, uint8_t level, int userIdx) -> size_t {
    counter++;
    if (!reportable) return 0;
    size_t sl = buildReportScoped(_engineID, _engineIDLen, reportReqId, statIdx, counter);
    if (!sl) return 0;
    V3Out ro = o;
    ro.flags = level;
    ro.userIdx = userIdx;
    return buildV3Message(ro, _users, _engineID, _engineIDLen, _engineBoots, engineTime,
                          _salt, g_scratch, sl, out, outMax);
  };

  // 1. Is it for us? (Also the discovery path: empty engine ID.)
  if (eidLen != _engineIDLen || !ctEqual(eid, _engineID, eidLen))
    return report(USM_UNKNOWN_ENGINE, _stats.unknownEngineIDs, 0, -1);

  // 2. Known user?
  int ui = -1;
  for (int i = 0; i < _userCount; i++) {
    if (_users[i].nameLen == unameLen && memcmp(_users[i].name, uname, unameLen) == 0) { ui = i; break; }
  }
  if (ui < 0) return report(USM_UNKNOWN_USER, _stats.unknownUserNames, 0, -1);
  const SnmpV3UserKeys& usr = _users[ui];

  // 3. Security level acceptable for this user and this device?
  uint8_t level = flags & (FLAG_AUTH | FLAG_PRIV);
  if (level < _minLevel || (reqPriv && usr.priv == SNMP_PRIV_NONE))
    return report(USM_UNSUP_SECLEVEL, _stats.unsupportedSecLevels, 0, -1);

  // 4. Authenticate (HMAC over the whole message with the MAC field zeroed).
  uint8_t ml = macLen(usr.auth);
  if (authLen != ml) return report(USM_WRONG_DIGEST, _stats.wrongDigests, 0, -1);
  size_t authOff = (size_t)(authP - in);
  memcpy(g_work, in, inLen);
  memset(g_work + authOff, 0, ml);
  uint8_t mac[64];
  if (!hmac(usr, g_work, inLen, mac) || !ctEqual(mac, authP, ml))
    return report(USM_WRONG_DIGEST, _stats.wrongDigests, 0, -1);

  // 5. Decrypt (before the time check so a notInTimeWindow report can carry
  //    the request-id; the IV uses the sender's boots/time, so this is valid).
  const uint8_t* scoped = data;
  size_t scopedLen = dataLen;
  bool decryptOk = true;
  if (reqPriv) {
    BerReader d(in, r.pos, end);
    const uint8_t* enc;
    size_t encLen;
    decryptOk = false;
    if (privLen == 8 && d.octets(enc, encLen) && encLen <= sizeof(g_work)) {
      uint8_t iv[16];
      be32(iv, (uint32_t)boots);
      be32(iv + 4, (uint32_t)etime);
      memcpy(iv + 8, privP, 8);
      if (aesCfb128(usr.privKey, iv, enc, g_work, encLen, true)) {
        scoped = g_work;
        scopedLen = encLen;
        decryptOk = true;
        reportReqId = scopedReqId(scoped, scopedLen);
      }
    }
  }

  // 6. Timeliness (RFC 3414 s3.2 step 7b). Reported authenticated so the
  //    manager can trust our boots/time and resynchronise.
  if (boots == 0x7FFFFFFF || (uint32_t)boots != _engineBoots ||
      (int64_t)engineTime - etime > TIME_WINDOW || etime - (int64_t)engineTime > TIME_WINDOW)
    return report(USM_NOT_IN_TIME, _stats.notInTimeWindows, FLAG_AUTH, ui);

  if (!decryptOk) return report(USM_DECRYPT_ERR, _stats.decryptionErrors, 0, -1);

  // ---- ScopedPDU ----
  BerReader sr(scoped, 0, scopedLen);
  BerReader sc(scoped, 0, 0);
  const uint8_t *ctxEngine, *ctxName;
  size_t ctxEngineLen, ctxNameLen;
  if (!sr.enter(0x30, sc) || !sc.octets(ctxEngine, ctxEngineLen) || !sc.octets(ctxName, ctxNameLen)) {
    return reqPriv ? report(USM_DECRYPT_ERR, _stats.decryptionErrors, 0, -1) : 0;
  }
  if (ctxEngineLen != 0 && (ctxEngineLen != _engineIDLen || memcmp(ctxEngine, _engineID, ctxEngineLen) != 0)) return 0;
  if (ctxNameLen != 0) return 0;              // only the default context exists
  if (!parsePdu(scoped, sc.pos, sc.end, g_req)) return 0;

  // Build the response scoped PDU into g_scratch. Leave headroom for the v3
  // header, security parameters and MAC (~150 bytes).
  size_t room = (outMax > 200) ? outMax - 160 : 0;
  if (room > sizeof(g_scratch)) room = sizeof(g_scratch);
  BerWriter w(g_scratch, room);
  size_t sEnd = w.mark();
  if (!buildResponsePdu(3, g_req, _getter, w)) return 0;
  w.octets(ctxName, ctxNameLen);
  w.octets(_engineID, _engineIDLen);
  w.wrap(0x30, sEnd);
  if (!w.ok) return 0;
  size_t sl = w.size();
  memmove(g_scratch, w.data(), sl);

  o.flags = level;
  o.userIdx = ui;
  size_t n = buildV3Message(o, _users, _engineID, _engineIDLen, _engineBoots, engineTime,
                            _salt, g_scratch, sl, out, outMax);
  if (n) serviced = true;
  return n;
}
