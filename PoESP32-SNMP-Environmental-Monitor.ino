/*
GNU GENERAL PUBLIC LICENSE Version 3, 29 June 2007
https://github.com/Xorlent/PoESP32-SNMP-Environmental-Monitor

Libraries and supporting code incorporates other licenses, see https://github.com/Xorlent/PoESP32-SNMP-Environmental-Monitor/blob/main/LICENSE-3RD-PARTY.md
*/
////////------------------------------------------- CONFIGURATION SETTINGS AREA --------------------------------------------////////

#include "SNMPAgent.h"

// SNMP versions answered
//   SNMP_V3_ONLY       = SNMPv3 (USM) only - recommended
//   SNMP_V1V2C_AND_V3  = SNMPv3 plus SNMPv1/v2c with the read community
//   SNMP_V1V2C_ONLY    = SNMPv1/v2c only (original behaviour)
enum SNMPVersionMode { SNMP_V3_ONLY, SNMP_V1V2C_AND_V3, SNMP_V1V2C_ONLY };
const SNMPVersionMode SNMPVersions = SNMP_V3_ONLY;

// Lowest SNMPv3 security level accepted: SNMP_SEC_AUTH_PRIV (recommended) or
// SNMP_SEC_AUTH_NOPRIV. noAuthNoPriv requests are never answered.
const SnmpSecLevel SNMPv3MinSecurity = SNMP_SEC_AUTH_PRIV;

// DHCP provisioning mode
//   DHCP_NEVER        = no DHCP; use compiled defaults only
//   DHCP_IFAVAILABLE  = DHCP may override individual settings; a network change
//                       saves prior config -> applies -> reboots, then runs a
//                       configurable revert window (see revertWindowMinutes).
//   DHCP_ALWAYS       = require DHCP; block until all required options arrive
enum DHCPMode { DHCP_NEVER, DHCP_IFAVAILABLE, DHCP_ALWAYS };
const DHCPMode DHCPControl = DHCP_IFAVAILABLE;

// Seconds between DHCP re-queries. Set to 0 to respect the server lease only
const uint32_t DHCPQueryInterval = 3600;

// Revert window (DHCP_IFAVAILABLE): minutes to wait for a valid SNMP request
// after a DHCP-driven network change before reverting to the prior network
// settings and rebooting.
const uint16_t revertWindowMinutes = 15;

// DHCP option numbers carrying our custom provisioning data
const uint8_t authorizedSNMPOption = 230; // authorized SNMP hosts (packed IPv4)
const uint8_t readCommunityOption  = 231; // SNMP read community string
const uint8_t snmpV3UserOption     = 232; // SNMPv3 user (encrypted; see the "V" serial command)

// DHCP Vendor Class Identifier (option 60) sent with every DHCP request, so the
// DHCP server can tell what this device is (e.g. to target options with a
// policy or class). Keep it stable across firmware versions so server-side
// matching keeps working after upgrades. "" = don't send option 60.
const char DHCP_VENDOR_CLASS[] = "PoESP32-SNMP-EnvMon";

// ---- Compiled default settings (fallback when DHCPControl == DHCP_IFAVAILABLE, static when DHCPControl == DHCP_NEVER) ----

const char DEFAULT_HOSTNAME[] = "PoESP32-Unit"; // Hostname

IPAddress defaultIP(192, 168, 1, 99);       // Device IP address
IPAddress defaultGateway(192, 168, 1, 1);   // Default gateway
IPAddress defaultSubnet(255, 255, 255, 0);  // Subnet mask

const char DEFAULT_COMMUNITY[] = "readonly"; // SNMP read community (cleartext; if not using DHCP option 231)

// SNMPv3 users (up to 4), used unless DHCP option 232 supplies one.
//   Auth: SNMP_AUTH_SHA256 (recommended), SNMP_AUTH_SHA512, SNMP_AUTH_SHA384,
//         SNMP_AUTH_SHA224, SNMP_AUTH_SHA1, SNMP_AUTH_MD5
//   Priv: SNMP_PRIV_AES128 (AES-128-CFB) or SNMP_PRIV_NONE
//   Passwords: 8-64 characters. Replace these placeholders!
const SnmpV3UserConfig DEFAULT_SNMPV3_USERS[] = {
  // user name   auth protocol     auth password            priv protocol     priv password
  { "monitor",   SNMP_AUTH_SHA256, "CHANGE-ME-auth-password", SNMP_PRIV_AES128, "CHANGE-ME-priv-password" },
};

// Shared key that encrypts the read community (DHCP option 231) and SNMPv3
// user (DHCP option 232). Keep it the SAME on every device so the DHCP values
// are fleet-wide. Replace this placeholder; 16 character minimum.
const char COMMUNITY_KEY[] = "CHANGE-ME-to-a-long-random-key";

// SNMP system description (sysDescr). The firmware version and board type are
// appended automatically. Max 200 characters.
const char SYS_DESCR[] = "PoESP32 SNMP Environmental Monitor";

// SNMP sysObjectID: identifies the device type to monitoring systems. The
// default sits under the same enterprise subtree as this device's sensor OIDs
// (1.3.6.1.4.1.119.5.1.2). If your organisation has its own IANA Private
// Enterprise Number, you can use an OID under it instead.
const uint32_t SYS_OBJECT_ID[] = {1,3,6,1,4,1,119,5,1,2};

// Authorized SNMP query hosts (IPs allowed to query this device).
const IPAddress DEFAULT_AUTHORIZED_HOSTS[] = { IPAddress(192,168,1,5) };

/* Valid OIDs (Get, GetNext/walk and GetBulk are supported; several OIDs per request is fine):
### sysDescr
1.3.6.1.2.1.1.1.0
### sysObjectID
1.3.6.1.2.1.1.2.0
### Uptime
1.3.6.1.2.1.1.3.0
### sysName
1.3.6.1.2.1.1.5.0
### Hostname (same as sysName)
1.3.6.1.4.1.119.2.1.3.0
### Temperature (.1 degrees C)
1.3.6.1.4.1.119.5.1.2.1.5.1
### Temperature (degrees F)
1.3.6.1.4.1.119.5.1.2.1.5.2
### Humidity (%)
1.3.6.1.4.1.119.5.1.2.1.6.1
*/

////////--------------------------------------- DO NOT EDIT ANYTHING BELOW THIS LINE ---------------------------------------////////

// Firmware version (reported in sysDescr and at boot)
#define FIRMWARE_VERSION "2.0-snmpv3"

// Auto-derived constants (do not edit)
const uint8_t DEFAULT_AUTHORIZED_HOSTS_QTY = sizeof(DEFAULT_AUTHORIZED_HOSTS)/sizeof(IPAddress);
const uint8_t DEFAULT_SNMPV3_USERS_QTY = sizeof(DEFAULT_SNMPV3_USERS)/sizeof(DEFAULT_SNMPV3_USERS[0]);
const bool SNMP_V1V2C_ENABLED = (SNMPVersions != SNMP_V3_ONLY);
const bool SNMP_V3_ENABLED    = (SNMPVersions != SNMP_V1V2C_ONLY);

// SNMPv3 engine ID (RFC 3411): enterprise number + format 3 (MAC address)
const uint32_t SNMP_ENGINE_ENTERPRISE = 119;

#include <ETH.h>
#include <AsyncUDP.h>
#include <SHT4x.h>
#include <arduino-timer.h>
#include <Preferences.h>
#include "DHCPClient.h"
#include "Encryption.h"
#include <esp_random.h>
#include <freertos/semphr.h>

#define SHT4X_DEBUG               false   // true enables heated measurement / equilibrium debug serial output
#define EQUILIBRIUM_WINDOW_SIZE   8       // 8 samples = 2 seconds @ 250ms intervals
#define DEFAULT_EQUILIBRIUM_TIMEOUT 60000 // ms
#define DEFAULT_DT_THRESHOLD      0.034   // °C/s max rate of change to declare equilibrium (adjusted from 0.030 used with the now end-of-life ENV IV module)

// Board-specific configuration
#define ETH_ADDR        1

#if defined(CONFIG_IDF_TARGET_ESP32P4)
// ESP32-P4 (Unit-PoE-P4) configuration
#define ETH_POWER_PIN   51
#define ETH_TYPE        ETH_PHY_TLK110
#define ETH_PHY_MDC     31
#define ETH_PHY_MDIO    52
#define ETH_CLK_MODE    EMAC_CLK_EXT_IN
#define I2C_SDA         53
#define I2C_SCL         54
#else
// ESP32 (default Unit-PoE) configuration
#define ETH_POWER_PIN   5
#define ETH_TYPE        ETH_PHY_IP101
#define ETH_PHY_MDC     23
#define ETH_PHY_MDIO    18
#define ETH_CLK_MODE    ETH_CLOCK_GPIO0_IN
#define I2C_SDA         16
#define I2C_SCL         17
#endif

////////---------------------------------------        Create runtime objects        ---------------------------------------////////

// ---- Runtime configuration limits ----
const uint8_t HOSTNAME_MAX_LEN      = 63;
const uint8_t COMMUNITY_MAX_LEN     = 31;
const uint8_t MAX_AUTHORIZED_HOSTS  = 8;

// Retry cadence for DHCP_ALWAYS (ms). The revert "prove it" window is derived
// from the revertWindowMinutes setting above and expressed here in ms.
const uint32_t DHCP_RETRY_INTERVAL = 10000;
const uint32_t REVERT_TIMEOUT      = (uint32_t)revertWindowMinutes * 60000UL;

// The revert window must be at least one minute
static_assert(revertWindowMinutes > 0, "revertWindowMinutes must be greater than 0");

// Custom DHCP option codes must fall in the usable range.
static_assert(authorizedSNMPOption >= 4 && authorizedSNMPOption <= 254,
              "authorizedSNMPOption must be between 4 and 254");
static_assert(readCommunityOption >= 4 && readCommunityOption <= 254,
              "readCommunityOption must be between 4 and 254");
static_assert(sizeof(DHCP_VENDOR_CLASS) - 1 <= DHCP_MAX_VENDOR_CLASS_LEN,
              "DHCP_VENDOR_CLASS must be at most 64 characters");
static_assert(snmpV3UserOption >= 4 && snmpV3UserOption <= 254,
              "snmpV3UserOption must be between 4 and 254");
static_assert(authorizedSNMPOption != readCommunityOption &&
              authorizedSNMPOption != snmpV3UserOption &&
              readCommunityOption != snmpV3UserOption,
              "custom DHCP option numbers must be distinct");
static_assert(sizeof(DEFAULT_SNMPV3_USERS) / sizeof(DEFAULT_SNMPV3_USERS[0]) <= SNMP_V3_MAX_USERS,
              "at most 4 SNMPv3 users");
static_assert(sizeof(SYS_DESCR) - 1 <= 200, "SYS_DESCR must be at most 200 characters");
static_assert(sizeof(SYS_OBJECT_ID) / sizeof(SYS_OBJECT_ID[0]) >= 2 &&
              sizeof(SYS_OBJECT_ID) / sizeof(SYS_OBJECT_ID[0]) <= 32,
              "SYS_OBJECT_ID must have 2-32 sub-identifiers");
static_assert(SNMPv3MinSecurity != SNMP_SEC_NOAUTH_NOPRIV,
              "SNMPv3MinSecurity must be SNMP_SEC_AUTH_NOPRIV or SNMP_SEC_AUTH_PRIV");

// The community-encryption key must be long enough to be meaningful.
static_assert(sizeof(COMMUNITY_KEY) - 1 >= 16,
              "COMMUNITY_KEY must be at least 16 characters long");

// ---- Runtime configuration (populated from defaults, then NVS, then DHCP) ----

char hostname[HOSTNAME_MAX_LEN + 1];
uint8_t hostnameLen = 0;

char community[COMMUNITY_MAX_LEN + 1];
uint8_t communityLen = 0;

IPAddress authorizedHosts[MAX_AUTHORIZED_HOSTS];
uint8_t authorizedHostCount = 0;

// DHCP-provisioned SNMPv3 user (encrypted hex, as received in option 232).
// Empty = use DEFAULT_SNMPV3_USERS.
char v3UserSecret[DHCP_MAX_V3USER_SECRET_LEN + 1];
uint8_t v3UserSecretLen = 0;

IPAddress deviceIP, deviceGateway, deviceSubnet;   // active network config
IPAddress priorIP, priorGateway, priorSubnet;      // last-known-good network config

// Revert-monitoring state (DHCP_IFAVAILABLE mode)
volatile bool snmpServiced = false;   // a valid SNMP request was answered this boot
bool revertMonitoring = false;         // active 30-min revert window
uint32_t revertWindowStartMs = 0;

// Asynchronous UDP object
AsyncUDP udp;

// SNMP agent (v1/v2c/v3) and the lock that serialises request handling (UDP
// task) against configuration changes (main loop).
SNMPAgent snmp;
SemaphoreHandle_t snmpMutex = NULL;
uint8_t snmpEngineID[12];
uint8_t snmpEngineIDLen = 0;
bool snmpV3FromDhcp = false;   // users in effect came from option 232

// sysDescr as served: SYS_DESCR plus the board type
#if defined(CONFIG_IDF_TARGET_ESP32P4)
#define BOARD_DESCR " (Unit-PoE-P4, ESP32-P4, SHT4x)"
#else
#define BOARD_DESCR " (PoESP32, ESP32, SHT4x)"
#endif
char sysDescrFull[sizeof(SYS_DESCR) + sizeof(" v" FIRMWARE_VERSION) + sizeof(BOARD_DESCR)];
uint8_t sysDescrLen = 0;

// Sampling result flag to indicate a problem with the SHT40 sensor
volatile bool sampleError = false;

// I2C SHT4x sensor object (RobTillaart library)
SHT4x sht;

// Forward declarations for functions in SHT4x_advancedFunctions.ino
bool requestAuto(measType initialMeasurement = SHT4x_MEASUREMENT_MEDIUM,
                 uint16_t timeout = DEFAULT_EQUILIBRIUM_TIMEOUT,
                 float threshold = DEFAULT_DT_THRESHOLD);
bool autoReady();
float getAutoTemperature();
float getAutoHumidity();
extern bool needsHeating;

// Periodic temp & humidity sampling timer
auto timer = timer_create_default();

// Flag: a requestAuto() cycle is in flight
volatile bool measurementInProgress = false;

// Holds current sample values
volatile uint8_t pHumidity = 0;
volatile int16_t fTemp = 0;
volatile int16_t cTemp = 0;

////////---------------------------------------     End create runtime objects     ---------------------------------------////////

////////---------------------------------------       Function declarations        ---------------------------------------////////

// SHT4x sensor sampling function, used by the non-blocking timer and executed every 30 seconds
bool sample(void *);
// Celcius to farenheit conversion
int ctof(float x);
// Verifies authorized caller by checking request IP
bool authRequest(IPAddress callerIP);
// Supplies MIB values to the SNMP agent
bool snmpGetValue(uint8_t mibId, SnmpValue& out);
// (Re)derives SNMPv3 keys and pushes community/users into the agent
void applySnmpConfig();

////////---------------------------------------     End function declarations      ---------------------------------------////////

////////---------------------------------------   NVS configuration persistence   ---------------------------------------////////

Preferences prefs;
const char* NVS_NS = "poesp32";

const char* NVS_HOSTNAME      = "hostname";
const char* NVS_COMMUNITY     = "community";
const char* NVS_AUTHHOSTS     = "authhosts";
const char* NVS_IP            = "ip";
const char* NVS_SUBNET        = "subnet";
const char* NVS_GATEWAY       = "gateway";
const char* NVS_PRIOR_IP      = "prior_ip";
const char* NVS_PRIOR_SUBNET  = "prior_subnet";
const char* NVS_PRIOR_GATEWAY = "prior_gateway";
const char* NVS_REVERT_PENDING = "revert_pending";
const char* NVS_V3USER        = "v3user";
const char* NVS_ENGINE_BOOTS  = "eboots";

// CRC32 (IEEE 802.3, reflected polynomial 0xEDB88320)
uint32_t crc32(const uint8_t* data, size_t len) {
  uint32_t crc = 0xFFFFFFFF;
  for (size_t i = 0; i < len; i++) {
    crc ^= data[i];
    for (uint8_t b = 0; b < 8; b++) {
      if (crc & 1) crc = (crc >> 1) ^ 0xEDB88320u;
      else         crc >>= 1;
    }
  }
  return ~crc;
}

uint32_t ipToU32(const IPAddress& ip) { return (uint32_t)ip; }
IPAddress u32ToIp(uint32_t v) { return IPAddress(v); }

// CRC-validated persistence helpers. Each value is stored under `key` and its
// CRC32 under `key_crc`; reads fail closed (return false) on missing/corrupt data.
bool nvsPutU32(const char* key, uint32_t v) {
  char ckey[48];
  snprintf(ckey, sizeof(ckey), "%s_crc", key);
  prefs.putUInt(key, v);
  prefs.putUInt(ckey, crc32((const uint8_t*)&v, 4));
  return true;
}

bool nvsGetU32(const char* key, uint32_t& out) {
  char ckey[48];
  snprintf(ckey, sizeof(ckey), "%s_crc", key);
  if (!prefs.isKey(key) || !prefs.isKey(ckey)) return false;
  uint32_t v = prefs.getUInt(key);
  if (prefs.getUInt(ckey) != crc32((const uint8_t*)&v, 4)) return false;
  out = v;
  return true;
}

bool nvsPutString(const char* key, const char* s, size_t len) {
  char ckey[48];
  snprintf(ckey, sizeof(ckey), "%s_crc", key);
  prefs.putString(key, String(s, len));
  prefs.putUInt(ckey, crc32((const uint8_t*)s, len));
  return true;
}

bool nvsGetString(const char* key, char* out, size_t maxLen) {
  char ckey[48];
  snprintf(ckey, sizeof(ckey), "%s_crc", key);
  if (!prefs.isKey(key) || !prefs.isKey(ckey)) return false;
  String s = prefs.getString(key);
  size_t n = s.length();
  if (n > maxLen) n = maxLen;
  if (prefs.getUInt(ckey) != crc32((const uint8_t*)s.c_str(), s.length())) return false;
  memcpy(out, s.c_str(), n);
  out[n] = '\0';
  return true;
}

bool nvsPutBytes(const char* key, const uint8_t* data, size_t len) {
  char ckey[48];
  snprintf(ckey, sizeof(ckey), "%s_crc", key);
  prefs.putBytes(key, data, len);
  prefs.putUInt(ckey, crc32(data, len));
  return true;
}

bool nvsGetBytes(const char* key, uint8_t* out, size_t maxLen, size_t& outLen) {
  char ckey[48];
  snprintf(ckey, sizeof(ckey), "%s_crc", key);
  if (!prefs.isKey(key) || !prefs.isKey(ckey)) return false;
  size_t n = prefs.getBytesLength(key);
  uint8_t tmp[64];
  if (n > 64) n = 64;
  if (prefs.getBytes(key, tmp, n) != n) return false;
  if (prefs.getUInt(ckey) != crc32(tmp, n)) return false;
  if (n > maxLen) n = maxLen;
  memcpy(out, tmp, n);
  outLen = n;
  return true;
}

////////---------------------------------------   Config load / save   ---------------------------------------////////

// Load configuration: compiled defaults first, then overlay any valid NVS values.
void loadConfig() {
  prefs.begin(NVS_NS, false);

  hostnameLen = strlen(DEFAULT_HOSTNAME);
  memcpy(hostname, DEFAULT_HOSTNAME, hostnameLen);
  hostname[hostnameLen] = '\0';

  communityLen = strlen(DEFAULT_COMMUNITY);
  memcpy(community, DEFAULT_COMMUNITY, communityLen);
  community[communityLen] = '\0';

  v3UserSecretLen = 0;
  v3UserSecret[0] = '\0';

  deviceIP = defaultIP;
  deviceGateway = defaultGateway;
  deviceSubnet = defaultSubnet;

  authorizedHostCount = DEFAULT_AUTHORIZED_HOSTS_QTY;
  for (uint8_t i = 0; i < authorizedHostCount && i < MAX_AUTHORIZED_HOSTS; i++) {
    authorizedHosts[i] = DEFAULT_AUTHORIZED_HOSTS[i];
  }

  // Prior network slots default to compiled values (revert is non-NEVER only).
  priorIP = defaultIP;
  priorSubnet = defaultSubnet;
  priorGateway = defaultGateway;

  // In DHCP_NEVER mode the compiled defaults are authoritative - never overlay
  // persisted (possibly DHCP-written) configuration from NVS.
  if (DHCPControl == DHCP_NEVER) {
    prefs.end();
    return;
  }

  // Overlay valid NVS values.
  char tmp[64];
  if (nvsGetString(NVS_HOSTNAME, tmp, HOSTNAME_MAX_LEN)) {
    uint8_t n = strlen(tmp);
    memcpy(hostname, tmp, n);
    hostname[n] = '\0';
    hostnameLen = n;
  }
  if (nvsGetString(NVS_COMMUNITY, tmp, COMMUNITY_MAX_LEN)) {
    uint8_t n = strlen(tmp);
    memcpy(community, tmp, n);
    community[n] = '\0';
    communityLen = n;
  }
  if (nvsGetString(NVS_V3USER, v3UserSecret, DHCP_MAX_V3USER_SECRET_LEN)) {
    v3UserSecretLen = strlen(v3UserSecret);
  } else {
    v3UserSecretLen = 0;
    v3UserSecret[0] = '\0';
  }

  uint32_t v;
  if (nvsGetU32(NVS_IP, v)) deviceIP = u32ToIp(v);
  if (nvsGetU32(NVS_SUBNET, v)) deviceSubnet = u32ToIp(v);
  if (nvsGetU32(NVS_GATEWAY, v)) deviceGateway = u32ToIp(v);

  uint8_t blob[64];
  size_t blen = 0;
  if (nvsGetBytes(NVS_AUTHHOSTS, blob, sizeof(blob), blen) && blen >= 1) {
    uint8_t count = blob[0];
    if (count > MAX_AUTHORIZED_HOSTS) count = MAX_AUTHORIZED_HOSTS;
    for (uint8_t i = 0; i < count; i++) {
      authorizedHosts[i] = IPAddress(blob[1 + i*4], blob[2 + i*4], blob[3 + i*4], blob[4 + i*4]);
    }
    authorizedHostCount = count;
  }

  // Prior (last-known-good) network config; fall back to compiled defaults.
  priorIP = nvsGetU32(NVS_PRIOR_IP, v) ? u32ToIp(v) : defaultIP;
  priorSubnet = nvsGetU32(NVS_PRIOR_SUBNET, v) ? u32ToIp(v) : defaultSubnet;
  priorGateway = nvsGetU32(NVS_PRIOR_GATEWAY, v) ? u32ToIp(v) : defaultGateway;

  prefs.end();
}

// Persist the current runtime configuration.
void saveConfig() {
  prefs.begin(NVS_NS, false);
  nvsPutString(NVS_HOSTNAME, hostname, hostnameLen);
  nvsPutString(NVS_COMMUNITY, community, communityLen);
  if (v3UserSecretLen > 0) {
    nvsPutString(NVS_V3USER, v3UserSecret, v3UserSecretLen);
  }
  nvsPutU32(NVS_IP, ipToU32(deviceIP));
  nvsPutU32(NVS_SUBNET, ipToU32(deviceSubnet));
  nvsPutU32(NVS_GATEWAY, ipToU32(deviceGateway));

  uint8_t blob[64];
  blob[0] = authorizedHostCount;
  for (uint8_t i = 0; i < authorizedHostCount; i++) {
    blob[1 + i*4] = authorizedHosts[i][0];
    blob[2 + i*4] = authorizedHosts[i][1];
    blob[3 + i*4] = authorizedHosts[i][2];
    blob[4 + i*4] = authorizedHosts[i][3];
  }
  nvsPutBytes(NVS_AUTHHOSTS, blob, 1 + authorizedHostCount * 4);
  prefs.end();
}

// Persist the last-known-good network config (the "prior" slots).
void savePriorNetwork() {
  prefs.begin(NVS_NS, false);
  nvsPutU32(NVS_PRIOR_IP, ipToU32(priorIP));
  nvsPutU32(NVS_PRIOR_SUBNET, ipToU32(priorSubnet));
  nvsPutU32(NVS_PRIOR_GATEWAY, ipToU32(priorGateway));
  prefs.end();
}

// Revert-monitoring flag (persisted so it survives the network-change reboot).
bool getRevertPending() {
  prefs.begin(NVS_NS, true);
  uint32_t v = 0;
  bool ok = nvsGetU32(NVS_REVERT_PENDING, v) && (v == 1);
  prefs.end();
  return ok;
}

void setRevertPending(bool pending) {
  prefs.begin(NVS_NS, false);
  nvsPutU32(NVS_REVERT_PENDING, pending ? 1 : 0);
  prefs.end();
}

// SNMPv3 snmpEngineBoots: incremented and persisted on every start (RFC 3414
// replay protection relies on it never going backwards). Kept regardless of
// DHCP mode.
uint32_t nextEngineBoots() {
  prefs.begin(NVS_NS, false);
  uint32_t boots = 0;
  if (!nvsGetU32(NVS_ENGINE_BOOTS, boots)) boots = 0;
  if (boots < 0x7FFFFFFE) boots++;   // RFC 3414: latches at 2147483647
  nvsPutU32(NVS_ENGINE_BOOTS, boots);
  prefs.end();
  return boots;
}

////////---------------------------------------   Serial provisioning commands   ---------------------------------------////////

// Community encryption/decryption (ChaCha20) lives in Encryption.h/cpp. The
// encryptCommunity()/decryptCommunity() helpers are used by the "G" command,
// applyDhcp(), and printConfig(); they take COMMUNITY_KEY as the first argument.
//
// Serial commands (non-blocking; nothing on the device is changed by them):
//   G + Enter : generate the DHCP option 231 value for a read community
//   V + Enter : generate the DHCP option 232 value for an SNMPv3 user
// Each mode exits 30 (G) or 60 (V) seconds after the last input.
enum SerialMode { SER_IDLE, SER_G, SER_V_USER, SER_V_AUTHPROTO, SER_V_AUTHPASS, SER_V_PRIVPROTO, SER_V_PRIVPASS };
SerialMode serMode = SER_IDLE;
uint32_t serLastInput = 0;
V3UserSecret serV3;

bool parseAuthProto(const String& in, uint8_t& out) {
  String t = in; t.toUpperCase(); t.replace("-", ""); t.replace("_", "");
  if (t.length() == 0 || t == "SHA256") { out = SNMP_AUTH_SHA256; return true; }
  if (t == "SHA" || t == "SHA1")         { out = SNMP_AUTH_SHA1;   return true; }
  if (t == "SHA224")                     { out = SNMP_AUTH_SHA224; return true; }
  if (t == "SHA384")                     { out = SNMP_AUTH_SHA384; return true; }
  if (t == "SHA512")                     { out = SNMP_AUTH_SHA512; return true; }
  if (t == "MD5")                        { out = SNMP_AUTH_MD5;    return true; }
  return false;
}

void serPromptV() {
  switch (serMode) {
    case SER_V_USER:      Serial.println("SNMPv3 user name (1-32 characters):"); break;
    case SER_V_AUTHPROTO: Serial.println("Auth protocol [SHA-256 | SHA-512 | SHA-384 | SHA-224 | SHA | MD5] (Enter = SHA-256):"); break;
    case SER_V_AUTHPASS:  Serial.println("Auth password (8-32 characters):"); break;
    case SER_V_PRIVPROTO: Serial.println("Privacy protocol [AES | none] (Enter = AES):"); break;
    case SER_V_PRIVPASS:  Serial.println("Privacy password (8-32 characters):"); break;
    default: break;
  }
}

void serFinishV() {
  uint8_t nonce[8];
  esp_fill_random(nonce, sizeof(nonce));
  char hex[V3SECRET_HEX_MAX + 1];
  if (encryptV3User(COMMUNITY_KEY, serV3, nonce, hex, sizeof(hex))) {
    Serial.print("DHCP option ");
    Serial.print(snmpV3UserOption);
    Serial.print(" value: ");
    Serial.println(hex);
    Serial.print("(user '"); Serial.print(serV3.name); Serial.print("', ");
    Serial.print(SNMPAgent::authName((SnmpAuthProto)serV3.auth)); Serial.print(" / ");
    Serial.print(SNMPAgent::privName((SnmpPrivProto)serV3.priv)); Serial.println(")");
  } else {
    Serial.println("Could not encode the SNMPv3 user.");
  }
  memset(&serV3, 0, sizeof(serV3));
  serMode = SER_IDLE;
}

void handleSerialCommand() {
  // Auto-exit a provisioning mode after inactivity.
  uint32_t idleLimit = (serMode == SER_G) ? 30000 : 60000;
  if (serMode != SER_IDLE && ((uint32_t)(millis() - serLastInput) >= idleLimit)) {
    serMode = SER_IDLE;
    memset(&serV3, 0, sizeof(serV3));
    Serial.println("Serial command idle timeout; exiting.");
    return;
  }

  if (!Serial.available()) return;

  String line = Serial.readStringUntil('\n');
  line.trim();
  // Empty input is meaningful only at the protocol prompts (choose default).
  if (line.length() == 0 && serMode != SER_V_AUTHPROTO && serMode != SER_V_PRIVPROTO) return;
  serLastInput = millis();

  switch (serMode) {
    case SER_IDLE:
      if (line.equalsIgnoreCase("G")) {
        serMode = SER_G;
        Serial.println("Enter the community string (then press Enter):");
      } else if (line.equalsIgnoreCase("V")) {
        memset(&serV3, 0, sizeof(serV3));
        serMode = SER_V_USER;
        serPromptV();
      } else {
        Serial.println("Unknown command. Type 'G' + Enter for the DHCP option 231 (community) value,");
        Serial.println("or 'V' + Enter for the DHCP option 232 (SNMPv3 user) value.");
      }
      return;

    case SER_G: {
      // Treat input as a community value to encrypt.
      if (line.equalsIgnoreCase("G")) {
        Serial.println("Enter the community string (then press Enter):");
        return;
      }
      if (line.length() > COMMUNITY_MAX_LEN) {
        line.remove(COMMUNITY_MAX_LEN);
        Serial.println("(community truncated to 31 characters)");
      }
      char secret[2 * COMMUNITY_MAX_LEN + 1];
      encryptCommunity(COMMUNITY_KEY, line.c_str(), line.length(), secret, sizeof(secret));
      Serial.print("DHCP option ");
      Serial.print(readCommunityOption);
      Serial.print(" value: ");
      Serial.println(secret);
      Serial.println("(type another community, or wait 30s to exit)");
      return;
    }

    case SER_V_USER:
      if (line.length() > V3SECRET_USER_MAX) { Serial.println("Too long."); serPromptV(); return; }
      strncpy(serV3.name, line.c_str(), V3SECRET_USER_MAX);
      serMode = SER_V_AUTHPROTO;
      serPromptV();
      return;

    case SER_V_AUTHPROTO:
      if (!parseAuthProto(line, serV3.auth)) { Serial.println("Unrecognised protocol."); serPromptV(); return; }
      serMode = SER_V_AUTHPASS;
      serPromptV();
      return;

    case SER_V_AUTHPASS:
      if (line.length() < SNMP_V3_PASS_MIN_LEN || line.length() > V3SECRET_PASS_MAX) {
        Serial.println("Password must be 8-32 characters."); serPromptV(); return;
      }
      strncpy(serV3.authPass, line.c_str(), V3SECRET_PASS_MAX);
      serMode = SER_V_PRIVPROTO;
      serPromptV();
      return;

    case SER_V_PRIVPROTO: {
      String t = line; t.toUpperCase();
      if (t.length() == 0 || t == "AES" || t == "AES128") {
        serV3.priv = SNMP_PRIV_AES128;
        serMode = SER_V_PRIVPASS;
        serPromptV();
      } else if (t == "NONE") {
        serV3.priv = SNMP_PRIV_NONE;
        if (SNMPv3MinSecurity == SNMP_SEC_AUTH_PRIV) {
          Serial.println("Note: this device requires authPriv (SNMPv3MinSecurity), so a user without privacy will be refused.");
        }
        serFinishV();
      } else {
        Serial.println("Unrecognised protocol."); serPromptV();
      }
      return;
    }

    case SER_V_PRIVPASS:
      if (line.length() < SNMP_V3_PASS_MIN_LEN || line.length() > V3SECRET_PASS_MAX) {
        Serial.println("Password must be 8-32 characters."); serPromptV(); return;
      }
      strncpy(serV3.privPass, line.c_str(), V3SECRET_PASS_MAX);
      serFinishV();
      return;
  }
}

////////---------------------------------------   DHCP application   ---------------------------------------////////

// Apply a DHCP response to the runtime config (partial override: only options
// the server returned change the config). Returns true if a network-interface
// setting changed (which requires a save + reboot).
bool applyDhcp(const DHCPConfig& cfg) {
  bool networkChanged = false;

  if (cfg.hasIP && cfg.ip != deviceIP) {
    Serial.print("DHCP: IP changed: "); Serial.print(deviceIP); Serial.print(" -> "); Serial.println(cfg.ip);
    networkChanged = true; deviceIP = cfg.ip;
  }
  if (cfg.hasSubnet && cfg.subnet != deviceSubnet) {
    Serial.print("DHCP: subnet changed: "); Serial.print(deviceSubnet); Serial.print(" -> "); Serial.println(cfg.subnet);
    networkChanged = true; deviceSubnet = cfg.subnet;
  }
  if (cfg.hasGateway && cfg.gateway != deviceGateway) {
    Serial.print("DHCP: gateway changed: "); Serial.print(deviceGateway); Serial.print(" -> "); Serial.println(cfg.gateway);
    networkChanged = true; deviceGateway = cfg.gateway;
  }

  if (cfg.hasHostname) {
    if (cfg.hostnameLen != hostnameLen || memcmp(hostname, cfg.hostname, cfg.hostnameLen) != 0) {
      Serial.print("DHCP: hostname changed: "); Serial.print(hostname); Serial.print(" -> "); Serial.println(cfg.hostname);
    }
    memcpy(hostname, cfg.hostname, cfg.hostnameLen);
    hostname[cfg.hostnameLen] = '\0';
    hostnameLen = cfg.hostnameLen;
  }
  if (cfg.hasCommunity) {
    // Option 231 carries the encrypted (hex) community; decrypt it, cap at 31.
    char decrypted[COMMUNITY_MAX_LEN + 1];
    uint8_t decLen = decryptCommunity(COMMUNITY_KEY, cfg.community, cfg.communityLen, decrypted, COMMUNITY_MAX_LEN);
    if (decLen != communityLen || memcmp(community, decrypted, decLen) != 0) {
      // Print only the new ENCRYPTED value, never the cleartext community.
      Serial.print("DHCP: community changed -> "); Serial.println(cfg.community);
    }
    memcpy(community, decrypted, decLen);
    community[decLen] = '\0';
    communityLen = decLen;
  }
  if (cfg.hasV3User) {
    bool changed = (cfg.v3UserLen != v3UserSecretLen || memcmp(v3UserSecret, cfg.v3User, cfg.v3UserLen) != 0);
    if (changed) {
      // Validate before accepting: a bad value (wrong COMMUNITY_KEY, typo)
      // must not replace working credentials.
      V3UserSecret u;
      if (decryptV3User(COMMUNITY_KEY, cfg.v3User, cfg.v3UserLen, u) &&
          u.auth >= SNMP_AUTH_MD5 && u.auth <= SNMP_AUTH_SHA512 && u.priv <= SNMP_PRIV_AES128) {
        Serial.print("DHCP: SNMPv3 user changed -> '"); Serial.print(u.name); Serial.println("'");
        memcpy(v3UserSecret, cfg.v3User, cfg.v3UserLen);
        v3UserSecret[cfg.v3UserLen] = '\0';
        v3UserSecretLen = cfg.v3UserLen;
      } else {
        Serial.print("DHCP: option "); Serial.print(snmpV3UserOption);
        Serial.println(" could not be decrypted (COMMUNITY_KEY mismatch or corrupt value); ignored");
      }
      memset(&u, 0, sizeof(u));
    }
  }
  if (cfg.hasAuthorizedHosts) {
    bool changed = (cfg.authorizedHostCount != authorizedHostCount);
    if (!changed) {
      for (uint8_t i = 0; i < authorizedHostCount; i++) {
        if (authorizedHosts[i] != cfg.authorizedHosts[i]) { changed = true; break; }
      }
    }
    if (changed) {
      Serial.print("DHCP: authorized hosts changed -> ");
      for (uint8_t i = 0; i < cfg.authorizedHostCount; i++) {
        if (i) Serial.print(", ");
        Serial.print(cfg.authorizedHosts[i]);
      }
      Serial.println();
    }
    authorizedHostCount = cfg.authorizedHostCount;
    for (uint8_t i = 0; i < authorizedHostCount; i++) {
      authorizedHosts[i] = cfg.authorizedHosts[i];
    }
  }

  return networkChanged;
}

////////---------------------------------------   Config dump (verification)   ---------------------------------------////////

// Print the active device configuration so settings can be verified at boot.
// NOTE: the read community and authorized-host list are printed ONLY for bring-up
// verification and should be removed from production output once confirmed.
void printConfig() {
  Serial.println();
  Serial.println("=== Device Configuration ===");
  Serial.print("Firmware: "); Serial.println(FIRMWARE_VERSION);
  if (DHCPControl != DHCP_NEVER && DHCP_VENDOR_CLASS[0] != '\0') {
    Serial.print("DHCP vendor class (option 60): "); Serial.println(DHCP_VENDOR_CLASS);
  }
  Serial.print("Hostname: "); Serial.println(hostname);
  Serial.print("IP:       "); Serial.println(deviceIP);
  Serial.print("Subnet:   "); Serial.println(deviceSubnet);
  Serial.print("Gateway:  "); Serial.println(deviceGateway);

  uint8_t mac[6];
  ETH.macAddress(mac);
  Serial.print("MAC:      ");
  for (int i = 0; i < 6; i++) {
    if (i) Serial.print(':');
    if (mac[i] < 0x10) Serial.print('0');
    Serial.print(mac[i], HEX);
  }
  Serial.println();

  Serial.print("SNMP:     ");
  Serial.println(SNMPVersions == SNMP_V3_ONLY ? "v3 only" :
                 SNMPVersions == SNMP_V1V2C_ONLY ? "v1/v2c only" : "v1/v2c + v3");

  if (SNMP_V1V2C_ENABLED) {
    // Show the community in its encrypted (hex) form, never as cleartext.
    char obfCommunity[2 * COMMUNITY_MAX_LEN + 1];
    encryptCommunity(COMMUNITY_KEY, community, communityLen, obfCommunity, sizeof(obfCommunity));
    Serial.print("Community (encrypted): "); Serial.println(obfCommunity);
  }
  if (SNMP_V3_ENABLED) {
    Serial.print("SNMPv3 engine ID: 0x");
    for (uint8_t i = 0; i < snmpEngineIDLen; i++) Serial.printf("%02X", snmpEngineID[i]);
    Serial.println();
    Serial.print("SNMPv3 engine boots: "); Serial.println(snmp.engineBoots());
    Serial.print("SNMPv3 minimum level: ");
    Serial.println(SNMPv3MinSecurity == SNMP_SEC_AUTH_PRIV ? "authPriv" : "authNoPriv");
    Serial.print("SNMPv3 users ("); Serial.print(snmp.userCount());
    Serial.println(snmpV3FromDhcp ? ", from DHCP option):" : ", compiled):");
    if (snmpV3FromDhcp) {
      V3UserSecret u;
      if (decryptV3User(COMMUNITY_KEY, v3UserSecret, v3UserSecretLen, u)) {
        Serial.printf("  %s  auth=%s  priv=%s\n", u.name, SNMPAgent::authName((SnmpAuthProto)u.auth),
                      SNMPAgent::privName((SnmpPrivProto)u.priv));
      }
      memset(&u, 0, sizeof(u));
    } else {
      for (uint8_t i = 0; i < DEFAULT_SNMPV3_USERS_QTY && i < snmp.userCount(); i++) {
        Serial.printf("  %s  auth=%s  priv=%s\n", DEFAULT_SNMPV3_USERS[i].name,
                      SNMPAgent::authName(DEFAULT_SNMPV3_USERS[i].auth),
                      SNMPAgent::privName(DEFAULT_SNMPV3_USERS[i].priv));
      }
    }
  }
  Serial.print("Authorized hosts ("); Serial.print(authorizedHostCount); Serial.println("):");
  for (uint8_t i = 0; i < authorizedHostCount; i++) {
    Serial.print("  "); Serial.println(authorizedHosts[i]); // TEMP: remove after verification
  }
  Serial.println("===========================");
}

////////---------------------------------------   DHCP orchestration   ---------------------------------------////////

// Global DHCP client (binds UDP 68 once, reused for initial acquire + re-query).
DHCPClient dhcp;

// Last lease duration reported by the server (seconds); used as T1 when
// DHCPQueryInterval == 0.
uint32_t dhcpLeaseTime = 0;
uint32_t dhcpLastQueryMs = 0; // millis() of the last DHCP re-query

bool dhcpHasAllRequired(const DHCPConfig& cfg) {
  return cfg.hasIP && cfg.hasSubnet && cfg.hasGateway &&
         cfg.hasHostname && cfg.hasAuthorizedHosts &&
         (!SNMP_V1V2C_ENABLED || cfg.hasCommunity) &&
         (!SNMP_V3_ENABLED || cfg.hasV3User);
}

void dhcpPrintMissing(const DHCPConfig& cfg) {
  Serial.println("DHCP: response missing required option(s):");
  if (!cfg.hasIP)              Serial.println("  - IP address (yiaddr)");
  if (!cfg.hasSubnet)          Serial.println("  - subnet mask (option 1)");
  if (!cfg.hasGateway)         Serial.println("  - gateway (option 3)");
  if (!cfg.hasHostname)        Serial.println("  - hostname (option 12)");
  if (SNMP_V1V2C_ENABLED && !cfg.hasCommunity) Serial.println("  - read community (option readCommunityOption)");
  if (SNMP_V3_ENABLED && !cfg.hasV3User)       Serial.println("  - SNMPv3 user (option snmpV3UserOption)");
  if (!cfg.hasAuthorizedHosts) Serial.println("  - authorized hosts (option authorizedSNMPOption)");
}

// Perform a DHCP negotiation and apply it. If a network-interface change is
// applied, the prior network config is saved and the device reboots (so this
// function does not return in that case). Returns true if a non-rebooting
// config was applied.
bool dhcpNegotiateAndApply(bool requireAll) {
  DHCPConfig cfg;
  if (!dhcp.negotiate(cfg, 5000)) {
    Serial.println("DHCP: no response");
    return false;
  }

  dhcpLeaseTime = cfg.leaseTime;

  if (requireAll && !dhcpHasAllRequired(cfg)) {
    dhcpPrintMissing(cfg);
    return false;
  }

  IPAddress oldIP = deviceIP, oldSubnet = deviceSubnet, oldGateway = deviceGateway;
  char oldV3[DHCP_MAX_V3USER_SECRET_LEN + 1];
  uint8_t oldV3Len = v3UserSecretLen;
  memcpy(oldV3, v3UserSecret, v3UserSecretLen);
  char oldCommunity[COMMUNITY_MAX_LEN + 1];
  uint8_t oldCommunityLen = communityLen;
  memcpy(oldCommunity, community, communityLen);

  // Hostname / authorized hosts are read by the SNMP task: change them under the lock.
  if (snmpMutex) xSemaphoreTake(snmpMutex, portMAX_DELAY);
  bool networkChanged = applyDhcp(cfg);
  if (snmpMutex) xSemaphoreGive(snmpMutex);

  if (networkChanged) {
    // Only capture the current config as "prior" if it is known-good. If we are
    // already on an unproven config (revert_pending still set), keep the existing
    // prior (the last confirmed-good) rather than overwriting it with a value
    // that was never validated.
    if (!getRevertPending()) {
      priorIP = oldIP; priorSubnet = oldSubnet; priorGateway = oldGateway;
      savePriorNetwork();
    }
    saveConfig();
    setRevertPending(true);
    Serial.println("DHCP: network config changed; rebooting");
    ESP.restart();
    return false; // unreachable
  }

  saveConfig(); // persist non-network changes

  // Push a changed community / SNMPv3 user into the running agent.
  if (snmpEngineIDLen > 0 &&
      (oldV3Len != v3UserSecretLen || memcmp(oldV3, v3UserSecret, oldV3Len) != 0 ||
       oldCommunityLen != communityLen || memcmp(oldCommunity, community, communityLen) != 0)) {
    applySnmpConfig();
  }
  return true;
}

bool sample(void *)


{
    if (measurementInProgress) return true; // Previous cycle still in progress, skip this tick

    if (!requestAuto())
    {
      Serial.println("Error starting auto measurement");
      sampleError = true;
      return true;
    }
    measurementInProgress = true;
    return true; // Leave timer enabled.
}

// Celcius to Farenheit conversion function
int ctof(float x)
{
  return (int)roundf(1.8f * x + 32.0f);
}

// Verify caller is authorized
bool authRequest(IPAddress callerIP)
{
  for (uint8_t i = 0; i < authorizedHostCount; i++)
  {
    if (callerIP == authorizedHosts[i])
    {
      return true;
    }
  }
  return false;
}

// Engine time (seconds since boot) for SNMPv3. 64-bit timer, so no 49-day wrap.
uint32_t engineTimeSec()
{
  return (uint32_t)(esp_timer_get_time() / 1000000LL);
}

// Supply a MIB value to the SNMP agent. Returning false marks the reading as
// unreliable: the agent still returns the value, with error-status genErr
// ("General Failure" in most managers), exactly as the original firmware did.
bool snmpGetValue(uint8_t mibId, SnmpValue& out)
{
  bool sensorOK = !(sampleError || pHumidity == 0 || pHumidity > 100 ||
                    fTemp < -40 || fTemp >= 141 || cTemp < -400 || cTemp >= 601);
  switch (mibId)
  {
    case MIB_SYSDESCR:
      out.type   = SNMP_TYPE_OCTETS;
      out.str    = (const uint8_t*)sysDescrFull;
      out.strLen = sysDescrLen;
      return true;
    case MIB_SYSOBJECTID:
      out.type   = SNMP_TYPE_OID;
      out.oid    = SYS_OBJECT_ID;
      out.oidLen = sizeof(SYS_OBJECT_ID) / sizeof(SYS_OBJECT_ID[0]);
      return true;
    case MIB_UPTIME:   // TimeTicks (1/100 s), wraps like a normal sysUpTime
      out.type = SNMP_TYPE_TIMETICKS;
      out.num  = (uint32_t)((esp_timer_get_time() / 10000) & 0xFFFFFFFF);
      return true;
    case MIB_SYSNAME:
    case MIB_HOSTNAME:
      out.type   = SNMP_TYPE_OCTETS;
      out.str    = (const uint8_t*)hostname;
      out.strLen = hostnameLen;
      return true;
    case MIB_TEMP_C:   // .1 degrees C
      out.type = SNMP_TYPE_INTEGER;
      out.num  = cTemp;
      return sensorOK;
    case MIB_TEMP_F:
      out.type = SNMP_TYPE_INTEGER;
      out.num  = fTemp;
      return sensorOK;
    case MIB_HUMIDITY:
      out.type = SNMP_TYPE_INTEGER;
      out.num  = pHumidity;
      return sensorOK;
  }
  return false;
}

// Derive SNMPv3 keys (slow: ~two 1 MB hash passes per user, so done outside
// the lock) and install them, together with the community, into the agent.
// Uses the DHCP-provisioned user if there is a valid one, else the compiled users.
void applySnmpConfig()
{
  static SnmpV3UserKeys keys[SNMP_V3_MAX_USERS];
  uint8_t keyCount = 0;
  bool fromDhcp = false;
  const char* err = nullptr;

  if (SNMP_V3_ENABLED)
  {
    if (v3UserSecretLen > 0)
    {
      V3UserSecret u;
      if (decryptV3User(COMMUNITY_KEY, v3UserSecret, v3UserSecretLen, u))
      {
        SnmpV3UserConfig c = { u.name, (SnmpAuthProto)u.auth, u.authPass, (SnmpPrivProto)u.priv, u.privPass };
        if (SNMPAgent::localizeUsers(&c, 1, snmpEngineID, snmpEngineIDLen, keys, &err))
        {
          keyCount = 1;
          fromDhcp = true;
        }
      }
      else
      {
        err = "stored option 232 value could not be decrypted";
      }
      memset(&u, 0, sizeof(u));
      if (!fromDhcp)
      {
        Serial.print("SNMPv3: DHCP-provisioned user rejected (");
        Serial.print(err ? err : "invalid");
        Serial.println("); using compiled users");
      }
    }
    if (!fromDhcp)
    {
      if (SNMPAgent::localizeUsers(DEFAULT_SNMPV3_USERS, DEFAULT_SNMPV3_USERS_QTY,
                                   snmpEngineID, snmpEngineIDLen, keys, &err))
      {
        keyCount = DEFAULT_SNMPV3_USERS_QTY;
      }
      else
      {
        Serial.print("SNMPv3: compiled user configuration invalid: ");
        Serial.println(err ? err : "unknown error");
        Serial.println("SNMPv3: no users installed; v3 requests will be refused");
        keyCount = 0;
      }
      for (uint8_t i = 0; i < DEFAULT_SNMPV3_USERS_QTY; i++)
      {
        if (strncmp(DEFAULT_SNMPV3_USERS[i].authPass, "CHANGE-ME", 9) == 0 ||
            (DEFAULT_SNMPV3_USERS[i].privPass && strncmp(DEFAULT_SNMPV3_USERS[i].privPass, "CHANGE-ME", 9) == 0))
        {
          Serial.println("WARNING: SNMPv3 user still has a placeholder CHANGE-ME password!");
          break;
        }
      }
    }
  }

  xSemaphoreTake(snmpMutex, portMAX_DELAY);
  snmp.setCommunity(community, communityLen);
  snmp.installUsers(keys, keyCount);
  snmpV3FromDhcp = fromDhcp;
  xSemaphoreGive(snmpMutex);
  memset(keys, 0, sizeof(keys));
}

void setup() {
  Serial.begin(115200);
  delay(50);

  snmpMutex = xSemaphoreCreateMutex();
  snprintf(sysDescrFull, sizeof(sysDescrFull), "%s v%s%s", SYS_DESCR, FIRMWARE_VERSION, BOARD_DESCR);
  sysDescrLen = strlen(sysDescrFull);

  // Load configuration (compiled defaults, overlaid by valid NVS values).
  loadConfig();

  // Initialize the temp & humidity sensor
  Wire.begin(I2C_SDA, I2C_SCL);
  Wire.setClock(100000);
  if (!sht.begin())
  {
      Serial.println("Error connecting to SHT4x sensor");
      sampleError = true;
  }
  // Make an initial sensor reading while waiting for Ethernet port to negotiate and initialize
  timer.in(1000, sample);

  // Initialize Ethernet
  ETH.begin(ETH_TYPE, ETH_ADDR, ETH_PHY_MDC, ETH_PHY_MDIO, ETH_POWER_PIN, ETH_CLK_MODE);
  while(!ETH.linkUp())
    {
      delay(1000);
    }

  // Configure the network interface per the selected DHCP mode.
  if (DHCPControl == DHCP_NEVER) {
    ETH.config(deviceIP, deviceGateway, deviceSubnet);
  } else {
    dhcp.setCustomOptions(authorizedSNMPOption, readCommunityOption, snmpV3UserOption);
    dhcp.setVendorClass(DHCP_VENDOR_CLASS);
    DHCPClient::printMAC(Serial);
    if (!dhcp.begin()) {
      Serial.println("DHCP: failed to bind UDP port 68");
    }

    // Allow the Ethernet PHY/netif to fully stabilize before the first DHCP
    // DISCOVER. On the ESP32-P4, link-up reports before the MAC is reliably
    // able to transmit, so the first (no-IP) DISCOVER is lost without this.
    delay(30000);

    if (DHCPControl == DHCP_ALWAYS) {
      // Block until every required option is present; log missing options.
      while (!dhcpNegotiateAndApply(true)) {
        delay(DHCP_RETRY_INTERVAL);
      }
      ETH.config(deviceIP, deviceGateway, deviceSubnet);
    } else { // DHCP_IFAVAILABLE
      dhcpNegotiateAndApply(false); // may reboot here if the network config changed
      ETH.config(deviceIP, deviceGateway, deviceSubnet);
    }
  }
  dhcpLastQueryMs = millis();

  // SNMP agent: engine identity (enterprise + MAC), boots counter, users.
  {
    uint8_t mac[6];
    ETH.macAddress(mac);
    snmpEngineID[0] = 0x80 | ((SNMP_ENGINE_ENTERPRISE >> 24) & 0x7F);
    snmpEngineID[1] = (SNMP_ENGINE_ENTERPRISE >> 16) & 0xFF;
    snmpEngineID[2] = (SNMP_ENGINE_ENTERPRISE >> 8) & 0xFF;
    snmpEngineID[3] = SNMP_ENGINE_ENTERPRISE & 0xFF;
    snmpEngineID[4] = 0x03;                       // format: MAC address
    memcpy(snmpEngineID + 5, mac, 6);
    snmpEngineIDLen = 11;
    snmp.setEngine(snmpEngineID, snmpEngineIDLen, nextEngineBoots());
    snmp.enableVersions(SNMP_V1V2C_ENABLED, SNMP_V3_ENABLED);
    snmp.setMinSecurityLevel(SNMPv3MinSecurity);
    snmp.setGetter(snmpGetValue);
    uint64_t seed = ((uint64_t)esp_random() << 32) | esp_random();
    snmp.setSaltSeed(seed);
    applySnmpConfig();
  }

  // Revert monitoring: if the last boot applied a network change, watch for a
  // valid SNMP request within REVERT_TIMEOUT.
  if (DHCPControl == DHCP_IFAVAILABLE && getRevertPending()) {
    revertMonitoring = true;
    revertWindowStartMs = millis();
    Serial.println("Revert monitoring active (30 min window)");
  }

  // Print the active configuration for verification.
  printConfig();

  // Initialize sampling timer
  timer.every(30000, sample); // Take a sensor reading every 30 seconds

  // Begin listening for SNMP requests on UDP port 161
  if (udp.listen(161)) {
    Serial.print("UDP Listening on IP: ");
    Serial.println(ETH.localIP());
    udp.onPacket([](AsyncUDPPacket packet) {
      // Discard broadcast or multicast messages
      if (packet.isBroadcast() || packet.isMulticast()) return;
      // If we're still busy (flooded, or being reconfigured), drop this one;
      // the manager will retry.
      if (xSemaphoreTake(snmpMutex, 0) != pdTRUE) return;

      static uint8_t reply[1472];
      size_t replyLen = 0;
      bool serviced = false;
      // Check the caller's IP before touching any of the payload
      if (authRequest(packet.remoteIP()))
      {
        replyLen = snmp.handle(packet.data(), packet.length(), reply, sizeof(reply),
                               engineTimeSec(), serviced);
        if (replyLen > 0)
        {
          udp.writeTo(reply, replyLen, packet.remoteIP(), packet.remotePort());
        }
      }
      xSemaphoreGive(snmpMutex);

      if (serviced)
      {
        snmpServiced = true;
        Serial.print("SNMP response sent to ");
        Serial.print(packet.remoteIP());
        Serial.print(":");
        Serial.println(packet.remotePort());
      }
    });
  }
}

void loop() {
  handleSerialCommand(); // "G" / "V" commands: generate DHCP option 231 / 232 values (no settings changed)
  timer.tick(); // Temp & humidity sampling

  // Revert monitoring: promote-to-good on first SNMP request, or revert on timeout.
  if (revertMonitoring) {
    if (snmpServiced) {
      priorIP = deviceIP;
      priorSubnet = deviceSubnet;
      priorGateway = deviceGateway;
      savePriorNetwork();
      setRevertPending(false);
      revertMonitoring = false;
      Serial.println("SNMP request serviced; network config promoted to known-good");
    } else if ((millis() - revertWindowStartMs) >= REVERT_TIMEOUT) {
      deviceIP = priorIP;
      deviceSubnet = priorSubnet;
      deviceGateway = priorGateway;
      saveConfig();
      setRevertPending(false);
      Serial.println("No SNMP in revert window; reverting network config and rebooting");
      ESP.restart();
    }
  }

  // Periodic DHCP re-query (IFAVAILABLE / ALWAYS).
  // Re-query at the sooner of DHCPQueryInterval and the lease's renewal time
  // (T1 = 50% of lease), so a short lease can never expire before we re-query.
  if (DHCPControl != DHCP_NEVER) {
    uint32_t intervalMs = 0;
    if (DHCPQueryInterval > 0) {
      intervalMs = DHCPQueryInterval * 1000UL;
    }
    if (dhcpLeaseTime > 0) {
      uint32_t t1Ms = dhcpLeaseTime * 500UL; // standard renewal at 50% of lease
      if (intervalMs == 0 || t1Ms < intervalMs) {
        intervalMs = t1Ms;
      }
    }
    if (intervalMs > 0 && (millis() - dhcpLastQueryMs) >= intervalMs) {
      dhcpLastQueryMs = millis();
      Serial.println("DHCP: re-query");
      dhcpNegotiateAndApply(DHCPControl == DHCP_ALWAYS);
    }
  }

  if (measurementInProgress && autoReady())
  {
    if (sht.getError() == SHT4x_OK)
    {
      float aTemperature = getAutoTemperature();
      float aHumidity = getAutoHumidity();
      fTemp = ctof(aTemperature);                          // Calculate degrees F
      cTemp = (int16_t)roundf(aTemperature * 10.0f);       // SNMP degrees C is an integer in .1 degrees C
      pHumidity = (uint8_t)roundf(aHumidity);

      Serial.print("Temp: ");
      Serial.print(cTemp);
      Serial.print("C, ");
      Serial.print(fTemp);
      Serial.print("F | Humidity: ");
      Serial.println(pHumidity);

      sampleError = false;
    }
    else
    {
      Serial.print("Sensor error: 0x");
      Serial.println(sht.getError(), HEX);
      sampleError = true;
    }
    measurementInProgress = false;
  }
}
