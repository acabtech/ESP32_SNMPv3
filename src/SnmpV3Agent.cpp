// SnmpV3Agent.cpp — the agent: Arduino layer over the host-testable core (M2).
//
// Owns everything hardware-adjacent:
//   • UDP :161 socket (WiFiUDP, non-blocking pump)
//   • engine ID (MAC-derived, RFC 3411 §4 local format; override supported)
//   • NVS persistence of snmpEngineBoots (store_esp32.cpp)
//   • key localization at addUser() time
// All protocol logic lives in the host-tested core:
//   src/agent/AgentCore.c (request gate + dispatch), src/mib/MIB.c,
//   src/ber/BER.c, src/usm/USM.c.
//
// SPDX-License-Identifier: GPL-3.0
#include "SnmpV3Agent.h"

#include <string.h>

#include "agent/AgentCore.h"
#include "ber/BER.h"
#include "mib/MIB.h"
#include "usm/USM.h"
#include "usm/store.h"

#if defined(ARDUINO_ARCH_ESP32)
#include <WiFiUdp.h>
#include <esp_mac.h>

extern const AgentStore SNMPV3_ESP_STORE;   // store_esp32.cpp
static const AgentStore* s_store = &SNMPV3_ESP_STORE;
#else
// Host builds of this translation unit (none today — the host suite links
// AgentCore.c directly) would need a store; keep a placeholder.
static AgentStore s_dummyStore = {0, 0};
static const AgentStore* s_store = &s_dummyStore;
#endif

static AgentState s_state;
static bool       s_begun = false;
static uint32_t   s_upStartMs = 0;
static bool       s_storeOk = false;

#if defined(ARDUINO_ARCH_ESP32)
static WiFiUDP s_udp;          // agent listener (requests)
static WiFiUDP s_trapUdp;      // outbound notifications (M3)
static IPAddress s_trapIp;
static uint16_t s_trapPort = 162;
static bool     s_trapBound = false;   // s_trapUdp bound to an ephemeral port
static uint32_t s_msgIdCounter = 0;    // outgoing notification msgID source
static AgentInform s_inform;           // pending inform (retry state machine)
static AgentUser* s_informUser = NULL; // user the pending inform is sent as
static int  s_informLifecycle = 0;     // informState(): 0 idle/1 flight/2 ack/3 fail
static void (*s_informCb)(bool acked) = NULL;  // onInformCompleted target
// Shared receive scratch for the async pump and the blocking wait: the two
// never run at the same time (blocking informs pump inline), so one buffer
// serves both. Sized to AGENT_MAX_MSG exactly — agentInformAck rejects
// Responses larger than that, so there is no reason to over-allocate.
static uint8_t s_informRbuf[AGENT_MAX_MSG];
// Armed (to pumpInform) by startInform(). Indirection is deliberate: with a
// plain call from loop(), the whole inform machinery (retry state machine,
// ack verifier, scratch buffer, ~3 KB) would be linked — and its statics
// retained — in EVERY sketch, including trap-only ones where it is never
// used. Sketches that never send informs keep all of it garbage-collected.
static void (*s_informPump)(void) = NULL;
static void pumpInform();              // defined with the notification code
#endif

// engine ID override (setEngineId before begin)
static uint8_t  s_engineIdOverride[32];
static size_t   s_engineIdOverrideLen = 0;

// --- system hooks (MIB <-> agent state glue) --------------------------------

static uint32_t hook_sysUpTime(void) {
  return (millis() - s_upStartMs) / 10;   // TimeTicks: hundredths of seconds
}

static const uint8_t* hook_engineId(void)      { return s_state.engineId; }
static size_t         hook_engineIdLen(void)   { return s_state.engineIdLen; }
static uint32_t       hook_engineBoots(void)   { return s_state.clock.boots; }
static uint32_t       hook_engineTime(void)    { return s_state.clock.time; }
static uint32_t       hook_engineMaxMsg(void)  { return s_state.maxMessageSize; }
static uint32_t       hook_usmStat(size_t i)   { return s_state.stats[i]; }

// --- engine ID helpers ------------------------------------------------------

// RFC 3411 §4: locally defined engineID = <128|len><octets>; MAC-derived
// variant used here: 0x80, 0x06, <6 MAC octets>.
static bool deriveEngineIdFromMac(uint8_t* out, size_t* outLen) {
#if defined(ARDUINO_ARCH_ESP32)
  uint8_t mac[6];
  esp_read_mac(mac, ESP_MAC_WIFI_STA);
  out[0] = 0x80;
  out[1] = 6;
  memcpy(out + 2, mac, 6);
  *outLen = 8;
  return true;
#else
  (void)out; (void)outLen;
  return false;
#endif
}

// --- public API -------------------------------------------------------------

bool SnmpV3Agent::begin(uint16_t agentPort) {
  if (s_begun) return true;

  uint8_t engineId[32];
  size_t engineIdLen = 0;
  if (s_engineIdOverrideLen != 0) {
    // Explicit override this session: use it and persist it so the identity
    // (and all localized keys) survives the next reboot (docs/DESIGN.md).
    memcpy(engineId, s_engineIdOverride, s_engineIdOverrideLen);
    engineIdLen = s_engineIdOverrideLen;
    if (s_store->saveEngineId == NULL ||
        !s_store->saveEngineId(engineId, engineIdLen)) {
      return false;
    }
  } else if (s_store->loadEngineId &&
             s_store->loadEngineId(engineId, sizeof engineId, &engineIdLen)) {
    // A persisted override from a previous boot — reuse it unchanged.
  } else if (!deriveEngineIdFromMac(engineId, &engineIdLen)) {
    // no MAC source (e.g., host build) — refuse rather than run unidentifiable
    return false;
  }

  // RFC 3414 §2.3: boots is persistent and incremented once per boot.
  // A missing value (first boot / NVS erase) starts at 0 and is still saved,
  // so the key is created and later reboots resume from it.
  uint32_t boots = 0;
  if (!agentNextBoots(s_store, &boots)) {
    s_storeOk = false;
    return false;
  }
  s_storeOk = true;

  if (agentInit(&s_state, engineId, engineIdLen, boots, millis(),
                AGENT_MAX_MSG) != 0)
    return false;
  s_upStartMs = millis();

  MibSystemHooks hooks;
  memset(&hooks, 0, sizeof hooks);
  hooks.sysUpTime = hook_sysUpTime;
  hooks.engineId = hook_engineId;
  hooks.engineIdLen = hook_engineIdLen;
  hooks.engineBoots = hook_engineBoots;
  hooks.engineTime = hook_engineTime;
  hooks.engineMaxMessage = hook_engineMaxMsg;
  hooks.usmStat = hook_usmStat;
  mibSetSystemHooks(&hooks);
  if (mibRegisterSystem() < 0) return false;

#if defined(ARDUINO_ARCH_ESP32)
  if (!s_udp.begin(agentPort)) return false;
#endif

  s_begun = true;
  return true;
}

void SnmpV3Agent::loop() {
  if (!s_begun) return;
#if defined(ARDUINO_ARCH_ESP32)
  // Non-blocking pump: at most one datagram per call keeps loop() << 1 ms
  // when idle and bounds worst-case latency at one loop() period under load.
  static uint8_t rx[AGENT_MAX_MSG + 64];
  static uint8_t tx[AGENT_MAX_MSG + 64];
  int n = s_udp.parsePacket();
  if (n > 0) {
    if ((size_t)n <= sizeof rx) {
      s_udp.read(rx, n);
      size_t outLen = 0;
      int res = agentProcess(&s_state, rx, (size_t)n, millis(),
                             tx, sizeof tx, &outLen);
      if (res == AGENT_RESPONSE && outLen > 0) {
        s_udp.beginPacket(s_udp.remoteIP(), s_udp.remotePort());
        s_udp.write(tx, outLen);
        s_udp.endPacket();
      }
      // AGENT_NO_RESPONSE / AGENT_ERR_DROP: silence (RFC 3412 reportable=0)
    }
    s_udp.clear();
  }

  // Pending async inform: check for the manager's ack, apply the retry
  // schedule, and deliver the completion callback when it finishes.
  if (s_informPump) s_informPump();
#endif
}

bool SnmpV3Agent::addUser(const char* username,
                          const char* authPassphrase,
                          const char* privPassphrase) {
  if (!s_begun) return false;   // engine ID must exist to localize keys
  if (username == NULL || authPassphrase == NULL || privPassphrase == NULL)
    return false;
  size_t nameLen = strlen(username);
  size_t authLen = strlen(authPassphrase);
  size_t privLen = strlen(privPassphrase);
  // RFC 3414 §11.2: passphrases >= 8 octets; practical cap 64.
  if (nameLen == 0 || nameLen >= AGENT_NAME_MAX) return false;
  if (authLen < 8 || authLen > 64 || privLen < 8 || privLen > 64) return false;

  uint8_t authKu[SNMPV3_SHA256_KEY];
  uint8_t privKu[SNMPV3_SHA256_KEY];
  if (usmKeyLocalize((const uint8_t*)authPassphrase, authLen,
                     s_state.engineId, s_state.engineIdLen, authKu) < 0)
    return false;
  if (usmKeyLocalize((const uint8_t*)privPassphrase, privLen,
                     s_state.engineId, s_state.engineIdLen, privKu) < 0)
    return false;
  // RFC 3826 §3.1.2.1: AES key = first 16 octets of the localized priv key.
  return agentAddUser(&s_state, username, authKu, privKu) >= 0;
}

bool SnmpV3Agent::setEngineId(const char* engineIdHex) {
  if (s_begun) return false;   // must precede begin()
  if (engineIdHex == NULL) return false;
  size_t hexLen = strlen(engineIdHex);
  if (hexLen < 10 || hexLen > 64 || (hexLen % 2) != 0) return false;  // 5..32 octets
  size_t octets = hexLen / 2;
  for (size_t i = 0; i < octets; i++) {
    uint8_t hi = (uint8_t)((engineIdHex[2 * i]     <= '9')
                               ? engineIdHex[2 * i] - '0'
                               : (engineIdHex[2 * i] | 0x20) - 'a' + 10);
    uint8_t lo = (uint8_t)((engineIdHex[2 * i + 1] <= '9')
                               ? engineIdHex[2 * i + 1] - '0'
                               : (engineIdHex[2 * i + 1] | 0x20) - 'a' + 10);
    if (hi > 15 || lo > 15) return false;
    s_engineIdOverride[i] = (uint8_t)((hi << 4) | lo);
  }
  s_engineIdOverrideLen = octets;
  return true;
}

void SnmpV3Agent::setSystemInfo(const char* sysDescr, const char* sysName,
                                const char* sysContact,
                                const char* sysLocation) {
  mibSetSystemText(sysDescr, sysName, sysContact, sysLocation);
}

bool SnmpV3Agent::registerScalar(const char* oid, int32_t (*getter)(void)) {
  if (oid == NULL || getter == NULL) return false;
  return mibRegisterInt32(oid, getter, NULL) >= 0;
}

bool SnmpV3Agent::registerScalar(const char* oid,
                                 int32_t (*getter)(void),
                                 bool (*setter)(int32_t value)) {
  if (oid == NULL || getter == NULL) return false;
  return mibRegisterInt32(oid, getter, setter) >= 0;
}

bool SnmpV3Agent::registerUintScalar(const char* oid,
                                     uint32_t (*getter)(void)) {
  if (oid == NULL || getter == NULL) return false;
  return mibRegisterUint32(oid, getter) >= 0;
}

bool SnmpV3Agent::registerCounter32(const char* oid,
                                    uint32_t (*getter)(void)) {
  if (oid == NULL || getter == NULL) return false;
  return mibRegisterCounter32(oid, getter) >= 0;
}

bool SnmpV3Agent::registerTimeTicks(const char* oid,
                                    uint32_t (*getter)(void)) {
  if (oid == NULL || getter == NULL) return false;
  return mibRegisterTimeTicks(oid, getter) >= 0;
}

bool SnmpV3Agent::registerStringScalar(const char* oid,
                                       size_t (*getter)(char* out, size_t cap)) {
  if (oid == NULL || getter == NULL) return false;
  return mibRegisterOctets(oid, getter) >= 0;
}

bool SnmpV3Agent::registerTable(const char* baseOid,
                                size_t (*rows)(void),
                                int32_t (*cell)(size_t row, size_t col)) {
  if (baseOid == NULL || rows == NULL || cell == NULL) return false;
  uint32_t arcs[MIB_ARCS_MAX];
  int n = mibParseOid(baseOid, arcs, MIB_ARCS_MAX);
  if (n < 0 || (size_t)n >= MIB_ARCS_MAX) return false;
  return mibRegisterTableBase(arcs, (size_t)n, rows, cell) >= 0;
}

void SnmpV3Agent::setTrapManager(IPAddress ip, uint16_t port) {
#if defined(ARDUINO_ARCH_ESP32)
  s_trapIp = ip;
  s_trapPort = port;
#else
  (void)ip; (void)port;
#endif
}

#if defined(ARDUINO_ARCH_ESP32)
// Bind the outbound notification socket once (ephemeral source port, so the
// manager's Response to an inform comes back to us).
static bool ensureTrapSocket() {
  if (s_trapBound) return true;
  if (!s_trapUdp.begin(0)) return false;
  s_trapBound = true;
  return true;
}

// Parse "oid" (+ optional instance), and build a v3 notification datagram for
// `user`. `value` (may be NULL) is appended as an extra value varbind named
// `oid`, overriding any registered current value.
// Returns the message length, or 0 on failure.
static size_t buildNotification(const char* oid, uint32_t instance,
                                const MibValue* value, const AgentUser* user,
                                uint8_t pduTag, uint32_t msgId, uint32_t reqId,
                                uint8_t* out, size_t cap) {
  if (oid == NULL || user == NULL) return 0;
  uint32_t arcs[BER_OID_MAX_ARCS];
  int n = mibParseOid(oid, arcs, BER_OID_MAX_ARCS);
  if (n < 0) return 0;
  if (instance != 0) {
    if ((size_t)n >= BER_OID_MAX_ARCS) return 0;
    arcs[n++] = instance;
  }
  size_t outLen = 0;
  if (agentBuildNotification(&s_state, user, pduTag, msgId, reqId,
                             arcs, (size_t)n, hook_sysUpTime(), millis(),
                             value, out, cap, &outLen) < 0)
    return 0;
  return outLen;
}

// Resolve the notification source user: NULL = first registered user,
// otherwise look the name up in the agent's user table.
static AgentUser* resolveUser(const char* username) {
  if (username == NULL) return s_state.nUsers ? &s_state.users[0] : NULL;
  return agentFindUser(&s_state, username);
}

// Arm the inform retry state machine and send the first attempt. Remembers
// WHICH user it was sent as, so the ack can be MAC-verified with the right
// key. Shared by the blocking sendInform() and sendInformAsync().
static bool startInform(const char* username, const char* oid,
                         uint32_t instance, const MibValue* value) {
  if (!s_begun || !ensureTrapSocket()) return false;
  if (s_inform.active) return false;      // one inform in flight at a time
  AgentUser* user = resolveUser(username);
  if (user == NULL) return false;
  uint8_t msg[AGENT_MAX_MSG + 64];
  uint32_t msgId = ++s_msgIdCounter;
  size_t msgLen = buildNotification(oid, instance, value, user,
                                    BER_TAG_INFORM_REQ, msgId, msgId,
                                    msg, sizeof msg);
  // AgentCore.h: msg must fit the retry buffer (AGENT_MAX_MSG) exactly —
  // a truncated retry copy would be an invalid datagram (#55).
  if (msgLen == 0 || msgLen > AGENT_MAX_MSG) return false;
  if (agentInformStart(&s_inform, msg, msgLen, msgId, msgId, millis()) != 0)
    return false;
  s_informUser = user;
  s_informLifecycle = 1;                  // in flight
  s_informPump = pumpInform;              // arm the loop() pump
  s_trapUdp.beginPacket(s_trapIp, s_trapPort);
  s_trapUdp.write(msg, msgLen);
  s_trapUdp.endPacket();
  return true;
}

// Record how an inform ended: diagnostic counters, lifecycle, callback.
static void informFinish(bool acked) {
  s_informLifecycle = acked ? 2 : 3;
  if (acked) s_state.counters.informAcks++;
  else s_state.counters.informTimeouts++;
  if (s_informCb) s_informCb(acked);
}

// Drive a pending async inform one step from loop(): check the notification
// socket for the manager's Response, then apply the RFC 3416 retry schedule.
static void pumpInform() {
  if (!s_inform.active) return;
  int rn = s_trapUdp.parsePacket();
  // Bound by the ARRAY, never a pointer alias: sizeof on a uint8_t* is the
  // pointer size (4), which would discard every real ack (#65).
  if (rn > 0 && (size_t)rn <= sizeof s_informRbuf) {
    s_trapUdp.read(s_informRbuf, rn);
    if (agentInformAck(&s_inform, &s_state, s_informUser,
                       s_informRbuf, (size_t)rn)) {
      s_trapUdp.clear();
      informFinish(true);
      return;
    }
    s_trapUdp.clear();
  } else if (rn > 0) {
    // Oversized datagram: never an ack (agentInformAck rejects lengths >
    // AGENT_MAX_MSG anyway), but it must be consumed — an unconsumed packet
    // stays queued and parsePacket() keeps returning it, stalling the state
    // machine until the retry budget runs out (#56).
    s_trapUdp.clear();
  }
  int t = agentInformTick(&s_inform, millis());
  if (t == 1) {
    s_trapUdp.beginPacket(s_trapIp, s_trapPort);
    s_trapUdp.write(s_inform.msg, s_inform.msgLen);
    s_trapUdp.endPacket();
  } else if (t < 0) {
    informFinish(false);
  }
}
#endif

bool SnmpV3Agent::sendTrap(const char* oid, uint32_t instance) {
  return sendTrap((const char*)NULL, oid, instance, (const MibValue*)NULL);
}

// Generic traps (SNMPv2-MIB, 1.3.6.1.6.3.1.1.5.x): no payload varbinds.
bool SnmpV3Agent::sendColdStart() {
  return sendTrap("1.3.6.1.6.3.1.1.5.1");
}

bool SnmpV3Agent::sendWarmStart() {
  return sendTrap("1.3.6.1.6.3.1.1.5.2");
}

bool SnmpV3Agent::sendAuthenticationFailure() {
  return sendTrap("1.3.6.1.6.3.1.1.5.5");
}

bool SnmpV3Agent::sendTrap(const char* oid, uint32_t instance, int32_t value) {
  MibValue v;
  v.type = MIB_T_INT32;
  v.u32 = (uint32_t)value;
  return sendTrap((const char*)NULL, oid, instance, &v);
}

bool SnmpV3Agent::sendTrap(const char* oid, uint32_t instance,
                           const char* value) {
  if (value == NULL)
    return sendTrap((const char*)NULL, oid, instance, (const MibValue*)NULL);
  MibValue v;
  size_t n = strlen(value);
  if (n > MIB_OCTETS_MAX) return false;
  v.type = MIB_T_OCTETS;
  memcpy(v.octets, value, n);
  v.octetsLen = n;
  return sendTrap((const char*)NULL, oid, instance, &v);
}

bool SnmpV3Agent::sendTrap(const char* username, const char* oid,
                           uint32_t instance) {
  return sendTrap(username, oid, instance, (const MibValue*)NULL);
}

bool SnmpV3Agent::sendTrap(const char* username, const char* oid,
                           uint32_t instance, int32_t value) {
  MibValue v;
  v.type = MIB_T_INT32;
  v.u32 = (uint32_t)value;
  return sendTrap(username, oid, instance, &v);
}

bool SnmpV3Agent::sendTrap(const char* username, const char* oid,
                           uint32_t instance, const char* value) {
  if (value == NULL)
    return sendTrap(username, oid, instance, (const MibValue*)NULL);
  MibValue v;
  size_t n = strlen(value);
  if (n > MIB_OCTETS_MAX) return false;
  v.type = MIB_T_OCTETS;
  memcpy(v.octets, value, n);
  v.octetsLen = n;
  return sendTrap(username, oid, instance, &v);
}

bool SnmpV3Agent::sendTrap(const char* username, const char* oid,
                           uint32_t instance, const MibValue* value) {
#if defined(ARDUINO_ARCH_ESP32)
  if (!s_begun || !ensureTrapSocket()) return false;
  AgentUser* user = resolveUser(username);
  if (user == NULL) return false;
  uint8_t msg[AGENT_MAX_MSG + 64];
  uint32_t msgId = ++s_msgIdCounter;
  size_t msgLen = buildNotification(oid, instance, value, user,
                                    BER_TAG_TRAP_V2, msgId, msgId,
                                    msg, sizeof msg);
  // Reject rather than transmit a datagram that exceeds the agent's own
  // declared msgMaxSize (AGENT_MAX_MSG): receivers enforcing it would drop
  // it silently and fire-and-forget traps give the caller no signal (#60).
  if (msgLen == 0 || msgLen > AGENT_MAX_MSG) return false;
  s_trapUdp.beginPacket(s_trapIp, s_trapPort);
  s_trapUdp.write(msg, msgLen);
  return s_trapUdp.endPacket() == 1;   // fire-and-forget
#else
  (void)username; (void)oid; (void)instance; (void)value;
  return false;
#endif
}

bool SnmpV3Agent::sendInform(const char* oid, uint32_t instance) {
  return sendInform((const char*)NULL, oid, instance, (const MibValue*)NULL);
}

bool SnmpV3Agent::sendInform(const char* oid, uint32_t instance,
                             int32_t value) {
  MibValue v;
  v.type = MIB_T_INT32;
  v.u32 = (uint32_t)value;
  return sendInform((const char*)NULL, oid, instance, &v);
}

bool SnmpV3Agent::sendInform(const char* oid, uint32_t instance,
                             const char* value) {
  if (value == NULL)
    return sendInform((const char*)NULL, oid, instance, (const MibValue*)NULL);
  MibValue v;
  size_t n = strlen(value);
  if (n > MIB_OCTETS_MAX) return false;
  v.type = MIB_T_OCTETS;
  memcpy(v.octets, value, n);
  v.octetsLen = n;
  return sendInform((const char*)NULL, oid, instance, &v);
}

bool SnmpV3Agent::sendInform(const char* username, const char* oid,
                             uint32_t instance) {
  return sendInform(username, oid, instance, (const MibValue*)NULL);
}

bool SnmpV3Agent::sendInform(const char* username, const char* oid,
                             uint32_t instance, int32_t value) {
  MibValue v;
  v.type = MIB_T_INT32;
  v.u32 = (uint32_t)value;
  return sendInform(username, oid, instance, &v);
}

bool SnmpV3Agent::sendInform(const char* username, const char* oid,
                             uint32_t instance, const char* value) {
  if (value == NULL)
    return sendInform(username, oid, instance, (const MibValue*)NULL);
  MibValue v;
  size_t n = strlen(value);
  if (n > MIB_OCTETS_MAX) return false;
  v.type = MIB_T_OCTETS;
  memcpy(v.octets, value, n);
  v.octetsLen = n;
  return sendInform(username, oid, instance, &v);
}

bool SnmpV3Agent::sendInform(const char* username, const char* oid,
                             uint32_t instance, const MibValue* value) {
#if defined(ARDUINO_ARCH_ESP32)
  // Arm the retry state machine and send the first attempt; then wait for
  // the manager's Response inline (RFC 3416 §3.2.5): pump the notification
  // socket, resend on the retry schedule, give up at 5 s.
  // NOTE: blocks loop() for up to AGENT_INFORM_TOTAL_MS — use
  // sendInformAsync() when that is unacceptable.
  if (!startInform(username, oid, instance, value)) return false;
  for (;;) {
    int rn = s_trapUdp.parsePacket();
    // Shared with pumpInform (never concurrent); bound by the array, not a
    // pointer alias (#65/#70).
    if (rn > 0 && (size_t)rn <= sizeof s_informRbuf) {
      s_trapUdp.read(s_informRbuf, rn);
      if (agentInformAck(&s_inform, &s_state, s_informUser,
                         s_informRbuf, (size_t)rn)) {
        s_trapUdp.clear();
        informFinish(true);
        return true;
      }
      s_trapUdp.clear();
    } else if (rn > 0) {
      // Oversized datagram: consume and discard (see pumpInform, #56) so it
      // doesn't stay queued ahead of a valid manager Response.
      s_trapUdp.clear();
    }
    int t = agentInformTick(&s_inform, millis());
    if (t == 1) {
      s_trapUdp.beginPacket(s_trapIp, s_trapPort);
      s_trapUdp.write(s_inform.msg, s_inform.msgLen);
      s_trapUdp.endPacket();
    } else if (t < 0) {
      informFinish(false);
      return false;
    }
    delay(1);
  }
#else
  (void)username; (void)oid; (void)instance; (void)value;
  return false;
#endif
}

bool SnmpV3Agent::sendInformAsync(const char* oid, uint32_t instance) {
  return sendInformAsync((const char*)NULL, oid, instance,
                         (const MibValue*)NULL);
}

bool SnmpV3Agent::sendInformAsync(const char* oid, uint32_t instance,
                                  int32_t value) {
  MibValue v;
  v.type = MIB_T_INT32;
  v.u32 = (uint32_t)value;
  return sendInformAsync((const char*)NULL, oid, instance, &v);
}

bool SnmpV3Agent::sendInformAsync(const char* oid, uint32_t instance,
                                  const char* value) {
  if (value == NULL)
    return sendInformAsync((const char*)NULL, oid, instance,
                           (const MibValue*)NULL);
  MibValue v;
  size_t n = strlen(value);
  if (n > MIB_OCTETS_MAX) return false;
  v.type = MIB_T_OCTETS;
  memcpy(v.octets, value, n);
  v.octetsLen = n;
  return sendInformAsync((const char*)NULL, oid, instance, &v);
}

bool SnmpV3Agent::sendInformAsync(const char* username, const char* oid,
                                  uint32_t instance) {
  return sendInformAsync(username, oid, instance, (const MibValue*)NULL);
}

bool SnmpV3Agent::sendInformAsync(const char* username, const char* oid,
                                  uint32_t instance, int32_t value) {
  MibValue v;
  v.type = MIB_T_INT32;
  v.u32 = (uint32_t)value;
  return sendInformAsync(username, oid, instance, &v);
}

bool SnmpV3Agent::sendInformAsync(const char* username, const char* oid,
                                  uint32_t instance, const char* value) {
  if (value == NULL)
    return sendInformAsync(username, oid, instance, (const MibValue*)NULL);
  MibValue v;
  size_t n = strlen(value);
  if (n > MIB_OCTETS_MAX) return false;
  v.type = MIB_T_OCTETS;
  memcpy(v.octets, value, n);
  v.octetsLen = n;
  return sendInformAsync(username, oid, instance, &v);
}

bool SnmpV3Agent::sendInformAsync(const char* username, const char* oid,
                                  uint32_t instance, const MibValue* value) {
#if defined(ARDUINO_ARCH_ESP32)
  // Arm the state machine and send the first attempt; loop() (via
  // pumpInform()) drives resends and completion from here on.
  if (!startInform(username, oid, instance, value)) return false;
  return true;
#else
  (void)username; (void)oid; (void)instance; (void)value;
  return false;
#endif
}

int SnmpV3Agent::informState() {
  return s_informLifecycle;
}

void SnmpV3Agent::onInformCompleted(void (*callback)(bool acked)) {
  s_informCb = callback;
}

uint32_t SnmpV3Agent::engineBoots() { return s_state.clock.boots; }

uint8_t SnmpV3Agent::engineIdLen() { return (uint8_t)s_state.engineIdLen; }

uint8_t SnmpV3Agent::state() {
  if (!s_begun) return 0;
#if defined(ARDUINO_ARCH_ESP32)
  return !s_storeOk ? 3 : (WiFi.status() == WL_CONNECTED ? 2 : 1);
#else
  return !s_storeOk ? 3 : 1;
#endif
}

bool SnmpV3Agent::connected() {
#if defined(ARDUINO_ARCH_ESP32)
  return s_begun && WiFi.status() == WL_CONNECTED;
#else
  return s_begun;
#endif
}

SnmpV3Agent::AgentCounters_t SnmpV3Agent::counters() {
  AgentCounters_t c;
  c.inPkts            = s_state.counters.inPkts;
  c.outResponses      = s_state.counters.outResponses;
  c.droppedPkts       = s_state.counters.droppedPkts;
  c.parseErrors       = s_state.counters.parseErrors;
  c.authFailures      = s_state.counters.authFailures;
  c.notInTimeWindows  = s_state.counters.notInTimeWindows;
  c.trapsSent         = s_state.counters.trapsSent;
  c.informsSent       = s_state.counters.informsSent;
  c.informAcks        = s_state.counters.informAcks;
  c.informTimeouts    = s_state.counters.informTimeouts;
  return c;
}

void SnmpV3Agent::printDiagnostics(Print& p) {
  static const char* kStateName[] = {"stopped", "listening", "run", "error"};
  uint8_t st = state();
  p.println(F("== SNMPv3 agent diagnostics =="));
  p.print(F("state: "));
  p.print(st);
  p.print(F(" ("));
  p.print(kStateName[st]);
  p.print(F(")   connected: "));
  p.println(connected() ? F("yes") : F("no"));

  p.print(F("engineID ("));
  p.print(engineIdLen());
  p.print(F(" octets): "));
  for (size_t i = 0; i < s_state.engineIdLen; i++) {
    if (s_state.engineId[i] < 0x10) p.print('0');
    p.print(s_state.engineId[i], HEX);
  }
  p.println();
  p.print(F("engineBoots: "));
  p.print(s_state.clock.boots);
  p.print(F("   engineTime: "));
  p.print(s_state.clock.time);
  p.print(F(" s   maxMessageSize: "));
  p.println(s_state.maxMessageSize);

  p.print(F("users ("));
  p.print(s_state.nUsers);
  p.println(F("):"));
  for (size_t i = 0; i < s_state.nUsers; i++) {
    p.print(F("  ["));
    p.print(i);
    p.print(F("] "));
    p.println(s_state.users[i].name);
  }

  AgentCounters_t c = counters();
  p.println(F("counters:"));
  p.print(F("  inPkts="));          p.print(c.inPkts);
  p.print(F(" outResponses="));     p.print(c.outResponses);
  p.print(F(" droppedPkts="));      p.print(c.droppedPkts);
  p.print(F(" parseErrors="));      p.println(c.parseErrors);
  p.print(F("  authFailures="));    p.print(c.authFailures);
  p.print(F(" notInTimeWindows=")); p.println(c.notInTimeWindows);
  p.print(F("  trapsSent="));       p.print(c.trapsSent);
  p.print(F(" informsSent="));      p.print(c.informsSent);
  p.print(F(" informAcks="));       p.print(c.informAcks);
  p.print(F(" informTimeouts="));   p.println(c.informTimeouts);
  p.println(F("usmStats (also served as 1.3.6.1.6.3.15.1.1.x.0):"));
  p.print(F("  unsupportedSecLevels=")); p.print(s_state.stats[0]);
  p.print(F(" notInTimeWindows="));      p.print(s_state.stats[1]);
  p.print(F(" unknownUserNames="));      p.println(s_state.stats[2]);
  p.print(F("  unknownEngineIDs="));     p.print(s_state.stats[3]);
  p.print(F(" wrongDigests="));          p.print(s_state.stats[4]);
  p.print(F(" decryptionErrors="));      p.println(s_state.stats[5]);
  p.print(F("inform lifecycle: "));
  p.println(informState());
}

// Process-wide singleton, Arduino style (like `WiFi`, `Serial2`).
SnmpV3Agent SNMPv3;