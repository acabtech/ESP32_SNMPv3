// SnmpV3Agent.h — public API for the ESP32-SNMPv3-Agent library
//
// Status: v0.1.6 — the class surface is final for v0.1 and fully implemented
// (BER codec, USM authPriv, MIB tree, agent dispatch, v3 traps/informs). This
// header is what <SnmpV3Agent.h> and the library-name header
// <ESP32-SNMPv3-Agent.h> both expose. See docs/ROADMAP.md for milestone
// status and docs/SUBMISSION.md for Library Manager requirements.
//
// Scope lock (approved by maintainer):
//   • SNMPv3 agent role ONLY (responds to manager polls on UDP :161, sends
//     v3 traps/informs to a configured manager on UDP :162). No manager role,
//     no v1/v2c.
//   • USM security: authPriv only — HMAC-SHA-256 auth (RFC 7860) + AES-128
//     CFB privacy (RFC 3826). All other auth/priv combinations are dropped
//     for v0.1 (RFC 3414 discovery reports still answered unauthenticated,
//     as the protocol requires).
//   • Hardware-accelerated SHA-256 / AES via the ESP32 family crypto engines
//     (through the ESP-IDF mbedtls layer shipped inside arduino-esp32 v3.x).
//
// SPDX-License-Identifier: GPL-3.0
#ifndef SNMPV3AGENT_H
#define SNMPV3AGENT_H

#include <stdint.h>
#include <stddef.h>

#if defined(ARDUINO_ARCH_ESP32)
#include <WiFi.h>
#include <IPAddress.h>
#endif

class Print;   // Arduino Print/Stream (printDiagnostics); fwd-declared

#include "mib/MIB.h"

// --- OID helpers -----------------------------------------------------------
// OIDs are registered as dotted strings, e.g. "1.3.6.1.4.1.67018.1.1.0".
// The library parses them once at registration into 32-bit arc vectors.

// --- Public agent API ------------------------------------------------------
class SnmpV3Agent {
 public:
  // Start the agent: computes engine ID (MAC-derived, RFC 3411 §4 format),
  // reads/increments engineBoots from NVS, restores/advances engineTime,
  // opens the UDP :161 listener. Returns false if radio/NVS unavailable.
  bool begin(uint16_t agentPort = 161);

  // Must be called from loop(); pumps the UDP :161 socket and dispatches
  // requests. Non-blocking, returns in << 1 ms when idle.
  void loop();

  // --- USM users -----------------------------------------------------------
  // Add an authPriv user (SHA-256 + AES-128). Passphrases must be >= 8
  // characters (RFC 3414 §11.2). Localized keys are derived at add-time
  // using the local engine ID; call AFTER begin(). Returns false on invalid
  // arguments or if the user table is full (v0.1: max 4 users).
  bool addUser(const char* username,
               const char* authPassphrase,
               const char* privPassphrase);

  // Override the MAC-derived engine ID (hex string, 5..32 octets, RFC 3411
  // §4 rules apply). Returns false on malformed input. Must be called before
  // begin() — changing the engine ID invalidates all localized keys.
  bool setEngineId(const char* engineIdHex);

  // Set the SNMPv2-MIB system group strings (sysDescr, sysName, sysContact,
  // sysLocation; the leaf OIDs are 1.3.6.1.2.1.1.{1,5,4,6}.0). Pass NULL to
  // keep the current value of a string. May be called before or after
  // begin(); values are served and (sysContact/sysName/sysLocation) also
  // writable via SNMP Set. sysDescr defaults to
  // "ESP32-SNMPv3-Agent " SNMPV3_AGENT_VERSION.
  void setSystemInfo(const char* sysDescr, const char* sysName,
                     const char* sysContact, const char* sysLocation);

  // --- MIB registration ----------------------------------------------------
  // Register a scalar (signed 32-bit). Getter is invoked synchronously the
  // moment the varbind is built; keep it fast / non-blocking (return a
  // cached sensor reading, do NOT read the sensor inside the getter).
  bool registerScalar(const char* oid, int32_t (*getter)(void));

  // Scalar with write access (SNMP Set). Setter returns true on accept.
  bool registerScalar(const char* oid,
                      int32_t (*getter)(void),
                      bool (*setter)(int32_t value));

  // Read-only scalars of the SNMPv2-SMI application types (the library
  // encodes the proper wire type per registration):
  //   registerUintScalar  -> Unsigned32 / Gauge32 (BER 0x42)
  //   registerCounter32   -> Counter32            (BER 0x41)
  //   registerTimeTicks   -> TimeTicks            (BER 0x43)
  //   registerStringScalar-> OCTET STRING         (BER 0x04)
  // Getters follow the same contract as registerScalar(): invoked
  // synchronously when the varbind is built; keep them fast / non-blocking.
  // The String getter copies its payload into out (cap given) and returns
  // the octet count; if the value does not fit, return a length > cap and
  // the GET fails with genErr.
  bool registerUintScalar(const char* oid, uint32_t (*getter)(void));
  bool registerCounter32(const char* oid, uint32_t (*getter)(void));
  bool registerTimeTicks(const char* oid, uint32_t (*getter)(void));
  bool registerStringScalar(const char* oid,
                            size_t (*getter)(char* out, size_t cap));

  // EXPERIMENTAL (v0.1 stretch): columnar table at baseOid. Cell(row, col)
  // returns column col (0-based) of table row `row`; rows() returns current
  // row count. Instance = row + 1.
  bool registerTable(const char* baseOid,
                     size_t (*rows)(void),
                     int32_t (*cell)(size_t row, size_t col));

  // --- v3 notifications (traps/informs) ------------------------------------
  // Target NMS for traps/informs (UDP :162 by default).
  void setTrapManager(IPAddress ip, uint16_t port = 162);
  // Send a v3 trap for the given OID (instance optional). Fire-and-forget;
  // sent authPriv as the first registered user. Returns true when the
  // datagram was handed to the network stack. The value overloads append
  // one value varbind named `oid` (int32 or OCTET STRING), overriding the
  // automatic "current registered value" varbind for that OID.
  bool sendTrap(const char* oid, uint32_t instance = 0);
  bool sendTrap(const char* oid, uint32_t instance, int32_t value);
  bool sendTrap(const char* oid, uint32_t instance, const char* value);
  // Send a v3 inform: waits for the NMS Response PDU, retrying per RFC 3416
  // (max 3 retries / 5 s total). Returns true when acknowledged. The value
  // overloads behave like sendTrap's.
  // NOTE: blocks loop() for up to 5 s while awaiting the acknowledgement.
  // For sketches that cannot afford the pause, use sendInformAsync().
  bool sendInform(const char* oid, uint32_t instance = 0);
  bool sendInform(const char* oid, uint32_t instance, int32_t value);
  bool sendInform(const char* oid, uint32_t instance, const char* value);

  // --- per-user notifications ----------------------------------------------
  // The no-username overloads above send as the FIRST registered user.
  // These variants send as the named user instead (the manager must have
  // that user's credentials, e.g. a read-only user for traps). Returns
  // false when the username is not registered. Generic traps can be sent
  // per-user via sendTrap(username, "1.3.6.1.6.3.1.1.5.x").
  bool sendTrap(const char* username, const char* oid, uint32_t instance = 0);
  bool sendTrap(const char* username, const char* oid, uint32_t instance,
                int32_t value);
  bool sendTrap(const char* username, const char* oid, uint32_t instance,
                const char* value);
  bool sendInform(const char* username, const char* oid,
                  uint32_t instance = 0);
  bool sendInform(const char* username, const char* oid, uint32_t instance,
                  int32_t value);
  bool sendInform(const char* username, const char* oid, uint32_t instance,
                  const char* value);

  // --- non-blocking inform ---------------------------------------------------
  // Start an inform WITHOUT blocking: builds and sends the first attempt and
  // arms the retry state machine; loop() then drives resends and completion
  // (ack detection on the notification socket, RFC 3416 retry schedule).
  // Returns false when another inform is still in flight (only one at a
  // time), the username is unknown, or the datagram could not be built/sent.
  bool sendInformAsync(const char* oid, uint32_t instance = 0);
  bool sendInformAsync(const char* oid, uint32_t instance, int32_t value);
  bool sendInformAsync(const char* oid, uint32_t instance, const char* value);
  bool sendInformAsync(const char* username, const char* oid,
                       uint32_t instance = 0);
  bool sendInformAsync(const char* username, const char* oid,
                       uint32_t instance, int32_t value);
  bool sendInformAsync(const char* username, const char* oid,
                       uint32_t instance, const char* value);

  // Inform lifecycle, reported by informState():
  //   0 = idle (no async inform started yet)
  //   1 = in flight (awaiting ack / retrying)
  //   2 = last async inform acknowledged
  //   3 = last async inform failed (no ack within 5 s / not sent)
  // While an inform is in flight, the blocking sendInform() returns false
  // immediately rather than corrupting the pending one.
  int informState();

  // Optional completion callback, invoked from loop() when an inform
  // finishes: acked == true when the NMS acknowledged it. Fires for
  // blocking and async informs alike. Pass NULL to remove.
  void onInformCompleted(void (*callback)(bool acked));

  // --- standard (generic) traps ---------------------------------------------
  // Zero-payload generic traps from SNMPv2-MIB (1.3.6.1.6.3.1.1.5.x).
  // Every manager recognises these out of the box.
  bool sendColdStart();             // .1 — RFC 3418 coldStart
  bool sendWarmStart();             // .2 — RFC 3418 warmStart
  bool sendAuthenticationFailure(); // .5 — RFC 3418 authenticationFailure

  // --- diagnostics -----------------------------------------------------------
  // Snapshot of the debug counters (packets in/out, drops, parse errors,
  // auth failures, time-window rejections, traps/informs sent, inform
  // acks/timeouts). Cheap — read whenever you like.
  // usmStats (wrongDigests, notInTimeWindows, ...) are additionally served
  // as regular MIB objects (1.3.6.1.6.3.15.1.1.x.0).
  struct AgentCounters_t {          // mirrors src/agent/AgentCore.h
    uint32_t inPkts, outResponses, droppedPkts, parseErrors;
    uint32_t authFailures, notInTimeWindows;
    uint32_t trapsSent, informsSent, informAcks, informTimeouts;
  };
  AgentCounters_t counters();

  // Human-readable dump of engine + state + counters (Serial etc.). Useful
  // first stop when a manager cannot reach the agent.
  void printDiagnostics(Print& p);

  // --- introspection --------------------------------------------------------
  uint32_t engineBoots();  // current value of snmpEngineBoots
  uint8_t  engineIdLen();
  // 0 = stopped, 1 = listening, 2 = run, 3 = error
  uint8_t  state();
  bool     connected();    // Wi-Fi + UDP socket healthy

 private:
  // Notification builders shared by the public overloads (username NULL =
  // first registered user; value may be NULL).
  bool sendTrap(const char* username, const char* oid, uint32_t instance,
                const MibValue* value);
  bool sendInform(const char* username, const char* oid, uint32_t instance,
                  const MibValue* value);
  bool sendInformAsync(const char* username, const char* oid,
                       uint32_t instance, const MibValue* value);
};

// Process-wide singleton, Arduino style (like `WiFi`, `Serial2`).
extern SnmpV3Agent SNMPv3;

#endif  // SNMPV3AGENT_H