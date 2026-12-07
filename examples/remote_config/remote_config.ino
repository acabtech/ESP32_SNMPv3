/*
 * remote_config — writable scalars (SNMP Set) + typed scalars + system group.
 *
 * Demonstrates the remote-configuration pattern:
 *   .2.2.1.0  appSetpoint        int32, writable via SNMP Set (validated;
 *                                a SET that fails validation is rolled back
 *                                atomically — no partial apply)
 *   .2.2.2.0  appUptimeSeconds   uint32  (Unsigned32/Gauge32)
 *   .2.2.3.0  appFreeHeapBytes   int32
 *   .2.2.4.0  appDeviceLabel     OCTET STRING (read-only getter)
 *
 * Also sets the SNMPv2-MIB system group (sysName/sysContact/sysLocation) so
 * managers label the device meaningfully.
 *
 * Manager sanity check (net-snmp):
 *   snmpset -v3 -l authPriv -u config -a SHA-256 -A auth-passphrase \
 *           -x AES -X priv-passphrase udp:DEVICE_IP:161 \
 *           1.3.6.1.4.1.67018.2.2.1.0 i 2500
 *   # rejected (notWritable):
 *   snmpset ... 1.3.6.1.4.1.67018.2.2.2.0 i 1
 *
 * GPL-3.0 — PT Alat Cerdas Adikarya Bersama, 2026.
 */
#include <Arduino.h>
#include <WiFi.h>
#include <SnmpV3Agent.h>

// Injected at build time from priv/secrets.env (see priv/flash.sh); the
// CHANGE_ME defaults keep the shipped example self-contained.
#ifndef WIFI_SSID
#define WIFI_SSID "CHANGE_ME"
#endif
#ifndef WIFI_PASS
#define WIFI_PASS "CHANGE_ME"
#endif

#define OID_SETPOINT   "1.3.6.1.4.1.67018.2.2.1.0"
#define OID_UPTIME     "1.3.6.1.4.1.67018.2.2.2.0"
#define OID_FREEHEAP   "1.3.6.1.4.1.67018.2.2.3.0"
#define OID_DEVICELABEL "1.3.6.1.4.1.67018.2.2.4.0"

// Writable value, guarded by the setter below. SNMP Set is atomic: when a
// request carries several varbinds, all setters run before anything is
// committed, and a failure rolls the whole request back.
static int32_t g_setpointTenths = 2200;   // 22.0 C, in tenths of a degree

static int32_t getSetpoint() { return g_setpointTenths; }

static bool setSetpoint(int32_t tenths) {
  // Reject out-of-range writes; the manager sees wrongValue and the previous
  // value stays in force (nothing is half-applied).
  if (tenths < 1000 || tenths > 3500) return false;
  g_setpointTenths = tenths;
  Serial.printf("[cfg] setpoint -> %ld\n", (long)tenths);
  return true;
}

static uint32_t getUptime() { return millis() / 1000; }
static int32_t  getFreeHeap() { return (int32_t)ESP.getFreeHeap(); }

// String getter: copy the label into out (cap given), return the octet
// count. Returning a length > cap signals "did not fit" (genErr).
static size_t getLabel(char* out, size_t cap) {
  const char* label = "esp32-demo";
  size_t n = strlen(label);
  if (n >= cap) return cap + 1;
  memcpy(out, label, n);
  return n;
}

void setup() {
  Serial.begin(115200);
  delay(200);

  WiFi.mode(WIFI_STA);
  WiFi.begin(WIFI_SSID, WIFI_PASS);
  while (WiFi.status() != WL_CONNECTED) { delay(400); Serial.print('.'); }
  Serial.printf("\nWi-Fi connected: %s\n", WiFi.localIP().toString().c_str());

  if (!SNMPv3.begin()) {
    Serial.println("[SNMP] agent failed to start (check Wi-Fi/NVS)");
    return;
  }
  SNMPv3.addUser("config", "auth-passphrase", "priv-passphrase");

  SNMPv3.setSystemInfo("ESP32 remote-config demo", "esp32-cfg",
                       "ops@example.com", "lab rack 4");
  SNMPv3.registerScalar(OID_SETPOINT, getSetpoint, setSetpoint);
  SNMPv3.registerUintScalar(OID_UPTIME, getUptime);
  SNMPv3.registerScalar(OID_FREEHEAP, getFreeHeap);
  SNMPv3.registerStringScalar(OID_DEVICELABEL, getLabel);
  Serial.println("[SNMP] agent ready on UDP :161 (authPriv, SHA-256 + AES-128)");
}

void loop() {
  SNMPv3.loop();
  delay(5);
}
