/*
 * async_inform — v3 inform demo that never blocks loop().
 *
 * sendInform() waits up to 5 s for the manager's acknowledgement, which is
 * fine once a minute but unacceptable inside a control loop. This sketch
 * uses sendInformAsync() instead: loop() keeps running at full speed while
 * SNMPv3.loop() retries the inform on the RFC 3416 schedule and reports the
 * outcome via the onInformCompleted() callback.
 *
 *   Button on pin 18 (pull-up) fires one async inform.
 *   Every 60 s the agent dumps its diagnostics (state, counters) to Serial,
 *   which is the first stop when a manager cannot reach the agent.
 *
 * Manager side (PC with net-snmp): informs must be answered, so run a real
 * receiver, e.g. snmptrapd -f -Lo with disableAuthorization yes.
 *
 * GPL-3.0 — PT Alat Cerdas Adikarya Bersama, 2026.
 */
#include <Arduino.h>
#include <WiFi.h>
#include <SnmpV3Agent.h>

#ifndef WIFI_SSID
#define WIFI_SSID "CHANGE_ME"
#endif
#ifndef WIFI_PASS
#define WIFI_PASS "CHANGE_ME"
#endif
#ifndef TRAP_MANAGER_IP
#define TRAP_MANAGER_IP "192.168.1.10"
#endif

#define BTN_PIN 18
#define OID_BTN "1.3.6.1.4.1.67018.2.2.0"

IPAddress TRAP_MANAGER;

// Called from SNMPv3.loop() when an inform finishes (async or blocking).
static void onInformDone(bool acked) {
  Serial.printf("[SNMP] inform %s\n", acked ? "acknowledged" : "TIMED OUT");
}

void setup() {
  Serial.begin(115200);
  delay(200);

  pinMode(BTN_PIN, INPUT_PULLUP);

  WiFi.mode(WIFI_STA);
  WiFi.begin(WIFI_SSID, WIFI_PASS);
  while (WiFi.status() != WL_CONNECTED) { delay(400); Serial.print('.'); }
  Serial.printf("\nWi-Fi connected: %s\n", WiFi.localIP().toString().c_str());

  if (!SNMPv3.begin()) {
    Serial.println("[SNMP] agent failed to start");
    return;
  }
  TRAP_MANAGER.fromString(TRAP_MANAGER_IP);
  SNMPv3.addUser("telemetry", "auth-passphrase", "priv-passphrase");
  SNMPv3.setTrapManager(TRAP_MANAGER);
  SNMPv3.onInformCompleted(onInformDone);
  Serial.println("[SNMP] agent ready — press the button to fire an async inform");
}

void loop() {
  SNMPv3.loop();   // drives the agent AND the pending inform's retries

  static bool last = HIGH;
  bool now = digitalRead(BTN_PIN);
  if (last == HIGH && now == LOW && SNMPv3.informState() == 0) {
    Serial.println("[SNMP] starting async inform (loop() keeps running)");
    // informState() lifecycle: 0 idle, 1 in flight, 2 acked, 3 failed
    if (!SNMPv3.sendInformAsync(OID_BTN, 0, (int32_t)1)) {
      Serial.println("[SNMP] could not start inform");
    }
  }
  last = now;

  // Diagnostics every 60 s: state, users, counters, usmStats.
  static uint32_t lastDump = 0;
  if (millis() - lastDump > 60000) {
    lastDump = millis();
    SNMPv3.printDiagnostics(Serial);
  }
}
