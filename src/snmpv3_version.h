// snmpv3_version.h — library version string, single source for versioned
// defaults (e.g. the sysDescr default in the MIB). Kept as a plain C header
// so both the C core and the Arduino-facing C++ layer can use it.
//
// This file is C, C++ and host-testable; do not add code here.

#ifndef SNMPV3_VERSION_H
#define SNMPV3_VERSION_H

#define SNMPV3_AGENT_VERSION "0.1.6"

#define SNMPV3_AGENT_NAME "ESP32-SNMPv3-Agent"

// Convenience: "ESP32-SNMPv3-Agent 0.1.6" (string-literal concatenation).
#define SNMPV3_AGENT_NAME_VERSION SNMPV3_AGENT_NAME " " SNMPV3_AGENT_VERSION

#endif  // SNMPV3_VERSION_H
