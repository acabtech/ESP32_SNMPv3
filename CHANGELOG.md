# Changelog

All notable changes to ESP32-SNMPv3-Agent. Format: Keep a Changelog 1.1.

## [Unreleased]

### Fixed
- **SET rejected non-minimal INTEGER encodings (#79).** `decodeMibValue()`
  accepted redundant leading sign octets (e.g. `02 03 00 00 01` for 1) that
  `berDecodeInt32()` rejects, so the same bytes were valid on the SET path
  and malformed on the message path. SET now applies the same minimality
  rule.
- **Malformed noPriv msgData counted as a parse error (#78).** The
  unencrypted msgData length guard dropped the datagram without
  incrementing `parseErrors`, unlike the priv branch and every other
  malformed-input site. Defensive: that branch is behind the authPriv-only
  security gate today, but the counter treatment stays consistent if the
  gate changes.
- **Inform acknowledgements require authPriv (#77).** `agentInformAck()`
  only checked the auth flag, so an authNoPriv response could acknowledge
  an authPriv inform. Informs are always sent authPriv and RFC 3412 §7.1
  requires the response to use the same security level; a downgraded reply
  is now rejected as a non-ack.
- **Large request varbinds are echoed by reference in error responses
  (#76).** Error responses re-encoded each request value TLV into the
  per-varbind MIB scratch buffer, so a request value larger than that made
  encoding fail and the authenticated SET was silently dropped instead of
  answered with `wrongType`. The response varbind now points at the
  original TLV in the request plaintext; no extra buffer.
- **GetBulk sends tooBig instead of silently truncating at 32 varbinds
  (#86).** The repeater loop stopped when the fixed output array was full
  with no error indication, making managers misalign repeating columns and
  end walks early. A repetition still due now sets `SNMP_ERR_TOO_BIG`; an
  exactly-full response on the last requested repetition stays `noError`.
- **Unencodable responses answer with tooBig instead of being dropped
  (#87).** If a valid request's response failed to encode, assemble, or fit
  the negotiated size, the packet was silently dropped and the manager
  timed out. The agent now retries once as the empty-varbind tooBig PDU.
- **`berDecodeUint32` rejects negative INTEGER content (#88).** A malformed
  signed INTEGER with the high bit set in a 1-4 octet body was
  reinterpreted as a large unsigned value. `subidDecode` likewise rejects a
  redundant leading `0x80` (X.690 §8.19.2), so each OID has one wire form.
- **The ESP32 NVS store rejects an oversized engineId instead of
  truncating it (#89).** `getBytes` caps at `cap`, so a too-long stored
  value looked like an exact fit and a truncated engine ID (a different
  security identity) was accepted. The stored length is now checked first.

## [0.1.7] — 2026-12-14

Robustness release closing 9 tracker issues (#55, #56, #57, #60, #61, #62,
#63, #65, #70). Fixes only; one C-core API signature tightened (agentInit).
No new features and no Arduino-facing API changes.

### Fixed
- **Inform ack receive loops used `sizeof` on a pointer (#65, #70).** Both
  `pumpInform()` and the blocking `sendInform()` compared the received
  datagram length against `sizeof rbuf` where `rbuf` was a `uint8_t*` alias
  of `s_informRbuf` — i.e. 4 bytes on ESP32, not the 1500-byte buffer. Every
  real manager Response failed the guard and was discarded as "oversized",
  so informs could never be acknowledged on target (blocking always timed
  out; async always ended in `informState() == 3`). The pointer aliases are
  gone; both sites read into and bound by the `s_informRbuf` array itself.
  Host tests could not see this: both sites live inside
  `#if defined(ARDUINO_ARCH_ESP32)`.
- **`agentInit` now validates instead of clipping (#62).** Returns `int`
  (0 ok / -1 on NULL or empty engine ID, or engineIdLen > 32) and fails
  rather than silently clipping — a clipped engine ID would be a *different*
  security identity (discovery, localized keys, RFC 3414 §2.3) than the one
  the caller provided. The Arduino wrapper's `begin()` already validated and
  now also checks the return. **C-core users**: `agentInit` changed from
  `void` to `int`; callers that ignore the return are unaffected.
- **`agentInformStart` rejects oversized messages (#55).** Returned error
  (`-1`) instead of silently truncating the retry copy to `AGENT_MAX_MSG` —
  a truncated copy would be an invalid (BER/MAC-broken) datagram
  retransmitted on every retry. `startInform` in the Arduino layer checks
  the built length up front and propagates the failure.
- **AES decrypt failures are counted and reported (#61).** Malformed
  privParams or an undecryptable message now increments
  `usmStatsDecryptionErrors` (+ the `parseErrors` diagnostic mirror) and,
  for reportable messages, sends the RFC 3414 §3.2.7 decryptionError Report
  — matching the sibling auth-failure and timeliness gates.
- **Malformed scopedPDU counts as a parse error (#63).** The scopedPDU
  decode failure path increments `parseErrors` (the `droppedPkts` outcome
  is handled by the `agentProcess` wrapper), honouring the documented
  invariant that a malformed datagram shows up in both. Covered in practice
  by the post-decrypt-garbage path (`decodeIncomingPdu`), which subsumes it.
- **`sendTrap` rejects datagrams over the agent's msgMaxSize (#60).** A
  built notification larger than `AGENT_MAX_MSG` returns `false` instead of
  transmitting a datagram the agent itself would drop; fire-and-forget
  traps previously gave receivers no recourse.
- **Oversized datagrams are drained in the inform receive loops (#56).**
  Both `pumpInform()` and the blocking `sendInform()` consume (and discard)
  datagrams larger than the receive buffer, so an oversized packet queued
  on the notification socket can no longer stall the retry state machine
  until timeout — a valid manager Response behind it is processed.
- **Exactly-full GETBULK responses are accepted (#57).** RFC 3416 §4.2.3
  requires `tooBig` only when the response *would exceed* the limit; the
  previous `nvbOut == AGENT_MAX_VBS` check returned tooBig with an empty
  varbind list for a response that fills the array exactly.

### Tests
Host suite grew from 2,927 to 2,951 checks (agentInit rejection matrix,
wrong-priv-key decrypt garbage, empty-ciphertext decryptionError Report,
exactly-full GETBULK, oversized `agentInformStart` rejection). A new
`makeRequestKey` helper encrypts the scopedPDU with an arbitrary key — the
only way to reach the post-decrypt garbage paths with a valid MAC, since
the MAC covers the whole message.

## [0.1.6] — 2026-12-07

Feature release on top of 0.1.5: non-blocking informs, per-user
notifications and agent diagnostics. No breaking API changes; all
additions are new methods or overloads.

### Added
- **Non-blocking inform.** `sendInformAsync()` arms the (already
  host-tested) retry state machine and returns immediately; `loop()` — via
  `SNMPv3.loop()` — drives resends on the RFC 3416 schedule and ack
  detection on the notification socket. Completion is polled with
  `informState()` (0 idle / 1 in flight / 2 acked / 3 failed) or pushed via
  `onInformCompleted(void (*)(bool acked))`. Only one inform can be in
  flight at a time; the blocking `sendInform()` now returns `false` while
  one is pending instead of corrupting it. `examples/async_inform`
  demonstrates the pattern.
- **Per-user notifications.** `sendTrap` / `sendInform` /
  `sendInformAsync` accept an optional `username` first argument and send
  as that registered user (secParams userName + localized keys); the
  no-username overloads keep the previous behaviour (first registered
  user). Returns `false` for an unknown user. Generic traps can be sent
  per-user via `sendTrap(username, "1.3.6.1.6.3.1.1.5.x")`.
- **Agent diagnostics.** A debug counter set in the agent state — packets
  in / responses out / dropped / parse errors / auth failures /
  not-in-time-window rejections / traps sent / informs sent / inform acks /
  inform timeouts — exposed via `counters()` and a human-readable
  `printDiagnostics(Print&)` dump (state, users, engine, counters,
  usmStats). Counters live in the C core (`agentProcess()` and
  `agentBuildNotification()`), are zero-cost on the wire, and are covered
  by host tests.

### Changed
- **RAM-neutral for trap-only sketches (ESP32-S2 matters).** The async
  inform pump is armed lazily: `loop()` dispatches through a function
  pointer that `startInform()` sets, so sketches that never send informs
  garbage-collect the entire inform machinery (retry state, ack verifier,
  receive scratch — about 3 KB that a plain `loop()` call would have
  retained on every sketch). Likewise `agentInformAck()` reuses the
  request-path scratch buffers (`s_pdu`/`s_plain`/`s_vbs`) instead of
  owning ~12 KB of separate statics. Net cost for sketches that do not
  send notifications or informs: the 40-byte counter struct. Sketches
  using async/blocking informs pay ~2.9 KB (one shared receive buffer plus
  inform state) — measured on esp32s2, the tightest target.
- `tests/host`: section summaries in `test_agent.c` now print per-section
  deltas (they were cumulative snapshots, which inflated the v0.1.5 total).
  True totals: 2,897 checks at v0.1.5 → 2,927 checks at v0.1.6 (13 counter
  checks in the agent suite, 17 in the notify suite: per-user source and
  notification counters).

## [0.1.5] — 2026-12-07

Feature release on top of 0.1.4: the public API now exposes MIB value
types, system-group text and payload-bearing / standard traps. No breaking
API changes; all additions are new methods or overloads.

### Added
- **Typed scalar registration.** `registerUintScalar` (Unsigned32/Gauge32),
  `registerCounter32`, `registerTimeTicks`, `registerStringScalar`
  (OCTET STRING) — the C core already typed leaves as SNMPv2-SMI
  application types, but the public API only exposed signed int32. The
  Octets getter copies into the leaf buffer and signals non-fit with a
  length > cap (GET fails with genErr). One shared closure pool serves all
  scalar types (same 8 B/slot footprint — no dram0 growth on ESP32-S2).
- **`setSystemInfo()`.** Fill in the SNMPv2-MIB system group (sysDescr,
  sysName, sysContact, sysLocation) from the sketch; NULL keeps the current
  value. Default sysDescr now carries the library version
  (`ESP32-SNMPv3-Agent 0.1.5`, from the new `src/snmpv3_version.h` single
  version source).
- **Trap/inform value overloads.** `sendTrap(oid, instance, value)` and
  `sendInform(oid, instance, value)` append one value varbind named `oid`
  (int32 or OCTET STRING), overriding the automatic registered-value
  lookup; `agentBuildNotification()` gained the corresponding optional
  `explicitValue` parameter.
- **Generic trap helpers.** `sendColdStart()`, `sendWarmStart()`,
  `sendAuthenticationFailure()` — the zero-payload standard notifications
  (SNMPv2-MIB 1.3.6.1.6.3.1.1.5.{1,2,5}).

### Changed
- `examples/remote_config` demonstrates the remote-configuration pattern:
  writable int32 scalar with a validating setter (atomic SET + rollback),
  typed read-only scalars, and `setSystemInfo()`.
- Host suite grew from 2,959 to 2,985 checks (typed registrations, system
  text selectivity, trap value overloads, generic traps).

## [0.1.4] — 2026-12-06

Patch release: correctness and hardening fixes on top of 0.1.3; no API
changes. (Also includes fixes merged after the `v0.1.3` tag.)

### Fixed
- **BER hardening.** Bounds-check BER length octets; reject MIB table
  bases without a row; size BER OID and varbind buffers for the maximum arc
  count (#18, #20); require output capacity before writing the first two
  OID arcs (#36); accept a 5-octet `0x00`-prefixed unsigned INTEGER form
  (#37); reject first-subidentifier overflow (#38); reject OID subidentifier
  values that overflow `uint32` (#41); avoid signed-shift UB; keep
  request-ids for multi-varbind requests.
- **MIB.** Return the post-sort leaf index after registration (#17); reject
  `NULL` getters in `mibRegisterCtx` (#22); bound scans/copies in MIB
  setters, incl. `mibSetSystemText` off-by-one (#23, #24); reject MIB table
  bases without a row; `mibNext()` no longer skips rows across multiple
  dynamic tables; match tables by longest registered base prefix (#43);
  report `noSuchInstance` for OIDs nested under dynamic table rows (#47).
- **Agent.** `begin()` fails when startup persistence (engineBoots /
  engineID) cannot be saved (#19, #21); bound `agentAddUser` name handling
  (#23); constant-time comparison for USM HMAC verification (#35); make
  SET atomic — snapshot all values before applying any, roll back on any
  error including post-commit read-back/encode failure (#42, #49);
  `tooBig` when GETBULK output exceeds varbind capacity (#48); enforce
  authPriv-only, atomic SET, accept inform-ACK varbinds.
- **USM / crypto (ESP32 backend).** Check `mbedtls_aes_setkey_enc/dec`
  and `mbedtls_aes_crypt_ecb` returns, leave output untouched on failure,
  abort with `USM_ERR_CRYPTO` (#44); `crypto_sha256_*` return `int`, check
  all mbedTLS SHA-256 returns, propagate `USM_ERR_CRYPTO` (#46);
  constant-time MAC verify.

### Changed
- **Memory layout for ESP32-S2.** `MIB_ARCS_MAX` 64 → 32,
  `MIB_MAX_LEAVES` 64 → 32; `minimal_authpriv` links on ESP32-S2
  (`dram0_0_seg` no longer overflows) and classic ESP32 (#45). Wire-level
  `BER_OID_MAX_ARCS` (64) unchanged.
- Version bump 0.1.3 → 0.1.4 in `library.properties`; header comments
  updated.

## [0.1.3] — 2026-11-05

### Added (documentation site)
- Searchable MkDocs Material documentation site at
  <https://acabtech.github.io/ESP32_SNMPv3/>, deployed to GitHub Pages by
  `.github/workflows/docs.yml`.
- `scripts/docs.py` stages `docs/` plus the root, `src/`, and `tests/` READMEs
  into one tree and rewrites cross-repo links, so the site and GitHub stay in
  sync without duplicated Markdown.
- `docs/interop/index.md`: landing page for the Zabbix, Home Assistant, and
  net-snmp runbooks.

### Fixed
- **Persist `snmpEngineBoots` on the first boot.** `begin()` only saved the
  counter when loading it succeeded, so on a factory-fresh or erased-NVS
  device the key was never created and `engineBoots` stayed 1 forever,
  breaking RFC 3414 timeliness across power cycles and pinning `state()` to
  error. The load/increment/save sequence is now a host-tested core helper,
  [`agentNextBoots()`](src/agent/AgentCore.c), which treats a missing value as
  0, always saves, and clamps to the RFC 3414 maximum (2147483647).
- **Correct `Preferences::putUInt()` success check.** `store_save_boots_esp32()`
  compared the return value to `1`, but arduino-esp32 v3.x returns the number
  of bytes written (`4`). The comparison now matches
  `sizeof(uint32_t)`, so a successful NVS write no longer reports the store as
  failed.
- **`mibNext()` across multiple dynamic tables.** The winning table candidate
  was discarded (`best = NULL`) as soon as it was found, letting each later
  table overwrite it, and `candLen` was not reset per table. GETNEXT/GETBULK
  walks now compare candidates against a dedicated winner and reset the
  per-table candidate length, so earlier tables' rows are no longer skipped.
  Regression tests register two live tables around an empty one and walk
  across the boundaries.

## [0.1.2] — 2026-11-01

### Fixed (Arduino Library Manager submission)
- `library.properties`: `url=` now points at the actual repository
  (`https://github.com/acabtech/ESP32_SNMPv3`). The previous value
  (`.../esp32-snmpv3-agent`) returned 404 to arduino-lint (LP042), which would
  have blocked Library Manager acceptance. This is the reason for the 0.1.2
  release: the v0.1.1 tag carried the broken URL.
- Added [`src/ESP32-SNMPv3-Agent.h`](src/ESP32-SNMPv3-Agent.h), a forwarding
  header whose filename matches `name=` in `library.properties`, clearing the
  arduino-lint LS008 best-practice warning.
- `library.properties`: added `includes=SnmpV3Agent.h` so IDEs resolve the
  public API header explicitly.

### Added (submission tooling + docs)
- `docs/SUBMISSION.md`: the end-to-end Library Manager checklist — registry
  requirements, pre-flight lint/tests, release tagging, the exact
  `arduino/library-registry` pull request, post-acceptance verification, and
  common rejection causes.
- CI lint job now runs `arduino-lint --library-manager submit` instead of
  `--library-manager false`, so the Library Manager acceptance rules (including
  the `url=` check) gate every push/PR.
- Corrected the release process in `CONTRIBUTING.md` and `docs/ROADMAP.md`:
  there is no `arduino-cli lib publish` subcommand; submission is a pull
  request (or web form) against `arduino/library-registry`.

### Fixed (examples)
- `examples/dht22_telemetry` and `examples/trap_notification` now guard
  their Wi-Fi credentials / trap-manager IP with `#ifndef`, matching
  `minimal_authpriv`, so the documented `priv/flash.sh` `-D` build-time
  injection works without macro-redefinition warnings.
- Removed stale "(M0 scaffold)" / "core not built yet" startup messages from
  the examples; a `begin()` failure now reports "check Wi-Fi/NVS".

### Documentation (this rev)
- `README.md`: install section now states that the Library Manager
  submission is pending and offers `arduino-cli lib install --git-url` as the
  works-today path; documents both `<SnmpV3Agent.h>` and
  `<ESP32-SNMPv3-Agent.h>` as equivalent public headers.
- `docs/GETTING-STARTED.md`: same install guidance and the
  `ESP32-SNMPv3-Agent` library-folder name.
- `src/README.md`: module table includes the new forwarding header and links
  the submission guide.
- `docs/DESIGN.md`: open item now confirms the public repository
  (`acabtech/ESP32_SNMPv3`) and lists the registry PR / soak as the only
  outstanding work.
- `docs/ROADMAP.md`: M4 exit criteria reflect the local `v0.1.2` tag and the
  remaining push + registry PR.
- `tests/host/README.md`: documents the current 2,783-check suite.

## [0.1.1] — 2026-10-24

### Added (hardware test tooling, 2026-10-24)
- `tests/hardware/serial_capture.py`: configurable USB-serial console
  capture (port/baud/duration/expect, optional reset) for on-device tests.
- `priv/` (gitignored): machine-local secrets + scripts. `priv/secrets.env`
  holds Wi-Fi, SNMPv3, board, and Zabbix credentials; `priv/flash.sh`
  injects the Wi-Fi SSID/passphrase at build time via `-D` (the example now
  guards `WIFI_SSID`/`WIFI_PASS` with `#ifndef`), `priv/poll.sh` drives the
  pysnmp checker, and `priv/zbx_setup.py` registers the host + items in
  Zabbix 8.0 via the API (Bearer-token auth, SNMP interface `interfaceid`).

### Verified (Zabbix 8.0 interop, 2026-10-24)
- ESP32-S3 (N16R8) answers SNMPv3 authPriv (SHA-256 + AES-128) from both the
  build host and the Zabbix VM across the IoT VLAN boundary; Zabbix 8.0
  collects `app.uptime` / `app.freeheap` with no errors.

### Fixed (on-device hardware validation, 2026-10-24)
- `src/usm/crypto_esp32.c`: `crypto_sha256_init()` called
  `mbedtls_sha256_init()` but never `mbedtls_sha256_starts()`, so the
  incremental SHA-256 ran from a zeroed state (no IV loaded). Every
  localized key and HMAC computed on real silicon was therefore wrong, and
  the agent rejected all authenticated requests with `usmStatsWrongDigests`
  (surfaced to the manager as "Wrong SNMP PDU digest"). Found by the first
  on-device interop test (ESP32-S3 N16R8, pysnmp 6.2.6 authPriv); fixed by
  calling `mbedtls_sha256_starts(m, 0)` in `crypto_sha256_init()`. The host
  suite (which links `crypto_soft`) could not catch this — the device-only
  crypto seam is now validated on hardware.

## [0.1.0] — 2026-10-23

### Changed
- Example and app OIDs now live under the granted **IANA PEN 67018**
  (`enterprises.67018` = `1.3.6.1.4.1.67018`, PT Alat Cerdas Adikarya
  Bersama) — the placeholder enterprise number is gone from src, examples,
  docs, and tests; the wire oracles were regenerated accordingly.

### Added (M3 — notifications, this rev)
- `src/agent/AgentCore.c`: `agentBuildNotification()` builds authPriv v3
  Trap/Inform messages (varbind list = sysUpTime.0, snmpTrapOID.0, payload);
  the `AgentInform` retry state machine (`agentInformStart`/`Tick`/`Ack`)
  implements RFC 3416 §3.2.5 ack/retry — max 3 retries within a 5 s budget.
- `src/SnmpV3Agent.cpp`: `sendTrap()` (fire-and-forget) and `sendInform()`
  (bounded blocking wait for the manager Response) wired to the UDP :162
  notification socket; `setTrapManager()` target honoured.
- `tests/host/test_notify.c`: trap/inform construction (MAC + CFB verify),
  retry timing, and acknowledgement matching (matching / wrong request-id /
  tampered MAC).

### Added (M2 — agent engine)
- `src/agent/AgentCore.c`: request gate + dispatch — discovery reports, and
  Get/GetNext/GetBulk/Set with RFC 3412 error/exception OIDs.
- MIB tree (`src/mib/MIB.c`): SNMPv2-MIB + SNMPv3-MIB subsets, app OIDs,
  lexicographic instance ordering (`mibArcCmp`).
- NVS persistence (`src/usm/store.h` + `store_esp32.cpp`): snmpEngineBoots
  and the engineID override survive reboots via the ESP32 `Preferences`
  wrapper (RFC 3414 §2.3).
- `tests/host`: agent + store suites (boot counter, engineID round-trip,
  dispatch error paths).

### Added (M1 — BER codec + USM core, host-tested)
- `src/ber/BER.c`: full codec (lengths, INTEGER, OID, varbinds, PDU,
  scopedPDU, v3 message envelope) — bounds-checked encode + decode.
- `src/usm/USM.c`: SHA-256 passphrase hashing & key localization
  (RFC 7860 §9.3), HMAC-SHA-256 (RFC 2104/7860), AES-128-CFB with
  RFC 3826 IV (boots‖time‖salt), securityParameters serialization,
  timeliness ±150 s window.
- `src/usm/crypto.h` crypto seam + `crypto_esp32.c` mbedtls backend
  (hardware SHA-256/AES on ESP32/S2/S3; on-device cross-check in M2).
- Host test suite (`tests/host`): 2600+ checks passing — SHA-256/AES
  primitives, BER fuzz + known answers, USM vectors against
  pysnmp 6.2.6 / hashlib / cryptography oracles, full authPriv message
  verify (MAC + decrypt + dispatch). CI `host-tests` job enabled.
- `tests/host/vgen/gen_vectors.py` oracle generator (K-tables, S-boxes,
  vectors, wire samples) with self-checking BER encoder.

### Added (M0 — repository scaffold)
- Public API surface (`src/SnmpV3Agent.h`): begin/loop, addUser (authPriv,
  SHA-256 + AES-128), setEngineId, registerScalar (RO/RW), registerTable
  (experimental), setTrapManager, sendTrap/sendInform, engineBoots.
- Module interfaces: `ber/BER.h` (ASN.1 BER), `usm/USM.h` (RFC 3414/7860/3826
  keys + crypto + timeliness), `mib/MIB.h` (managed-object tree).
- Examples: `dht22_telemetry`, `minimal_authpriv`, `trap_notification`.
- Interop runbooks: Zabbix, Home Assistant, net-snmp; `pysnmp_check.py`
  checker script; host-test plan.
- CI: `arduino-lint` (specification compliance) on push/PR; gated
  `compile-examples` workflow (esp32/esp32s3/esp32s2).
- Metapackage: library.properties, LICENSE (GPL-3.0), keywords, README,
  DESIGN/ROADMAP/BACKGROUND docs.

### Security model (v0.1, locked)
- SNMPv3 only, agent role only, USM authPriv only (HMAC-SHA-256 + AES-128).
- engineBoots/engineTime persisted via NVS; replay msgID cache; RFC 3414
  discovery report exchange.

### Removed (this rev — ESP32 compile gate)
- `src/SNMPv3.cpp` (corrupted JSON, not C++) and `src/SNMPv3.h` (unused
  alternate API) — abandoned "First attempt" leftovers that broke the
  arduino-cli ESP32 build. All three examples now compile on
  `esp32`, `esp32s3`, and `esp32s2`.

### Fixed (this rev — CI compile gate + warnings)
- `src/usm/store_esp32.c` → `store_esp32.cpp`: the NVS store uses the C++
  `Preferences` API and failed the ESP-side compile gate as C
  (`Preferences.h: error: unknown type name 'class'`). Renamed so the
  Arduino build compiles it as C++ (linkage stays `extern "C"` via store.h).
- `src/mib/MIB.c`: removed unused `properPrefix` (`-Wunused-function`).
- `src/SnmpV3Agent.cpp`: `WiFiUDP::flush()` → `clear()` (deprecated in
  arduino-esp32 v3.x).

### Added (M4 — ship)
- `docs/GETTING-STARTED.md`: the single end-to-end guide — flash → poll
  (net-snmp) → Zabbix → Home Assistant → traps → troubleshooting, with the
  DHT22 capstone demo (BOM, wiring, OIDs) folded in. Links to the interop
  runbooks for per-manager deep dives.
- `tests/interop/mock_agent.py`: a runnable pysnmp `CommandResponder` that
  mimics the board's OIDs (`1.3.6.1.4.1.67018.*`) with the same authPriv
  user, so Zabbix/Home Assistant configs can be validated **without
  hardware**.
- `CONTRIBUTING.md`: finalized with testing instructions, PR checklist,
  release process, and license note.
- `README.md`: Library Manager badge, "Why SNMPv3 authPriv?" rationale,
  hardware table, three-call quick example, and a documentation index;
  status table updated (M4 marked 🟡 repo-side landed).
- `library.properties`: registry-ready metadata verified (name, version,
  author, sentence, paragraph, category, url, architectures, license).
- `docs/DESIGN.md`: scope lock items 7–9 updated (SPDX `GPL-3.0-only`,
  capstone kit, registry standards).

### Fixed (M4 — docs + tooling)
- `docs/ROADMAP.md`: M4 exit criteria clarified; M3 soak noted as
  hardware-gated and deferred.
- `README.md`: fixed the "SMTPv3" typo; consolidated the scattered
  getting-started/one-pager/capstone content into `docs/GETTING-STARTED.md`.
- `tests/interop/pysnmp_check.py`: ported to the pysnmp 6.2.6 asyncio API
  (`pysnmp.hlapi.asyncio`) — the synchronous `pysnmp.hlapi` facade the script
  used no longer exists in the pinned version, so every command failed at
  import. Walk/bulk are now subtree-bounded, and client-side errors exit 2
  with a clean message instead of a traceback.
- `tests/interop/README.md`: documented the mock agent and the asyncio-based
  checker, including the mock's OID table and run instructions.
- Python tooling now uses a **test-scoped `tests/.venv/`** (already covered
  by the `.venv/` gitignore rule) instead of the ephemeral `/tmp/pv` scratch
  path, so the documented commands survive a reboot: `tests/interop/README.md`,
  `tests/interop/mock_agent.py`, `tests/interop/pysnmp_check.py`,
  `tests/host/README.md`, and `tests/host/Makefile`
  (`PY ?= ../.venv/bin/python`).
- `tests/host/vgen/gen_vectors.py`: dropped the hardcoded
  `/tmp/pv/lib/python3.13/site-packages` `sys.path` hack (ephemeral *and*
  version-pinned — wrong on Python 3.14). The generator now relies on being
  run with the venv interpreter, as documented; regenerated vectors are
  byte-identical.