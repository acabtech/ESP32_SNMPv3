// test_agent.c — agent-core tests (src/agent/AgentCore.c): full-wire
// request/response roundtrips, security rejections, MIB dispatch.
//
// The wire oracles in vec/vectors.h are built independently by
// vgen/gen_vectors.py (Python hmac + cryptography). Byte-exact checks pin
// the whole pipeline; structural checks cover the rest.
//
// SPDX-License-Identifier: GPL-3.0
#include <stdio.h>
#include <string.h>

#include "agent/AgentCore.h"
#include "ber/BER.h"
#include "mib/MIB.h"
#include "vectors.h"

static int fails = 0;
static int checks = 0;

#define ok_(cond, name) \
  do { checks++; if (!(cond)) { fails++; printf("  FAIL %s\n", name); } } while (0)

static AgentState s_agent;
static uint8_t s_out[AGENT_MAX_MSG + 128];
static size_t s_outLen;

// --- hooks ------------------------------------------------------------------

static const uint8_t* hook_engineId(void)    { return V_M2_ENGID; }
static size_t hook_engineIdLen(void)         { return V_M2_ENGID_LEN; }
static uint32_t hook_engineBoots(void)       { return s_agent.clock.boots; }
static uint32_t hook_engineTime(void)        { return s_agent.clock.time; }
static uint32_t hook_engineMaxMsg(void)      { return 1500; }
static uint32_t hook_sysUpTime(void)         { return 123456; }  // hundredths
static uint32_t hook_usmStat(size_t i)       { return s_agent.stats[i]; }

static void agent_setup(void) {
  MibSystemHooks h;
  memset(&h, 0, sizeof h);
  h.sysUpTime = hook_sysUpTime;
  h.engineId = hook_engineId;
  h.engineIdLen = hook_engineIdLen;
  h.engineBoots = hook_engineBoots;
  h.engineTime = hook_engineTime;
  h.engineMaxMessage = hook_engineMaxMsg;
  h.usmStat = hook_usmStat;
  mibSetSystemHooks(&h);
  mibSetSystemText(NULL, NULL, NULL, NULL);   // defaults
  mibRegisterSystem();                        // idempotent

  agentInit(&s_agent, V_M2_ENGID, V_M2_ENGID_LEN, V_M2_BOOTS,
            V_M2_INIT_MS, 1500);
  s_agent.saltCounter = ((uint64_t)V_M2_BOOTS << 32) | (V_M2_INIT_MS / 1000);
  ok_(agentAddUser(&s_agent, "telemetry", V_MSG_B_AUTHKEY, V_MSG_B_PRIVKEY) == 0,
      "agent: add user telemetry");
}

// --- request building (uses oracle-verified USM primitives) ------------------

static const uint8_t kSalt1[8] = {0, 0, 0, 0, 0, 0, 0, 1};

static size_t makePdu(uint8_t* out, size_t cap, uint8_t tag, uint32_t reqId,
                      uint32_t status, uint32_t idx,
                      const uint32_t* oid, size_t oidLen,
                      const uint8_t* valueTlv, size_t valueLen) {
  BerVarbind vb;
  memset(&vb, 0, sizeof vb);
  memcpy(vb.name, oid, oidLen * sizeof vb.name[0]);
  vb.nameLen = oidLen;
  // A varbind must carry a value TLV; GET/GETNEXT requests use NULL.
  uint8_t nullTlv[4];
  if (valueTlv == NULL) {
    int nt = berEncodeNull(nullTlv, sizeof nullTlv);
    vb.valueTlv = nullTlv;
    vb.valueLen = (size_t)nt;
  } else {
    vb.valueTlv = valueTlv;
    vb.valueLen = valueLen;
  }
  return (size_t)berEncodePdu(out, cap, tag, reqId, status, idx, &vb, 1);
}

static size_t makeRequest(uint8_t* out, size_t cap,
                          uint32_t msgId, uint32_t maxMsg, uint8_t flags,
                          uint32_t boots, uint32_t time,
                          const char* user,
                          const uint8_t* pduTlv, size_t pduLen) {
  static uint8_t scoped[600], ct[620], sec[256];
  size_t secLen = 0;
  int r = berEncodeScopedPdu(scoped, sizeof scoped, V_M2_ENGID, V_M2_ENGID_LEN,
                             (const uint8_t*)"", 0, pduTlv, pduLen);
  if (r < 0) return 0;
  size_t scopedLen = (size_t)r;
  // msgData: plaintext scopedPDU unless the priv flag is set (then encrypt).
  const uint8_t* data = scoped;
  size_t dataLen = scopedLen;
  if (flags & 0x02) {
    uint8_t iv[SNMPV3_AES_IV];
    usmAesMakeIv(iv, boots, time, kSalt1);
    if (usmAesCfbEncrypt(V_MSG_B_PRIVKEY, iv, scoped, ct, scopedLen) < 0) return 0;
    data = ct;
  }

  static const uint8_t zeroAuth[SNMPV3_SHA256_MAC] = {0};
  r = usmBuildSecurityParams(sec, sizeof sec, V_M2_ENGID, V_M2_ENGID_LEN,
                             boots, time, (const uint8_t*)user, strlen(user),
                             zeroAuth, kSalt1, &secLen);
  if (r < 0) return 0;
  r = berEncodeV3Message(out, cap, msgId, maxMsg, flags, 3, sec, secLen,
                         data, dataLen);
  if (r < 0) return 0;
  size_t msgLen = (size_t)r;

  // MAC patch (zero authParams in place, HMAC, splice)
  uint8_t ver; uint32_t mid, msize; uint8_t fl, sm;
  size_t spo, spl, sdo, sdl;
  r = berDecodeV3Message(out, msgLen, &ver, &mid, &msize, &fl, &sm,
                         &spo, &spl, &sdo, &sdl);
  if (r < 0) return 0;
  // authParams offset: walk secParams
  size_t pos = 0; uint8_t tag; size_t len;
  if (berDecodeTlv(out + spo, spl, &pos, &tag, &len) < 0) return 0;
  size_t seqEnd = pos + len;
  for (int i = 0; i < 4; i++) {   // engineID, boots, time, userName
    if (berDecodeTlv(out + spo, seqEnd, &pos, &tag, &len) < 0) return 0;
    pos += len;
  }
  if (berDecodeTlv(out + spo, seqEnd, &pos, &tag, &len) < 0 || len != 24)
    return 0;
  size_t authAbs = spo + pos;
  memset(out + authAbs, 0, SNMPV3_SHA256_MAC);
  uint8_t digest[SNMPV3_SHA256_KEY];
  if (usmHmacSha256(V_MSG_B_AUTHKEY, SNMPV3_SHA256_KEY, out, msgLen, digest) < 0)
    return 0;
  memcpy(out + authAbs, digest, SNMPV3_SHA256_MAC);
  return msgLen;
}

// Build an authPriv request whose msgData ciphertext is empty (0-length
// OCTET STRING): MAC verifies, but the decrypt gate fails (issue 61).
static size_t makeEmptyCiphertextRequest(uint8_t* out, size_t cap,
                                         uint32_t msgId) {
  static uint8_t sec[256], scoped[128], pdu[64];
  uint8_t plain[64];
  size_t secLen = 0;
  int r = berEncodePdu(pdu, sizeof pdu, BER_TAG_GET_REQ, 4243, 0, 0, NULL, 0);
  if (r < 0) return 0;
  (void)berEncodeScopedPdu(scoped, sizeof scoped, V_M2_ENGID, V_M2_ENGID_LEN,
                           (const uint8_t*)"", 0, pdu, (size_t)r);
  // The scopedPDU above is only built to exercise the path; the ciphertext
  // handed to the message is intentionally empty (decrypt gate fails).
  static const uint8_t zeroAuth[SNMPV3_SHA256_MAC] = {0};
  r = usmBuildSecurityParams(sec, sizeof sec, V_M2_ENGID, V_M2_ENGID_LEN,
                             V_M2_BOOTS, V_M2_REQ_TIME,
                             (const uint8_t*)"telemetry", 9,
                             zeroAuth, kSalt1, &secLen);
  if (r < 0) return 0;
  // privFlag set, but the ciphertext content is empty
  r = berEncodeV3Message(out, cap, msgId, 65507, 0x07, 3, sec, secLen,
                         plain, 0);
  if (r < 0) return 0;
  size_t msgLen = (size_t)r;

  // MAC patch (zero authParams in place, HMAC, splice)
  uint8_t ver; uint32_t mid, msize; uint8_t fl, sm;
  size_t spo, spl, sdo, sdl;
  if (berDecodeV3Message(out, msgLen, &ver, &mid, &msize, &fl, &sm,
                         &spo, &spl, &sdo, &sdl) < 0) return 0;
  size_t pos = 0; uint8_t tag; size_t len;
  if (berDecodeTlv(out + spo, spl, &pos, &tag, &len) < 0) return 0;
  size_t seqEnd = pos + len;
  for (int i = 0; i < 4; i++) {   // engineID, boots, time, userName
    if (berDecodeTlv(out + spo, seqEnd, &pos, &tag, &len) < 0) return 0;
    pos += len;
  }
  if (berDecodeTlv(out + spo, seqEnd, &pos, &tag, &len) < 0 || len != 24)
    return 0;
  size_t authAbs = spo + pos;
  memset(out + authAbs, 0, SNMPV3_SHA256_MAC);
  uint8_t digest[SNMPV3_SHA256_KEY];
  if (usmHmacSha256(V_MSG_B_AUTHKEY, SNMPV3_SHA256_KEY, out, msgLen, digest) < 0)
    return 0;
  memcpy(out + authAbs, digest, SNMPV3_SHA256_MAC);
  return msgLen;
}

// --- response inspection -----------------------------------------------------

// Decode a response datagram: verify MAC (if flagged), decrypt (if flagged),
// return PDU fields + plaintext scopedPDU region.
static int inspectResponse(const uint8_t* resp, size_t len,
                           uint8_t* pduTag, uint32_t* reqId,
                           uint32_t* status, uint32_t* idx,
                           BerVarbind* vbs, size_t maxVbs, size_t* nvbs,
                           uint8_t* plain, size_t* plainLen) {
  uint8_t ver; uint32_t mid, msize; uint8_t fl, sm;
  size_t spo, spl, sdo, sdl;
  int r = berDecodeV3Message(resp, len, &ver, &mid, &msize, &fl, &sm,
                             &spo, &spl, &sdo, &sdl);
  if (r < 0) return -1;

  // secParams walk for MAC offset + salt
  size_t pos = 0; uint8_t tag; size_t tl;
  if (berDecodeTlv(resp + spo, spl, &pos, &tag, &tl) < 0) return -1;
  size_t seqEnd = pos + tl;
  struct { size_t tagOff; size_t off; size_t len; } tlv[6];
  for (int i = 0; i < 6; i++) {
    tlv[i].tagOff = pos;                       // offset of the TLV tag
    if (berDecodeTlv(resp + spo, seqEnd, &pos, &tag, &tl) < 0) return -1;
    tlv[i].off = pos;                          // content offset
    tlv[i].len = tl;
    pos += tl;
  }
  // tlv: 0 engineID, 1 boots, 2 time, 3 user, 4 authParams, 5 privParams
  if (fl & 0x01) {
    uint8_t macCopy[1500];
    if (len > sizeof macCopy) return -1;
    memcpy(macCopy, resp, len);
    memset(macCopy + spo + tlv[4].off, 0, SNMPV3_SHA256_MAC);
    uint8_t digest[SNMPV3_SHA256_KEY];
    if (usmHmacSha256(V_MSG_B_AUTHKEY, SNMPV3_SHA256_KEY,
                      macCopy, len, digest) < 0) return -1;
    if (memcmp(digest, resp + spo + tlv[4].off, SNMPV3_SHA256_MAC) != 0)
      return -2;  // MAC mismatch
  }

  const uint8_t* body = resp + sdo;
  size_t bodyLen = sdl;
  if (fl & 0x02) {
    uint32_t boots = 0, time = 0;
    size_t p2 = 0;
    if (berDecodeInt32(resp + spo + tlv[1].tagOff, spl, &p2,
                       (int32_t*)&boots) < 0) return -1;
    p2 = 0;
    if (berDecodeInt32(resp + spo + tlv[2].tagOff, spl, &p2,
                       (int32_t*)&time) < 0) return -1;
    uint8_t iv[SNMPV3_AES_IV];
    usmAesMakeIv(iv, boots, time, resp + spo + tlv[5].off);
    if (usmAesCfbDecrypt(V_MSG_B_PRIVKEY, iv, body, plain, bodyLen) < 0)
      return -1;
  } else {
    if (bodyLen > 600) return -1;
    memcpy(plain, body, bodyLen);
  }
  *plainLen = bodyLen;

  // scopedPDU -> PDU; rebase value offsets to the full plaintext buffer so
  // callers can read value octets as plain[decValueOff].
  size_t pos2 = 0, ceo, cel, cno, cnl, po, pl;
  if (berDecodeScopedPdu(plain, *plainLen, &pos2, &ceo, &cel, &cno, &cnl,
                         &po, &pl) < 0) return -1;
  pos2 = 0;
  int rr = berDecodePdu(plain + po, pl, &pos2, pduTag, reqId, status, idx,
                        vbs, maxVbs, nvbs);
  if (rr < 0) return rr;
  for (size_t i = 0; i < *nvbs; i++) vbs[i].decValueOff += po;
  return rr;
}

static const uint32_t kSysNameOid[] = {1, 3, 6, 1, 2, 1, 1, 5, 0};

static int32_t s_rejectVal = 0;
static int32_t rejectGetter(void) { return s_rejectVal; }
static bool rejectSetter(int32_t v) { (void)v; return false; }
static int32_t s_acceptVal = 0;
static int32_t acceptGetter(void) { return s_acceptVal; }
static bool acceptSetter(int32_t v) { s_acceptVal = v; return true; }
static const uint32_t kUptimeOid[]  = {1, 3, 6, 1, 2, 1, 1, 3, 0};
static const uint32_t kContactOid[] = {1, 3, 6, 1, 2, 1, 1, 4, 0};
static const uint32_t kStatsOid[6][12] = {
  {1,3,6,1,6,3,15,1,1,1,0}, {1,3,6,1,6,3,15,1,1,2,0},
  {1,3,6,1,6,3,15,1,1,3,0}, {1,3,6,1,6,3,15,1,1,4,0},
  {1,3,6,1,6,3,15,1,1,5,0}, {1,3,6,1,6,3,15,1,1,6,0},
};

static void test_report(const uint8_t* req, size_t reqLen, size_t statIdx,
                        uint32_t expectValue, const char* name) {
  size_t n = 0;
  int res = agentProcess(&s_agent, req, reqLen, V_M2_PROC_MS,
                         s_out, sizeof s_out, &n);
  ok_(res == AGENT_RESPONSE, name);
  if (res != AGENT_RESPONSE) return;
  uint8_t pduTag; uint32_t reqId, status, idx;
  BerVarbind vbs[2]; size_t nvbs = 0;
  uint8_t plain[600]; size_t plainLen = 0;
  ok_(inspectResponse(s_out, n, &pduTag, &reqId, &status, &idx,
                      vbs, 2, &nvbs, plain, &plainLen) == 0,
      "report parses");
  ok_(pduTag == BER_TAG_REPORT, "report is Report PDU");
  ok_(nvbs == 1, "report single varbind");
  ok_(vbs[0].nameLen == 11 &&
      memcmp(vbs[0].name, kStatsOid[statIdx], 11 * sizeof(uint32_t)) == 0,
      "report stats OID");
  ok_(vbs[0].decValueTag == BER_TAG_COUNTER32, "report value is Counter32");
  uint32_t v = 0;
  if (vbs[0].decValueLen == 4)
    v = ((uint32_t)plain[vbs[0].decValueOff] << 24) |
        ((uint32_t)plain[vbs[0].decValueOff + 1] << 16) |
        ((uint32_t)plain[vbs[0].decValueOff + 2] << 8) |
        (uint32_t)plain[vbs[0].decValueOff + 3];
  ok_(vbs[0].decValueLen == 4 && v == expectValue, "report counter value");
}

static void test_m2(void) {
  printf("== agent core (M2) ==\n");
  agent_setup();

  // Issue 28: duplicate usernames must be rejected without consuming a slot.
  ok_(agentAddUser(&s_agent, "telemetry", V_MSG_B_AUTHKEY, V_MSG_B_PRIVKEY) == -1,
      "agent: duplicate user rejected");
  ok_(s_agent.nUsers == 1, "agent: duplicate did not consume slot");

  // 1) discovery: byte-exact Report
  {
    size_t n = 0;
    int res = agentProcess(&s_agent, V_REQ_DISCOVERY, sizeof V_REQ_DISCOVERY,
                           V_M2_PROC_MS, s_out, sizeof s_out, &n);
    ok_(res == AGENT_RESPONSE, "discovery: response");
    ok_(n == sizeof V_RESP_DISCOVERY &&
        memcmp(s_out, V_RESP_DISCOVERY, n) == 0,
        "discovery: byte-exact report");
  }

  // 2) authPriv GET: byte-exact response
  {
    size_t n = 0;
    int res = agentProcess(&s_agent, V_REQ_GET, sizeof V_REQ_GET,
                           V_M2_PROC_MS, s_out, sizeof s_out, &n);
    ok_(res == AGENT_RESPONSE, "GET: response");
    ok_(n == sizeof V_RESP_GET && memcmp(s_out, V_RESP_GET, n) == 0,
        "GET: byte-exact response");
  }

  // 3) replay: same msgId from the same user -> silence
  {
    size_t n = 123;
    int res = agentProcess(&s_agent, V_REQ_GET, sizeof V_REQ_GET,
                           V_M2_PROC_MS, s_out, sizeof s_out, &n);
    ok_(res == AGENT_NO_RESPONSE && n == 0, "replay: dropped silently");
  }

  // 4) tampered MAC -> usmStatsWrongDigests
  {
    uint8_t bad[600];
    memcpy(bad, V_REQ_GET, sizeof V_REQ_GET);
    bad[sizeof V_REQ_GET - 1] ^= 0xFF;
    test_report(bad, sizeof V_REQ_GET, 4, 1, "tamper: WrongDigests report");
  }

  // 5) stale engineTime -> usmStatsNotInTimeWindows
  test_report(V_REQ_STALE, sizeof V_REQ_STALE, 1, 1, "stale: NotInTimeWindows");

  // 6) unknown user -> usmStatsUnknownUserNames
  test_report(V_REQ_UNKNOWN_USER, sizeof V_REQ_UNKNOWN_USER, 2, 1,
              "unknown user: UnknownUserNames");

  // 7) SET sysName.0 = "hobbes"
  {
    size_t n = 0;
    int res = agentProcess(&s_agent, V_REQ_SET_NAME, sizeof V_REQ_SET_NAME,
                           V_M2_PROC_MS, s_out, sizeof s_out, &n);
    ok_(res == AGENT_RESPONSE, "SET: response");
    uint8_t pduTag; uint32_t reqId, status, idx;
    BerVarbind vbs[2]; size_t nvbs = 0;
    uint8_t plain[600]; size_t plainLen = 0;
    ok_(inspectResponse(s_out, n, &pduTag, &reqId, &status, &idx,
                        vbs, 2, &nvbs, plain, &plainLen) == 0, "SET: parses");
    ok_(pduTag == BER_TAG_RESPONSE && status == 0 && idx == 0, "SET: ok PDU");
    ok_(reqId == 45, "SET: request-id echoed");
    ok_(nvbs == 1 && vbs[0].nameLen == 9 &&
        memcmp(vbs[0].name, kSysNameOid, 9 * sizeof(uint32_t)) == 0,
        "SET: sysName varbind");
    ok_(vbs[0].decValueTag == BER_TAG_OCTET_STRING &&
        vbs[0].decValueLen == 6 &&
        memcmp(plain + vbs[0].decValueOff, "hobbes", 6) == 0,
        "SET: value echoed");
    // MIB state updated
    MibValue val;
    uint32_t nm[9];
    memcpy(nm, kSysNameOid, sizeof nm);
    ok_(mibGet(nm, 9, &val) == 1 && val.type == MIB_T_OCTETS &&
        val.octetsLen == 6 && memcmp(val.octets, "hobbes", 6) == 0,
        "SET: MIB state updated");
  }

  // 8) GETNEXT sysUpTime.0 -> sysContact.0
  {
    size_t n = 0;
    int res = agentProcess(&s_agent, V_REQ_NEXT, sizeof V_REQ_NEXT,
                           V_M2_PROC_MS, s_out, sizeof s_out, &n);
    ok_(res == AGENT_RESPONSE, "GETNEXT: response");
    uint8_t pduTag; uint32_t reqId, status, idx;
    BerVarbind vbs[2]; size_t nvbs = 0;
    uint8_t plain[600]; size_t plainLen = 0;
    ok_(inspectResponse(s_out, n, &pduTag, &reqId, &status, &idx,
                        vbs, 2, &nvbs, plain, &plainLen) == 0, "GETNEXT: parses");
    ok_(nvbs == 1 && vbs[0].nameLen == 9 &&
        memcmp(vbs[0].name, kContactOid, 9 * sizeof(uint32_t)) == 0,
        "GETNEXT: successor OID");
    ok_(vbs[0].decValueTag == BER_TAG_OCTET_STRING && vbs[0].decValueLen == 0,
        "GETNEXT: sysContact empty value");
  }

  // 9) C-built requests: exceptions, typed values, bulk, set errors
  {
    uint8_t pdu[200], req[700];
    size_t n = 0, pl = 0, rl = 0;
    int res = 0;

    // 9a) GET unknown subtree -> noSuchObject (0x81)
    const uint32_t kUnknown[] = {1, 3, 6, 1, 99};
    pl = makePdu(pdu, sizeof pdu, BER_TAG_GET_REQ, 50, 0, 0,
                        kUnknown, 5, NULL, 0);
    rl = makeRequest(req, sizeof req, 900, 65507, 0x07,
                            V_M2_BOOTS, V_M2_REQ_TIME, "telemetry", pdu, pl);
    ok_(rl > 0, "build unknown-GET request");
    res = agentProcess(&s_agent, req, rl, V_M2_PROC_MS, s_out, sizeof s_out, &n);
    ok_(res == AGENT_RESPONSE, "unknown-GET: response");
    {
      uint8_t pduTag; uint32_t reqId, status, idx;
      BerVarbind vbs[2]; size_t nvbs = 0;
      uint8_t plain[600]; size_t plainLen = 0;
      ok_(inspectResponse(s_out, n, &pduTag, &reqId, &status, &idx,
                          vbs, 2, &nvbs, plain, &plainLen) == 0, "unknown: parses");
      ok_(nvbs == 1 && vbs[0].decValueTag == BER_TAG_NOSUCHOBJECT,
          "unknown-GET: noSuchObject exception");
    }

    // 9b) GET under a known parent, missing instance -> noSuchInstance (0x82)
    const uint32_t kParent[] = {1, 3, 6, 1, 2, 1, 1, 1, 1};
    pl = makePdu(pdu, sizeof pdu, BER_TAG_GET_REQ, 51, 0, 0,
                 kParent, 9, NULL, 0);
    rl = makeRequest(req, sizeof req, 901, 65507, 0x07,
                     V_M2_BOOTS, V_M2_REQ_TIME, "telemetry", pdu, pl);
    res = agentProcess(&s_agent, req, rl, V_M2_PROC_MS, s_out, sizeof s_out, &n);
    {
      uint8_t pduTag; uint32_t reqId, status, idx;
      BerVarbind vbs[2]; size_t nvbs = 0;
      uint8_t plain[600]; size_t plainLen = 0;
      ok_(res == AGENT_RESPONSE && inspectResponse(s_out, n, &pduTag, &reqId,
          &status, &idx, vbs, 2, &nvbs, plain, &plainLen) == 0,
          "parent-GET: parses");
      ok_(nvbs == 1 && vbs[0].decValueTag == BER_TAG_NOSUCHINSTANCE,
          "parent-GET: noSuchInstance exception");
    }

    // 9c) typed values: sysUpTime.0 -> TimeTicks (0x43) 123456
    {
      pl = makePdu(pdu, sizeof pdu, BER_TAG_GET_REQ, 52, 0, 0,
                   kUptimeOid, 9, NULL, 0);
      rl = makeRequest(req, sizeof req, 902, 65507, 0x07,
                       V_M2_BOOTS, V_M2_REQ_TIME, "telemetry", pdu, pl);
      res = agentProcess(&s_agent, req, rl, V_M2_PROC_MS, s_out, sizeof s_out, &n);
      uint8_t pduTag; uint32_t reqId, status, idx;
      BerVarbind vbs[2]; size_t nvbs = 0;
      uint8_t plain[600]; size_t plainLen = 0;
      ok_(res == AGENT_RESPONSE && inspectResponse(s_out, n, &pduTag, &reqId,
          &status, &idx, vbs, 2, &nvbs, plain, &plainLen) == 0,
          "uptime-GET: parses");
      ok_(nvbs == 1 && vbs[0].decValueTag == BER_TAG_TIMETICKS,
          "uptime-GET: TimeTicks tag");
      uint32_t v = 0;
      if (vbs[0].decValueLen == 4)
        v = ((uint32_t)plain[vbs[0].decValueOff] << 24) |
            ((uint32_t)plain[vbs[0].decValueOff + 1] << 16) |
            ((uint32_t)plain[vbs[0].decValueOff + 2] << 8) |
            (uint32_t)plain[vbs[0].decValueOff + 3];
      ok_(vbs[0].decValueLen == 4 && v == 123456, "uptime-GET: value");
    }

    // 9d) GetBulk: 0 non-repeaters, 25 repetitions from sysDescr parent
    {
      const uint32_t kFrom[] = {1, 3, 6, 1, 2, 1, 1, 1};
      BerVarbind vb;
      memset(&vb, 0, sizeof vb);
      memcpy(vb.name, kFrom, sizeof kFrom);
      vb.nameLen = 8;
      // build a NULL value TLV for the request varbind
      uint8_t nullTlv[4];
      int nt = berEncodeNull(nullTlv, sizeof nullTlv);
      vb.valueTlv = nullTlv; vb.valueLen = (size_t)nt;
      size_t pl2 = (size_t)berEncodePdu(pdu, sizeof pdu, BER_TAG_GET_BULK,
                                        53, 0, 25, &vb, 1);
      size_t rl2 = makeRequest(req, sizeof req, 903, 65507, 0x07,
                               V_M2_BOOTS, V_M2_REQ_TIME, "telemetry", pdu, pl2);
      res = agentProcess(&s_agent, req, rl2, V_M2_PROC_MS, s_out, sizeof s_out, &n);
      uint8_t pduTag; uint32_t reqId, status, idx;
      BerVarbind vbs[32]; size_t nvbs = 0;
      uint8_t plain[600]; size_t plainLen = 0;
      ok_(res == AGENT_RESPONSE && inspectResponse(s_out, n, &pduTag, &reqId,
          &status, &idx, vbs, 32, &nvbs, plain, &plainLen) == 0,
          "bulk: parses");
      // The MIB holds the 17 system leaves plus the app scalars + tables that
      // test_mib registered earlier (shared static registry), so the walk is
      // 17 sys + 3 app + 4 table rows + endOfMibView = 25 varbinds.
      ok_(nvbs == 25, "bulk: 24 leaves + endOfMibView");
      ok_(nvbs >= 1 && vbs[0].nameLen == 9 &&
          vbs[0].name[7] == 1 && vbs[0].name[8] == 0,
          "bulk: first is sysDescr.0");
      ok_(nvbs == 25 && vbs[24].decValueTag == BER_TAG_ENDOFMIBVIEW,
          "bulk: last is endOfMibView");
      // leaves appear in order: names monotonic (skip the trailing
      // endOfMibView varbind, which echoes the last leaf's name)
      int mono = 1;
      for (size_t i = 1; i + 1 < nvbs && mono; i++) {
        mono = mibArcCmp(vbs[i - 1].name, vbs[i - 1].nameLen,
                         vbs[i].name, vbs[i].nameLen) < 0;
      }
      ok_(mono, "bulk: monotonic order");
    }

    // 9d2) GetBulk: two repeater columns, iteration-major order (issue #91)
    {
      const uint32_t kColA[] = {1, 3, 6, 1, 4, 1, 67018, 10};      // 3 leaves
      const uint32_t kColB[] = {1, 3, 6, 1, 6, 3, 15, 1, 1, 6, 0}; // last leaf
      BerVarbind vb[2];
      memset(vb, 0, sizeof vb);
      uint8_t nullTlv[2][4];
      memcpy(vb[0].name, kColA, sizeof kColA);
      vb[0].nameLen = 8;
      memcpy(vb[1].name, kColB, sizeof kColB);
      vb[1].nameLen = 11;
      for (size_t i = 0; i < 2; i++) {
        int nt = berEncodeNull(nullTlv[i], sizeof nullTlv[i]);
        vb[i].valueTlv = nullTlv[i]; vb[i].valueLen = (size_t)nt;
      }
      size_t pl2 = (size_t)berEncodePdu(pdu, sizeof pdu, BER_TAG_GET_BULK,
                                        59, 0, 3, vb, 2);
      size_t rl2 = makeRequest(req, sizeof req, 913, 65507, 0x07,
                               V_M2_BOOTS, V_M2_REQ_TIME, "telemetry", pdu, pl2);
      res = agentProcess(&s_agent, req, rl2, V_M2_PROC_MS, s_out, sizeof s_out, &n);
      uint8_t pduTag; uint32_t reqId, status, idx;
      BerVarbind vbs[8]; size_t nvbs = 0;
      uint8_t plain[600]; size_t plainLen = 0;
      ok_(res == AGENT_RESPONSE && inspectResponse(s_out, n, &pduTag, &reqId,
          &status, &idx, vbs, 8, &nvbs, plain, &plainLen) == 0,
          "bulk2: parses");
      // RFC 3416 §4.2.3: iteration-major — one successor per repeater per
      // iteration, in request order (.10 yields .10.1.0/.10.2.0/.10.3.0; the
      // usmStats column is the last MIB leaf, so it returns endOfMibView and
      // must keep padding with endOfMibView to stay R-group aligned).
      int order = nvbs == 6;
      for (size_t i = 0; order && i < 3; i++) {
        order = vbs[2 * i].nameLen == 10 && vbs[2 * i].name[7] == 10 &&
                vbs[2 * i].name[8] == (uint32_t)(i + 1) &&
                vbs[2 * i].name[9] == 0 &&
                vbs[2 * i + 1].nameLen == 11 && vbs[2 * i + 1].name[6] == 15 &&
                vbs[2 * i + 1].name[10] == 0;
      }
      ok_(order, "bulk2: iteration-major order across 2 repeaters");
      ok_(nvbs == 6 && vbs[1].decValueTag == BER_TAG_ENDOFMIBVIEW &&
          vbs[3].decValueTag == BER_TAG_ENDOFMIBVIEW &&
          vbs[5].decValueTag == BER_TAG_ENDOFMIBVIEW,
          "bulk2: exhausted column pads with endOfMibView");
    }

    // 9e) SET read-only -> notWritable(17) + echoed varbind
    {
      const uint32_t kDesc[9] = {1, 3, 6, 1, 2, 1, 1, 1, 0};
      uint8_t valTlv[16];
      int vt = berEncodeOctetString(valTlv, sizeof valTlv,
                                    (const uint8_t*)"x", 1);
      BerVarbind vb;
      memset(&vb, 0, sizeof vb);
      memcpy(vb.name, kDesc, sizeof kDesc);
      vb.nameLen = 9;
      vb.valueTlv = valTlv; vb.valueLen = (size_t)vt;
      size_t pl2 = (size_t)berEncodePdu(pdu, sizeof pdu, BER_TAG_SET_REQ,
                                        54, 0, 0, &vb, 1);
      size_t rl2 = makeRequest(req, sizeof req, 904, 65507, 0x07,
                               V_M2_BOOTS, V_M2_REQ_TIME, "telemetry", pdu, pl2);
      res = agentProcess(&s_agent, req, rl2, V_M2_PROC_MS, s_out, sizeof s_out, &n);
      uint8_t pduTag; uint32_t reqId, status, idx;
      BerVarbind vbs[2]; size_t nvbs = 0;
      uint8_t plain[600]; size_t plainLen = 0;
      ok_(res == AGENT_RESPONSE && inspectResponse(s_out, n, &pduTag, &reqId,
          &status, &idx, vbs, 2, &nvbs, plain, &plainLen) == 0,
          "SET-RO: parses");
      ok_(status == 17 && idx == 1, "SET-RO: notWritable@1");
      ok_(nvbs == 1 && vbs[0].decValueTag == BER_TAG_OCTET_STRING,
          "SET-RO: request varbind echoed");
    }

    // 9f) SET wrong type -> wrongType(7)
    {
      const uint32_t kName[9] = {1, 3, 6, 1, 2, 1, 1, 5, 0};
      uint8_t valTlv[8];
      int vt = berEncodeInt32(valTlv, sizeof valTlv, 5);   // INTEGER, not OCTETS
      BerVarbind vb;
      memset(&vb, 0, sizeof vb);
      memcpy(vb.name, kName, sizeof kName);
      vb.nameLen = 9;
      vb.valueTlv = valTlv; vb.valueLen = (size_t)vt;
      size_t pl2 = (size_t)berEncodePdu(pdu, sizeof pdu, BER_TAG_SET_REQ,
                                        55, 0, 0, &vb, 1);
      size_t rl2 = makeRequest(req, sizeof req, 905, 65507, 0x07,
                               V_M2_BOOTS, V_M2_REQ_TIME, "telemetry", pdu, pl2);
      res = agentProcess(&s_agent, req, rl2, V_M2_PROC_MS, s_out, sizeof s_out, &n);
      uint8_t pduTag; uint32_t reqId, status, idx;
      BerVarbind vbs[2]; size_t nvbs = 0;
      uint8_t plain[600]; size_t plainLen = 0;
      ok_(res == AGENT_RESPONSE && inspectResponse(s_out, n, &pduTag, &reqId,
          &status, &idx, vbs, 2, &nvbs, plain, &plainLen) == 0,
          "SET-type: parses");
      ok_(status == 7 && idx == 1, "SET-type: wrongType@1");
    }

    // 9f2) SET with a non-minimal INTEGER body (X.690 §8.3.2) -> wrongType;
    // the scalar must not be committed
    {
      static bool regDone = false;
      if (!regDone) {
        regDone = true;
        ok_(mibRegisterInt32("1.3.6.1.4.1.67018.99.2.0",
                             acceptGetter, acceptSetter) >= 0,
            "SET-nonmin: register accepting scalar");
      }
      const uint32_t kInt[10] = {1, 3, 6, 1, 4, 1, 67018, 99, 2, 0};
      static const uint8_t padTlv[]  = {0x02, 0x04, 0x00, 0x00, 0x00, 0x2A};
      static const uint8_t signTlv[] = {0x02, 0x04, 0xFF, 0xFF, 0xFF, 0x05};
      for (int i = 0; i < 2; i++) {
        BerVarbind vb;
        memset(&vb, 0, sizeof vb);
        memcpy(vb.name, kInt, sizeof kInt);
        vb.nameLen = 10;
        vb.valueTlv = (i == 0) ? padTlv : signTlv;
        vb.valueLen = sizeof padTlv;
        size_t pl2 = (size_t)berEncodePdu(pdu, sizeof pdu, BER_TAG_SET_REQ,
                                          58, 0, 0, &vb, 1);
        size_t rl2 = makeRequest(req, sizeof req, 911 + (size_t)i, 65507,
                                 0x07, V_M2_BOOTS, V_M2_REQ_TIME, "telemetry",
                                 pdu, pl2);
        res = agentProcess(&s_agent, req, rl2, V_M2_PROC_MS,
                           s_out, sizeof s_out, &n);
        uint8_t pduTag; uint32_t reqId, status, idx;
        BerVarbind vbs[2]; size_t nvbs = 0;
        uint8_t plain[600]; size_t plainLen = 0;
        ok_(res == AGENT_RESPONSE && inspectResponse(s_out, n, &pduTag, &reqId,
            &status, &idx, vbs, 2, &nvbs, plain, &plainLen) == 0,
            "SET-nonmin: parses");
        ok_(status == 7 && idx == 1, "SET-nonmin: wrongType@1");
      }
      ok_(s_acceptVal == 0, "SET-nonmin: scalar not committed");
    }

    // 9g) SET unknown OID -> notWritable(17)
    {
      const uint32_t kNo[] = {1, 3, 6, 1, 4, 1, 67018, 42, 0};
      uint8_t valTlv[8];
      int vt = berEncodeInt32(valTlv, sizeof valTlv, 1);
      BerVarbind vb;
      memset(&vb, 0, sizeof vb);
      memcpy(vb.name, kNo, sizeof kNo);
      vb.nameLen = 9;
      vb.valueTlv = valTlv; vb.valueLen = (size_t)vt;
      size_t pl2 = (size_t)berEncodePdu(pdu, sizeof pdu, BER_TAG_SET_REQ,
                                        56, 0, 0, &vb, 1);
      size_t rl2 = makeRequest(req, sizeof req, 906, 65507, 0x07,
                               V_M2_BOOTS, V_M2_REQ_TIME, "telemetry", pdu, pl2);
      res = agentProcess(&s_agent, req, rl2, V_M2_PROC_MS, s_out, sizeof s_out, &n);
      uint8_t pduTag; uint32_t reqId, status, idx;
      BerVarbind vbs[2]; size_t nvbs = 0;
      uint8_t plain[600]; size_t plainLen = 0;
      ok_(res == AGENT_RESPONSE && inspectResponse(s_out, n, &pduTag, &reqId,
          &status, &idx, vbs, 2, &nvbs, plain, &plainLen) == 0,
          "SET-noobj: parses");
      ok_(status == 17 && idx == 1, "SET-noobj: notWritable@1");
    }

    // 9h) tooBig: two-varbind GET with a small msgMaxSize
    {
      const uint32_t kDesc[9] = {1, 3, 6, 1, 2, 1, 1, 1, 0};
      const uint32_t kName[9] = {1, 3, 6, 1, 2, 1, 1, 5, 0};
      BerVarbind vbs2[2];
      memset(vbs2, 0, sizeof vbs2);
      uint8_t nullTlv[4];
      int nt = berEncodeNull(nullTlv, sizeof nullTlv);
      for (int i = 0; i < 2; i++) {
        const uint32_t* src = i == 0 ? kDesc : kName;
        memcpy(vbs2[i].name, src, 9 * sizeof(uint32_t));
        vbs2[i].nameLen = 9;
        vbs2[i].valueTlv = nullTlv;
        vbs2[i].valueLen = (size_t)nt;
      }
      size_t pl2 = (size_t)berEncodePdu(pdu, sizeof pdu, BER_TAG_GET_REQ,
                                        57, 0, 0, vbs2, 2);
      size_t rl2 = makeRequest(req, sizeof req, 907, 150 /* small */, 0x07,
                               V_M2_BOOTS, V_M2_REQ_TIME, "telemetry", pdu, pl2);
      res = agentProcess(&s_agent, req, rl2, V_M2_PROC_MS, s_out, sizeof s_out, &n);
      ok_(res == AGENT_RESPONSE, "tooBig: response");
      uint8_t pduTag; uint32_t reqId, status, idx;
      BerVarbind vbs[2]; size_t nvbs = 0;
      uint8_t plain[600]; size_t plainLen = 0;
      ok_(inspectResponse(s_out, n, &pduTag, &reqId, &status, &idx,
                          vbs, 2, &nvbs, plain, &plainLen) == 0, "tooBig: parses");
      ok_(status == 1 && idx == 0 && nvbs == 0, "tooBig: status=1, no varbinds");
    }

    // 9i) failed multi-varbind SET is atomic (RFC 3416 §4.2.5): if a later
    // varbind fails, earlier ones must not remain applied.
    {
      static bool regDone = false;
      if (!regDone) {
        ok_(mibRegisterInt32("1.3.6.1.4.1.67018.99.1.0",
                             rejectGetter, rejectSetter) >= 0,
            "SET-atomic: register rejecting scalar");
        regDone = true;
      }
      const uint32_t kName[9]   = {1, 3, 6, 1, 2, 1, 1, 5, 0};
      const uint32_t kReject[10]= {1, 3, 6, 1, 4, 1, 67018, 99, 1, 0};
      uint8_t nameVal[16], rejVal[8];
      int nvt = berEncodeOctetString(nameVal, sizeof nameVal,
                                     (const uint8_t*)"evil", 4);
      int rvt = berEncodeInt32(rejVal, sizeof rejVal, 1234);
      BerVarbind vbs2[2];
      memset(vbs2, 0, sizeof vbs2);
      memcpy(vbs2[0].name, kName, sizeof kName);
      vbs2[0].nameLen = 9; vbs2[0].valueTlv = nameVal; vbs2[0].valueLen = (size_t)nvt;
      memcpy(vbs2[1].name, kReject, sizeof kReject);
      vbs2[1].nameLen = 10; vbs2[1].valueTlv = rejVal; vbs2[1].valueLen = (size_t)rvt;
      size_t pl2 = (size_t)berEncodePdu(pdu, sizeof pdu, BER_TAG_SET_REQ,
                                        4242, 0, 0, vbs2, 2);
      // capture sysName before
      MibValue before;
      ok_(mibGet(kName, 9, &before) == 1, "SET-atomic: read sysName before");
      size_t rl2 = makeRequest(req, sizeof req, 909, 65507, 0x07,
                               V_M2_BOOTS, V_M2_REQ_TIME, "telemetry", pdu, pl2);
      res = agentProcess(&s_agent, req, rl2, V_M2_PROC_MS, s_out, sizeof s_out, &n);
      uint8_t pduTag; uint32_t reqId, status, idx;
      BerVarbind rvbs[2]; size_t rnvbs = 0;
      uint8_t plain[600]; size_t plainLen = 0;
      ok_(res == AGENT_RESPONSE && inspectResponse(s_out, n, &pduTag, &reqId,
          &status, &idx, rvbs, 2, &rnvbs, plain, &plainLen) == 0,
          "SET-atomic: parses");
      ok_(status == SNMP_ERR_WRONG_VALUE && idx == 2, "SET-atomic: wrongValue@2");
      MibValue after;
      ok_(mibGet(kName, 9, &after) == 1, "SET-atomic: read sysName after");
      ok_(after.type == MIB_T_OCTETS && after.octetsLen == before.octetsLen &&
          memcmp(after.octets, before.octets, before.octetsLen) == 0,
          "SET-atomic: sysName unchanged after failed multi-varbind SET");
    }
  }

  // 10) response to a noAuth request from a KNOWN user -> UnsupportedSecLevels
  //     (build a genuinely noAuth request: plaintext scopedPDU, flags 0x04)
  {
    uint8_t pdu[200], req[700];
    const uint32_t kDesc[9] = {1, 3, 6, 1, 2, 1, 1, 1, 0};
    size_t pl = makePdu(pdu, sizeof pdu, BER_TAG_GET_REQ, 58, 0, 0,
                        kDesc, 9, NULL, 0);
    size_t rl = makeRequest(req, sizeof req, 908, 65507, 0x04,
                            V_M2_BOOTS, V_M2_REQ_TIME, "telemetry", pdu, pl);
    size_t n = 0;
    int res = agentProcess(&s_agent, req, rl, V_M2_PROC_MS,
                           s_out, sizeof s_out, &n);
    ok_(res == AGENT_RESPONSE, "noAuth-known-user: report");
    uint8_t pduTag; uint32_t reqId2, status, idx;
    BerVarbind vbs[2]; size_t nvbs = 0;
    uint8_t plain[600]; size_t plainLen = 0;
    // report is unencrypted plaintext; inspectResponse handles flags 0x04
    ok_(inspectResponse(s_out, n, &pduTag, &reqId2, &status, &idx,
                        vbs, 2, &nvbs, plain, &plainLen) == 0, "noAuth: parses");
    ok_(nvbs == 1 && vbs[0].nameLen == 11 &&
        memcmp(vbs[0].name, kStatsOid[0], 11 * sizeof(uint32_t)) == 0,
        "noAuth: UnsupportedSecLevels report");
    ok_(reqId2 == 58, "noAuth: request-id echoed (plaintext body readable)");
  }

  // 11) multi-varbind noAuth request from a KNOWN user: the report must echo
  //     the manager's request-id even though the varbind list does not fit a
  //     one-element decode buffer.
  {
    uint8_t pdu[260], req[700];
    const uint32_t kDesc[9] = {1, 3, 6, 1, 2, 1, 1, 1, 0};
    const uint32_t kName[9] = {1, 3, 6, 1, 2, 1, 1, 5, 0};
    BerVarbind vbs2[2];
    memset(vbs2, 0, sizeof vbs2);
    uint8_t nullTlv[4];
    int nt = berEncodeNull(nullTlv, sizeof nullTlv);
    for (int i = 0; i < 2; i++) {
      const uint32_t* src = i == 0 ? kDesc : kName;
      memcpy(vbs2[i].name, src, 9 * sizeof(uint32_t));
      vbs2[i].nameLen = 9;
      vbs2[i].valueTlv = nullTlv;
      vbs2[i].valueLen = (size_t)nt;
    }
    size_t pl = (size_t)berEncodePdu(pdu, sizeof pdu, BER_TAG_GET_REQ,
                                     4242, 0, 0, vbs2, 2);
    size_t rl = makeRequest(req, sizeof req, 909, 65507, 0x04,
                            V_M2_BOOTS, V_M2_REQ_TIME, "telemetry", pdu, pl);
    size_t n = 0;
    int res = agentProcess(&s_agent, req, rl, V_M2_PROC_MS,
                           s_out, sizeof s_out, &n);
    ok_(res == AGENT_RESPONSE, "noAuth multi-varbind: report");
    uint8_t pduTag; uint32_t reqId2, status, idx;
    BerVarbind vbs[2]; size_t nvbs = 0;
    uint8_t plain[600]; size_t plainLen = 0;
    ok_(inspectResponse(s_out, n, &pduTag, &reqId2, &status, &idx,
                        vbs, 2, &nvbs, plain, &plainLen) == 0,
        "noAuth multi-varbind: parses");
    ok_(reqId2 == 4242, "noAuth multi-varbind: request-id preserved");
  }

  // 12) authNoPriv request (valid MAC, no privacy) is rejected: the agent
  //     speaks authPriv only (UnsupportedSecLevels report, no dispatch).
  {
    uint8_t pdu[200], req[700];
    const uint32_t kName[9] = {1, 3, 6, 1, 2, 1, 1, 5, 0};
    size_t pl = makePdu(pdu, sizeof pdu, BER_TAG_GET_REQ, 59, 0, 0,
                        kName, 9, NULL, 0);
    size_t rl = makeRequest(req, sizeof req, 910, 65507, 0x05,
                            V_M2_BOOTS, V_M2_REQ_TIME, "telemetry", pdu, pl);
    uint32_t before = s_agent.stats[0];
    size_t n = 0;
    int res = agentProcess(&s_agent, req, rl, V_M2_PROC_MS,
                           s_out, sizeof s_out, &n);
    ok_(res == AGENT_RESPONSE, "authNoPriv: report");
    ok_(s_agent.stats[0] == before + 1, "authNoPriv: UnsupportedSecLevels++");
    uint8_t pduTag; uint32_t reqId2, status, idx;
    BerVarbind vbs[2]; size_t nvbs = 0;
    uint8_t plain[600]; size_t plainLen = 0;
    // report is unauthenticated/unencrypted
    {
      uint8_t ver, fl, sm; uint32_t mid, msize; size_t spo, spl, sdo, sdl;
      ok_(berDecodeV3Message(s_out, n, &ver, &mid, &msize, &fl, &sm,
                             &spo, &spl, &sdo, &sdl) == 0, "authNoPriv: envelope");
      ok_((fl & 0x03) == 0, "authNoPriv: response not authPriv");
    }
    ok_(inspectResponse(s_out, n, &pduTag, &reqId2, &status, &idx,
                        vbs, 2, &nvbs, plain, &plainLen) == 0, "authNoPriv: parses");
    ok_(pduTag == BER_TAG_REPORT, "authNoPriv: Report PDU");
    ok_(nvbs == 1 && vbs[0].nameLen == 11 &&
        memcmp(vbs[0].name, kStatsOid[0], 11 * sizeof(uint32_t)) == 0,
        "authNoPriv: UnsupportedSecLevels report");
  }

  printf("  %d checks, %d failures\n", checks, fails);
}

// Issue 61: an AES decrypt gate failure (empty ciphertext with privFlag set)
// must increment usmStatsDecryptionErrors and emit a decryptionError Report,
// like every sibling security-gate failure.
static void test_decrypt_failure_report(void) {
  printf("== agent: decryptionError on decrypt gate failure (issue 61) ==\n");
  agent_setup();

  uint8_t req[700];
  size_t rl = makeEmptyCiphertextRequest(req, sizeof req, 911);
  ok_(rl > 0, "decrypt-fail: empty-ciphertext request built");

  uint32_t before = s_agent.stats[5];
  size_t n = 0;
  int res = agentProcess(&s_agent, req, rl, V_M2_PROC_MS,
                         s_out, sizeof s_out, &n);
  ok_(res == AGENT_RESPONSE, "decrypt-fail: report");
  ok_(s_agent.stats[5] == before + 1, "decrypt-fail: DecryptionErrors++");
  uint8_t pduTag; uint32_t reqId, status, idx;
  BerVarbind vbs[2]; size_t nvbs = 0;
  uint8_t plain[600]; size_t plainLen = 0;
  ok_(inspectResponse(s_out, n, &pduTag, &reqId, &status, &idx,
                      vbs, 2, &nvbs, plain, &plainLen) == 0,
      "decrypt-fail: report parses");
  ok_(pduTag == BER_TAG_REPORT, "decrypt-fail: Report PDU");
  ok_(nvbs == 1 && vbs[0].nameLen == 11 &&
      memcmp(vbs[0].name, kStatsOid[5], 11 * sizeof(uint32_t)) == 0,
      "decrypt-fail: usmStatsDecryptionErrors report");

  printf("  %d checks, %d failures\n", checks, fails);
}

// Issue 62: agentInit must reject (not clip) an oversized engine ID.
static void test_agent_init_oversize_engineid(void) {
  printf("== agent: agentInit rejects oversized engineId (issue 62) ==\n");
  AgentState s;
  uint8_t bigEngid[33];
  memset(bigEngid, 0xAB, sizeof bigEngid);

  ok_(agentInit(&s, bigEngid, sizeof bigEngid, V_M2_BOOTS,
                V_M2_INIT_MS, 1500) == -1,
      "init: 33-octet engineId rejected");
  ok_(s.engineIdLen == 0, "init: rejected init left state unusable");

  ok_(agentInit(&s, bigEngid, 32, V_M2_BOOTS, V_M2_INIT_MS, 1500) == 0,
      "init: 32-octet engineId accepted");
  ok_(s.engineIdLen == 32, "init: 32-octet engineId stored whole");
  ok_(agentInit(&s, NULL, 5, V_M2_BOOTS, V_M2_INIT_MS, 1500) == -1,
      "init: NULL engineId rejected");

  printf("  %d checks, %d failures\n", checks, fails);
}

static void test_engine_clock(void) {
  printf("== engine clock (M2) ==\n");
  agent_setup();

  // 401 requests 500 ms apart cover 200 s of wall time. Sub-second spacing
  // must carry the fractional second instead of resetting the ms anchor.
  for (uint32_t i = 1; i <= 401; i++) {
    size_t n = 0;
    agentProcess(&s_agent, V_REQ_DISCOVERY, sizeof V_REQ_DISCOVERY,
                 V_M2_INIT_MS + i * 500u, s_out, sizeof s_out, &n);
  }
  ok_(s_agent.clock.time == 200, "engine clock: 500 ms cadence advances 200 s");

  const uint32_t kEngineTimeOid[] = {1, 3, 6, 1, 6, 3, 1, 1, 6, 0};
  MibValue val;
  ok_(mibGet(kEngineTimeOid, 10, &val) == 1 && val.u32 == 200,
      "engine clock: snmpEngineTime tracks wall time");


  printf("  %d checks, %d failures\n", checks, fails);
}

// Issue 73: an OID-typed MibValue can carry MIB_ARCS_MAX arcs, whose BER
// encoding (1 tag + 2 length + 31 subids x 5 B ~ 158 B) exceeds the old
// MIB_OCTETS_MAX + 16 varbind value buffers, so the response build failed
// with genErr even though the value is fully representable in MibValue.
static bool wideOidGetter(void* ctx, MibValue* out) {
  (void)ctx;
  memset(out, 0, sizeof *out);
  out->type = MIB_T_OID;
  out->arcs[0] = 1;
  out->arcs[1] = 3;
  for (size_t i = 2; i < MIB_ARCS_MAX; i++) out->arcs[i] = 0xFFFFFFFFu;
  out->arcsLen = MIB_ARCS_MAX;
  return true;
}

static void test_wide_oid_value(void) {
  printf("== agent core: maximal OID MibValue encode (issue 73) ==\n");
  agent_setup();

  const uint32_t kWideOid[] = {1, 3, 6, 1, 4, 1, 67018, 20, 1, 0};
  ok_(mibRegister(kWideOid, 10, MIB_T_OID, wideOidGetter, NULL) >= 0,
      "wide-oid: register MIB_T_OID value");

  uint8_t pdu[200], req[700];
  size_t n = 0;
  size_t pl = makePdu(pdu, sizeof pdu, BER_TAG_GET_REQ, 60, 0, 0,
                      kWideOid, 10, NULL, 0);
  size_t rl = makeRequest(req, sizeof req, 911, 65507, 0x07,
                          V_M2_BOOTS, V_M2_REQ_TIME, "telemetry", pdu, pl);
  ok_(rl > 0, "wide-oid: build GET request");
  int res = agentProcess(&s_agent, req, rl, V_M2_PROC_MS,
                         s_out, sizeof s_out, &n);
  ok_(res == AGENT_RESPONSE, "wide-oid: GET response (no genErr)");

  uint8_t pduTag; uint32_t reqId, status, idx;
  BerVarbind vbs[2]; size_t nvbs = 0;
  uint8_t plain[600]; size_t plainLen = 0;
  ok_(res == AGENT_RESPONSE && inspectResponse(s_out, n, &pduTag, &reqId,
      &status, &idx, vbs, 2, &nvbs, plain, &plainLen) == 0,
      "wide-oid: parses");
  ok_(nvbs == 1 && status == 0, "wide-oid: single varbind, no error status");
  ok_(vbs[0].nameLen == 10 &&
      memcmp(vbs[0].name, kWideOid, 10 * sizeof(uint32_t)) == 0,
      "wide-oid: varbind name");
  ok_(vbs[0].decValueTag == BER_TAG_OID, "wide-oid: OID value tag");
  {
    uint32_t arcs[BER_OID_MAX_ARCS]; size_t na = BER_OID_MAX_ARCS; size_t p = 0;
    uint8_t oidTlv[200];
    int ot = berEncodeTlv(oidTlv, sizeof oidTlv, vbs[0].decValueTag,
                          plain + vbs[0].decValueOff, vbs[0].decValueLen);
    ok_(ot > 0, "wide-oid: value TLV reassembled");
    p = 0;
    ok_(berDecodeOid(oidTlv, (size_t)ot, &p, arcs, &na) >= 0 &&
        na == MIB_ARCS_MAX, "wide-oid: 32 arcs decoded");
    ok_(arcs[0] == 1 && arcs[1] == 3, "wide-oid: leading arcs");
    bool allMax = true;
    for (size_t i = 2; i < MIB_ARCS_MAX; i++)
      if (arcs[i] != 0xFFFFFFFFu) allMax = false;
    ok_(allMax, "wide-oid: maximal subids preserved");
  }

  printf("  %d checks, %d failures\n", checks, fails);
}

int test_agent(void) {
  test_m2();
  test_decrypt_failure_report();
  test_agent_init_oversize_engineid();
  test_engine_clock();
  test_wide_oid_value();
  return fails;
}