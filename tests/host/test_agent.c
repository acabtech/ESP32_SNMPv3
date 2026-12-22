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

// Per-section summary: print the checks added since the previous section
// (checks/fails are cumulative for the file). Keeps the section counts
// additive for tests/host/README.md.
static int s_mark = 0;
static void markSummary(void) {
  printf("  %d checks, %d failures\n", checks - s_mark, fails);
  s_mark = checks;
}

static AgentState s_agent;
static uint8_t s_out[AGENT_MAX_MSG + 128];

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

  ok_(agentInit(&s_agent, V_M2_ENGID, V_M2_ENGID_LEN, V_M2_BOOTS,
            V_M2_INIT_MS, 1500) == 0, "init: valid engine id accepted");
  s_agent.saltCounter = ((uint64_t)V_M2_BOOTS << 32) | (V_M2_INIT_MS / 1000);
  ok_(agentAddUser(&s_agent, "telemetry", V_MSG_B_AUTHKEY, V_MSG_B_PRIVKEY) == 0,
      "agent: add user telemetry");
  ok_(agentAddUser(&s_agent, "this_username_is_way_too_long_for_buffer", V_MSG_B_AUTHKEY,
                   V_MSG_B_PRIVKEY) < 0,
      "agent: reject oversized username (#23)");
}

// --- request building (uses oracle-verified USM primitives) ------------------

static const uint8_t kSalt1[8] = {0, 0, 0, 0, 0, 0, 0, 1};

static size_t makeRequestKey(uint8_t* out, size_t cap,
                             uint32_t msgId, uint32_t maxMsg, uint8_t flags,
                             uint32_t boots, uint32_t time,
                             const char* user,
                             const uint8_t* pduTlv, size_t pduLen,
                             const uint8_t* privKey);

// #61 helper: authPriv envelope whose msgData is EMPTY (sdl == 0) —
// structurally valid, MAC valid, but there is nothing to decrypt.
static size_t makeEmptyPrivRequest(uint8_t* out, size_t cap, uint32_t msgId) {
  static uint8_t sec[256];
  size_t secLen = 0;
  static const uint8_t zeroAuth[SNMPV3_SHA256_MAC] = {0};
  int r = usmBuildSecurityParams(sec, sizeof sec, V_M2_ENGID, V_M2_ENGID_LEN,
                                 V_M2_BOOTS, V_M2_REQ_TIME,
                                 (const uint8_t*)"telemetry", 9,
                                 zeroAuth, kSalt1, &secLen);
  if (r < 0) return 0;
  r = berEncodeV3Message(out, cap, msgId, 65507, 0x07, 3, sec, secLen,
                         sec, 0);   // empty msgData content
  if (r < 0) return 0;
  size_t msgLen = (size_t)r;

  // MAC patch, same as makeRequest
  uint8_t ver; uint32_t mid, msize; uint8_t fl, sm;
  size_t spo, spl, sdo, sdl;
  r = berDecodeV3Message(out, msgLen, &ver, &mid, &msize, &fl, &sm,
                         &spo, &spl, &sdo, &sdl);
  if (r < 0) return 0;
  size_t pos = 0; uint8_t tag; size_t len;
  if (berDecodeTlv(out + spo, spl, &pos, &tag, &len) < 0) return 0;
  size_t seqEnd = pos + len;
  for (int i = 0; i < 4; i++) {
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
  return makeRequestKey(out, cap, msgId, maxMsg, flags, boots, time, user,
                        pduTlv, pduLen, V_MSG_B_PRIVKEY);
}

// Variant with an explicit privacy key: encrypting the scopedPDU with the
// WRONG key (while keeping the MAC valid, since the MAC is computed over the
// final message) is the only way to reach the agent's post-decrypt garbage
// paths — CFB has no integrity, so decryption "succeeds" and yields junk.
static size_t makeRequestKey(uint8_t* out, size_t cap,
                             uint32_t msgId, uint32_t maxMsg, uint8_t flags,
                             uint32_t boots, uint32_t time,
                             const char* user,
                             const uint8_t* pduTlv, size_t pduLen,
                             const uint8_t* privKey) {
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
    if (usmAesCfbEncrypt(privKey, iv, scoped, ct, scopedLen) < 0) return 0;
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
    if (bodyLen > AGENT_MAX_MSG) return -1;
    if (usmAesCfbDecrypt(V_MSG_B_PRIVKEY, iv, body, plain, bodyLen) < 0)
      return -1;
  } else {
    if (bodyLen > AGENT_MAX_MSG) return -1;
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
// 40-row single-column table for the GetBulk capacity tests (#86).
static size_t bulk_rows(void) { return 40; }
static int32_t bulk_cell(size_t row, size_t col) {
  (void)col;
  return (int32_t)(row + 1);
}
// Maximal OCTET STRING for the oversized-response fallback test (#87).
static size_t bigOctetsGetter(char* out, size_t cap) {
  if (cap < MIB_OCTETS_MAX) return MIB_OCTETS_MAX;  // signal required length
  memset(out, 'Z', MIB_OCTETS_MAX);
  return MIB_OCTETS_MAX;
}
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
  uint8_t plain[AGENT_MAX_MSG]; size_t plainLen = 0;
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
    uint8_t plain[AGENT_MAX_MSG]; size_t plainLen = 0;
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
    uint8_t plain[AGENT_MAX_MSG]; size_t plainLen = 0;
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
      uint8_t plain[AGENT_MAX_MSG]; size_t plainLen = 0;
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
      uint8_t plain[AGENT_MAX_MSG]; size_t plainLen = 0;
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
      uint8_t plain[AGENT_MAX_MSG]; size_t plainLen = 0;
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
      uint8_t plain[AGENT_MAX_MSG]; size_t plainLen = 0;
      ok_(res == AGENT_RESPONSE && inspectResponse(s_out, n, &pduTag, &reqId,
          &status, &idx, vbs, 32, &nvbs, plain, &plainLen) == 0,
          "bulk: parses");
      // The walk spans the shared static MIB (system + app + table + test
      // leaves registered by earlier tests). With max-repetitions 25 we
      // expect 25 varbinds in monotonic order starting at sysDescr.0.
      ok_(nvbs == 25, "bulk: returns max-repetitions varbinds");
      ok_(nvbs >= 1 && vbs[0].nameLen == 9 &&
          vbs[0].name[7] == 1 && vbs[0].name[8] == 0,
          "bulk: first is sysDescr.0");
      ok_(nvbs < 1 || vbs[nvbs - 1].decValueTag == BER_TAG_ENDOFMIBVIEW ||
          vbs[nvbs - 1].decValueTag != BER_TAG_NULL,
          "bulk: last varbind has a value or endOfMibView");
      // leaves appear in order: names monotonic (skip the trailing
      // endOfMibView varbind, which echoes the last leaf's name)
      int mono = 1;
      for (size_t i = 1; i + 1 < nvbs && mono; i++) {
        mono = mibArcCmp(vbs[i - 1].name, vbs[i - 1].nameLen,
                         vbs[i].name, vbs[i].nameLen) < 0;
      }
      ok_(mono, "bulk: monotonic order");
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
      uint8_t plain[AGENT_MAX_MSG]; size_t plainLen = 0;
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
      uint8_t plain[AGENT_MAX_MSG]; size_t plainLen = 0;
      ok_(res == AGENT_RESPONSE && inspectResponse(s_out, n, &pduTag, &reqId,
          &status, &idx, vbs, 2, &nvbs, plain, &plainLen) == 0,
          "SET-type: parses");
      ok_(status == 7 && idx == 1, "SET-type: wrongType@1");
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
      uint8_t plain[AGENT_MAX_MSG]; size_t plainLen = 0;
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
      uint8_t plain[AGENT_MAX_MSG]; size_t plainLen = 0;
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
      uint8_t plain[AGENT_MAX_MSG]; size_t plainLen = 0;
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

    // 9i-bis) SET rejects a non-minimal INTEGER encoding (#79) exactly like
    // the message BER decoder: 02 03 00 00 01 is a redundant encoding of 1.
    {
      const uint32_t kReject[10]= {1, 3, 6, 1, 4, 1, 67018, 99, 1, 0};
      const uint8_t nonMin[] = {0x02, 0x03, 0x00, 0x00, 0x01};
      size_t pl2 = makePdu(pdu, sizeof pdu, BER_TAG_SET_REQ, 4243, 0, 0,
                           kReject, 10, nonMin, sizeof nonMin);
      size_t rl2 = makeRequest(req, sizeof req, 910, 65507, 0x07,
                               V_M2_BOOTS, V_M2_REQ_TIME, "telemetry", pdu, pl2);
      res = agentProcess(&s_agent, req, rl2, V_M2_PROC_MS, s_out, sizeof s_out, &n);
      uint8_t pduTag; uint32_t reqId, status, idx;
      BerVarbind rvbs[2]; size_t rnvbs = 0;
      uint8_t plain[AGENT_MAX_MSG]; size_t plainLen = 0;
      ok_(res == AGENT_RESPONSE && inspectResponse(s_out, n, &pduTag, &reqId,
          &status, &idx, rvbs, 2, &rnvbs, plain, &plainLen) == 0,
          "SET-nonmin: parses");
      ok_(status == SNMP_ERR_WRONG_TYPE && idx == 1,
          "SET-nonmin: non-minimal INTEGER rejected as wrongType@1");
    }

    // 9i-ter) error responses must echo a request value TLV larger than the
    // per-varbind MIB scratch buffer (#76): a 200-byte OCTET STRING is
    // rejected by decodeMibValue (> MIB_OCTETS_MAX) but still has to be
    // echoed in the wrongType response instead of silently dropping it.
    {
      const uint32_t kName[9] = {1, 3, 6, 1, 2, 1, 1, 5, 0};
      uint8_t bigVal[200];
      memset(bigVal, 'A', sizeof bigVal);
      uint8_t valTlv[256];
      int vt = berEncodeOctetString(valTlv, sizeof valTlv, bigVal,
                                    sizeof bigVal);
      uint8_t bigPdu[512];
      size_t pl2 = makePdu(bigPdu, sizeof bigPdu, BER_TAG_SET_REQ, 4244, 0, 0,
                           kName, 9, valTlv, (size_t)vt);
      size_t rl2 = makeRequest(req, sizeof req, 912, 65507, 0x07,
                               V_M2_BOOTS, V_M2_REQ_TIME, "telemetry", bigPdu, pl2);
      res = agentProcess(&s_agent, req, rl2, V_M2_PROC_MS, s_out, sizeof s_out, &n);
      uint8_t pduTag; uint32_t reqId, status, idx;
      BerVarbind rvbs[2]; size_t rnvbs = 0;
      uint8_t plain[AGENT_MAX_MSG]; size_t plainLen = 0;
      ok_(res == AGENT_RESPONSE && inspectResponse(s_out, n, &pduTag, &reqId,
          &status, &idx, rvbs, 2, &rnvbs, plain, &plainLen) == 0,
          "SET-bigecho: parses");
      ok_(status == SNMP_ERR_WRONG_TYPE && idx == 1,
          "SET-bigecho: wrongType@1");
      ok_(rnvbs == 1 && rvbs[0].decValueTag == BER_TAG_OCTET_STRING &&
          rvbs[0].decValueLen == sizeof bigVal &&
          memcmp(plain + rvbs[0].decValueOff, bigVal, sizeof bigVal) == 0,
          "SET-bigecho: 200-byte request value echoed intact");
    }

    // 9j) duplicate OID in one SET: snapshot originals before applying, so a
    // later failure rolls back to the original value (#42).
    {
      const uint32_t kName[9]   = {1, 3, 6, 1, 2, 1, 1, 5, 0};
      const uint32_t kReject[10]= {1, 3, 6, 1, 4, 1, 67018, 99, 1, 0};
      uint8_t nameVal1[16], nameVal2[16], rejVal[8];
      int nvt1 = berEncodeOctetString(nameVal1, sizeof nameVal1, (const uint8_t*)"first", 5);
      int nvt2 = berEncodeOctetString(nameVal2, sizeof nameVal2, (const uint8_t*)"second", 6);
      int rvt = berEncodeInt32(rejVal, sizeof rejVal, 1234);
      BerVarbind vbs3[3];
      memset(vbs3, 0, sizeof vbs3);
      memcpy(vbs3[0].name, kName, sizeof kName);
      vbs3[0].nameLen = 9; vbs3[0].valueTlv = nameVal1; vbs3[0].valueLen = (size_t)nvt1;
      memcpy(vbs3[1].name, kName, sizeof kName);
      vbs3[1].nameLen = 9; vbs3[1].valueTlv = nameVal2; vbs3[1].valueLen = (size_t)nvt2;
      memcpy(vbs3[2].name, kReject, sizeof kReject);
      vbs3[2].nameLen = 10; vbs3[2].valueTlv = rejVal; vbs3[2].valueLen = (size_t)rvt;
      size_t pl2 = (size_t)berEncodePdu(pdu, sizeof pdu, BER_TAG_SET_REQ,
                                        4343, 0, 0, vbs3, 3);
      MibValue before;
      ok_(mibGet(kName, 9, &before) == 1, "SET-dup-oid: read sysName before");
      size_t rl2 = makeRequest(req, sizeof req, 911, 65507, 0x07,
                               V_M2_BOOTS, V_M2_REQ_TIME, "telemetry", pdu, pl2);
      res = agentProcess(&s_agent, req, rl2, V_M2_PROC_MS, s_out, sizeof s_out, &n);
      uint8_t pduTag; uint32_t reqId, status, idx;
      BerVarbind rvbs[4]; size_t rnvbs = 0;
      uint8_t plain[AGENT_MAX_MSG]; size_t plainLen = 0;
      ok_(res == AGENT_RESPONSE && inspectResponse(s_out, n, &pduTag, &reqId,
          &status, &idx, rvbs, 4, &rnvbs, plain, &plainLen) == 0,
          "SET-dup-oid: parses");
      ok_(status == SNMP_ERR_WRONG_VALUE && idx == 3, "SET-dup-oid: wrongValue@3");
      MibValue after;
      ok_(mibGet(kName, 9, &after) == 1, "SET-dup-oid: read sysName after");
      ok_(after.type == MIB_T_OCTETS && after.octetsLen == before.octetsLen &&
          memcmp(after.octets, before.octets, before.octetsLen) == 0,
          "SET-dup-oid: original restored after failed SET (#42)");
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
    uint8_t plain[AGENT_MAX_MSG]; size_t plainLen = 0;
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
    uint8_t plain[AGENT_MAX_MSG]; size_t plainLen = 0;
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
    uint8_t plain[AGENT_MAX_MSG]; size_t plainLen = 0;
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

  markSummary();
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


  markSummary();
}

// Diagnostic counters (v0.1.6): agentProcess tallies packets in/out, drops,
// parse errors, and mirrors the wrongDigests / notInTimeWindows usmStats
// events. Runs on a freshly re-initialised agent so the tallies are exact.
static void test_counters(void) {
  printf("== agent core: diagnostic counters ==\n");
  ok_(agentInit(&s_agent, V_M2_ENGID, V_M2_ENGID_LEN, V_M2_BOOTS,
            V_M2_INIT_MS, 1500) == 0, "init: valid engine id accepted");
  ok_(agentAddUser(&s_agent, "telemetry", V_MSG_B_AUTHKEY, V_MSG_B_PRIVKEY) == 0,
      "counters: fresh agent + user");

  size_t n = 0;
  // valid authPriv GET -> in + response, no failure tallies
  ok_(agentProcess(&s_agent, V_REQ_GET, sizeof V_REQ_GET, V_M2_PROC_MS,
                   s_out, sizeof s_out, &n) == AGENT_RESPONSE,
      "counters: GET processed");
  ok_(s_agent.counters.inPkts == 1 && s_agent.counters.outResponses == 1,
      "counters: valid request tallied");
  ok_(s_agent.counters.droppedPkts == 0 && s_agent.counters.parseErrors == 0 &&
      s_agent.counters.authFailures == 0 &&
      s_agent.counters.notInTimeWindows == 0,
      "counters: clean request has no failures");

  // malformed datagram -> drop + parse error
  uint8_t junk[20];
  memset(junk, 0xAA, sizeof junk);
  ok_(agentProcess(&s_agent, junk, sizeof junk, V_M2_PROC_MS,
                   s_out, sizeof s_out, &n) == AGENT_ERR_DROP,
      "counters: junk dropped");
  ok_(s_agent.counters.inPkts == 2 && s_agent.counters.droppedPkts == 1 &&
      s_agent.counters.parseErrors == 1,
      "counters: junk counted as in + drop + parse error");

  // replay (same msgId) -> silent NO_RESPONSE: an input, not a drop
  ok_(agentProcess(&s_agent, V_REQ_GET, sizeof V_REQ_GET, V_M2_PROC_MS,
                   s_out, sizeof s_out, &n) == AGENT_NO_RESPONSE,
      "counters: replay silent");
  ok_(s_agent.counters.inPkts == 3 && s_agent.counters.droppedPkts == 1 &&
      s_agent.counters.parseErrors == 1,
      "counters: replay is an input, not a drop");

  // tampered MAC -> wrongDigests report (a response) + authFailures mirror
  uint8_t bad[600];
  memcpy(bad, V_REQ_GET, sizeof V_REQ_GET);
  bad[sizeof V_REQ_GET - 1] ^= 0xFF;
  ok_(agentProcess(&s_agent, bad, sizeof V_REQ_GET, V_M2_PROC_MS,
                   s_out, sizeof s_out, &n) == AGENT_RESPONSE,
      "counters: tamper reported");
  ok_(s_agent.counters.authFailures == 1 && s_agent.stats[4] == 1,
      "counters: authFailures mirrors usmStatsWrongDigests");
  ok_(s_agent.counters.outResponses == 2, "counters: report is a response");

  // stale engine time -> notInTimeWindows report + mirror
  ok_(agentProcess(&s_agent, V_REQ_STALE, sizeof V_REQ_STALE, V_M2_PROC_MS,
                   s_out, sizeof s_out, &n) == AGENT_RESPONSE,
      "counters: stale reported");
  ok_(s_agent.counters.notInTimeWindows == 1 && s_agent.stats[1] == 1,
      "counters: notInTimeWindows mirrors usmStatsNotInTimeWindows");

  // --- #62: agentInit rejects NULL/empty/oversized engine ID (no clamp) ----
  {
    AgentState tmp;
    ok_(agentInit(&tmp, NULL, 5, 1, 0, 1500) == -1,
        "counters: agentInit NULL engineId rejected");
    ok_(agentInit(&tmp, V_M2_ENGID, 0, 1, 0, 1500) == -1,
        "counters: agentInit empty engineId rejected");
    uint8_t bigId[33];
    memset(bigId, 0x42, sizeof bigId);
    ok_(agentInit(&tmp, bigId, sizeof bigId, 1, 0, 1500) == -1,
        "counters: agentInit 33-octet engineId rejected");
    ok_(agentInit(&tmp, bigId, 32, 1, 0, 1500) == 0,
        "counters: agentInit 32-octet engineId accepted");
    ok_(tmp.engineIdLen == 32 && tmp.engineId[0] == 0x42,
        "counters: agentInit 32-octet engineId kept intact");
  }

  // --- #63: post-decrypt garbage is a parse error (documented invariant) ---
  {
    uint32_t pe = s_agent.counters.parseErrors;
    uint32_t dp = s_agent.counters.droppedPkts;
    // Valid envelope + MAC, but the scopedPDU was encrypted with the WRONG
    // priv key: CFB has no integrity, so decryption "succeeds" and the
    // plaintext (hence the scopedPDU decode) is garbage.
    uint8_t pdu[200], rq[700], badKey[16];
    memset(badKey, 0x5A, sizeof badKey);
    const uint32_t kName[9] = {1, 3, 6, 1, 2, 1, 1, 5, 0};
    size_t pl = makePdu(pdu, sizeof pdu, BER_TAG_GET_REQ, 63, 0, 0,
                        kName, 9, NULL, 0);
    size_t rl = makeRequestKey(rq, sizeof rq, 963, 65507, 0x07,
                               V_M2_BOOTS, V_M2_REQ_TIME, "telemetry", pdu, pl,
                               badKey);
    ok_(rl > 0, "scoped-garbage: wrong-key request built");
    size_t n2 = 0;
    ok_(agentProcess(&s_agent, rq, rl, V_M2_PROC_MS,
                     s_out, sizeof s_out, &n2) == AGENT_RESPONSE,
        "scoped-garbage: decryptionError Report sent");
    ok_(s_agent.counters.parseErrors == pe + 1 &&
        s_agent.counters.droppedPkts == dp,
        "scoped-garbage: parseErrors++ (documented invariant)");
    ok_(s_agent.stats[5] >= 1, "scoped-garbage: usmStatsDecryptionErrors++");
    // the Report must carry the decryptionErrors OID (index 5 -> +6)
    uint8_t pduTag; uint32_t reqId2, status, idx;
    BerVarbind vbs[2]; size_t nvbs = 0;
    uint8_t plain[AGENT_MAX_MSG]; size_t plainLen = 0;
    ok_(inspectResponse(s_out, n2, &pduTag, &reqId2, &status, &idx,
                        vbs, 2, &nvbs, plain, &plainLen) == 0,
        "scoped-garbage: report parses");
    ok_(pduTag == BER_TAG_REPORT && nvbs == 1 && vbs[0].nameLen == 11 &&
        memcmp(vbs[0].name, kStatsOid[5], 11 * sizeof(uint32_t)) == 0,
        "scoped-garbage: report carries usmStatsDecryptionErrors");
  }

  // --- #61: AES decrypt failure (empty ciphertext) -> decryptionError -------
  {
    uint32_t before5 = s_agent.stats[5];
    uint32_t beforePE = s_agent.counters.parseErrors;
    uint8_t rq[700];
    size_t rl = makeEmptyPrivRequest(rq, sizeof rq, 961);
    ok_(rl > 0, "decrypt-err: empty-ciphertext request built");
    size_t n2 = 0;
    ok_(agentProcess(&s_agent, rq, rl, V_M2_PROC_MS,
                     s_out, sizeof s_out, &n2) == AGENT_RESPONSE,
        "decrypt-err: decryptionError Report sent");
    ok_(s_agent.stats[5] == before5 + 1,
        "decrypt-err: usmStatsDecryptionErrors++");
    ok_(s_agent.counters.parseErrors == beforePE + 1,
        "decrypt-err: parseErrors mirrored");
    uint8_t pduTag; uint32_t reqId2, status, idx;
    BerVarbind vbs[2]; size_t nvbs = 0;
    uint8_t plain[AGENT_MAX_MSG]; size_t plainLen = 0;
    ok_(inspectResponse(s_out, n2, &pduTag, &reqId2, &status, &idx,
                        vbs, 2, &nvbs, plain, &plainLen) == 0,
        "decrypt-err: report parses");
    ok_(pduTag == BER_TAG_REPORT && nvbs == 1 && vbs[0].nameLen == 11 &&
        memcmp(vbs[0].name, kStatsOid[5], 11 * sizeof(uint32_t)) == 0,
        "decrypt-err: report carries usmStatsDecryptionErrors");
  }

  // --- #57: GETBULK returning exactly AGENT_MAX_VBS varbinds is valid ------
  {
    // The MIB walk from sysDescr.0 ends in endOfMibView before 32 varbinds,
    // so an exactly-full response can't be produced by repetition alone.
    // Instead verify the rule change directly: a GETBULK with
    // max-repetitions == AGENT_MAX_VBS whose walk terminates must return
    // its varbinds (error-status NO_ERROR), not tooBig with an empty list.
    // non-repeaters=0, max-repetitions=32, single column.
    uint8_t pdu[260], req[700];
    const uint32_t kFrom[] = {1, 3, 6, 1, 2, 1, 1, 1};
    BerVarbind vb;
    memset(&vb, 0, sizeof vb);
    memcpy(vb.name, kFrom, sizeof kFrom);
    vb.nameLen = 8;
    uint8_t nullTlv[4];
    int nt = berEncodeNull(nullTlv, sizeof nullTlv);
    vb.valueTlv = nullTlv; vb.valueLen = (size_t)nt;
    size_t pl = (size_t)berEncodePdu(pdu, sizeof pdu, BER_TAG_GET_BULK,
                                     57, 0, 32, &vb, 1);
    size_t rl = makeRequest(req, sizeof req, 957, 65507, 0x07,
                            V_M2_BOOTS, V_M2_REQ_TIME, "telemetry", pdu, pl);
    size_t n2 = 0;
    int res = agentProcess(&s_agent, req, rl, V_M2_PROC_MS,
                           s_out, sizeof s_out, &n2);
    ok_(res == AGENT_RESPONSE, "bulk-full: response");
    uint8_t pduTag; uint32_t reqId2, status, idx;
    BerVarbind vbs[32]; size_t nvbs = 0;
    uint8_t plain[AGENT_MAX_MSG]; size_t plainLen = 0;
    ok_(inspectResponse(s_out, n2, &pduTag, &reqId2, &status, &idx,
                        vbs, 32, &nvbs, plain, &plainLen) == 0,
        "bulk-full: parses");
    ok_(status == SNMP_ERR_NO_ERROR,
        "bulk-full: exactly-full walk not tooBig");
    ok_(nvbs >= 1 && nvbs <= 32, "bulk-full: varbinds present");
    (void)reqId2; (void)idx;
  }

  // --- #86: GETBULK must send tooBig, not silently truncate at 32 ----------
  {
    static const uint32_t kBulkBase[] = {1, 3, 6, 1, 4, 1, 67018, 98, 1};
    ok_(mibRegisterTableBase(kBulkBase, 9, bulk_rows, bulk_cell) >= 0,
        "bulk-cap: register 40-row table");

    BerVarbind vbReq[2];
    memset(vbReq, 0, sizeof vbReq);
    uint8_t nullTlv[4];
    int nt = berEncodeNull(nullTlv, sizeof nullTlv);
    for (int i = 0; i < 2; i++) {
      memcpy(vbReq[i].name, kBulkBase, sizeof kBulkBase);
      vbReq[i].nameLen = 9;
      vbReq[i].valueTlv = nullTlv;
      vbReq[i].valueLen = (size_t)nt;
    }

    // 2 repeater columns x 16 repetitions = exactly 32: complete, noError.
    uint8_t pdu[260], req[700], out[AGENT_MAX_MSG];
    size_t pl = (size_t)berEncodePdu(pdu, sizeof pdu, BER_TAG_GET_BULK,
                                     61, 0, 16, vbReq, 2);
    size_t rl = makeRequest(req, sizeof req, 1961, 65507, 0x07,
                            V_M2_BOOTS, V_M2_REQ_TIME, "telemetry", pdu, pl);
    size_t n2 = 0;
    ok_(agentProcess(&s_agent, req, rl, V_M2_PROC_MS, out, sizeof out, &n2) ==
        AGENT_RESPONSE, "bulk-cap: exact response");
    uint8_t pduTag; uint32_t reqId2, status, idx;
    BerVarbind vbs[32]; size_t nvbs = 0;
    uint8_t plain[AGENT_MAX_MSG]; size_t plainLen = 0;
    ok_(inspectResponse(out, n2, &pduTag, &reqId2, &status, &idx,
                        vbs, 32, &nvbs, plain, &plainLen) == 0,
        "bulk-cap: exact parses");
    ok_(status == SNMP_ERR_NO_ERROR && nvbs == 32,
        "bulk-cap: exactly-full response is noError, not tooBig");

    // 2 repeater columns x 32 repetitions = 64 requested: cannot fit -> tooBig.
    pl = (size_t)berEncodePdu(pdu, sizeof pdu, BER_TAG_GET_BULK,
                               62, 0, 32, vbReq, 2);
    rl = makeRequest(req, sizeof req, 1962, 65507, 0x07,
                     V_M2_BOOTS, V_M2_REQ_TIME, "telemetry", pdu, pl);
    n2 = 0;
    ok_(agentProcess(&s_agent, req, rl, V_M2_PROC_MS, out, sizeof out, &n2) ==
        AGENT_RESPONSE, "bulk-cap: truncated request answered");
    nvbs = 0;
    ok_(inspectResponse(out, n2, &pduTag, &reqId2, &status, &idx,
                        vbs, 32, &nvbs, plain, &plainLen) == 0,
        "bulk-cap: tooBig parses");
    ok_(status == SNMP_ERR_TOO_BIG && nvbs == 0,
        "bulk-cap: 64-wanted response is tooBig with no varbinds");
    (void)idx;
  }

  // --- #87: an unencodable response falls back to tooBig, not a drop ------
  {
    ok_(mibRegisterOctets("1.3.6.1.4.1.67018.97.1.0", bigOctetsGetter) >= 0,
        "resp-encap: register 128-byte octets leaf");
    static const uint32_t kBigOid[] = {1, 3, 6, 1, 4, 1, 67018, 97, 1, 0};
    static BerVarbind vbGet[32];
    memset(vbGet, 0, sizeof vbGet);
    uint8_t nullTlv[4];
    int nt = berEncodeNull(nullTlv, sizeof nullTlv);
    for (int i = 0; i < 32; i++) {
      memcpy(vbGet[i].name, kBigOid, sizeof kBigOid);
      vbGet[i].nameLen = sizeof kBigOid / sizeof kBigOid[0];
      vbGet[i].valueTlv = nullTlv;
      vbGet[i].valueLen = (size_t)nt;
    }
    uint8_t pdu[800], req[AGENT_MAX_MSG], out[AGENT_MAX_MSG];
    size_t pl = (size_t)berEncodePdu(pdu, sizeof pdu, BER_TAG_GET_REQ,
                                     63, 0, 0, vbGet, 32);
    size_t rl = makeRequest(req, sizeof req, 1963, 65507, 0x07,
                            V_M2_BOOTS, V_M2_REQ_TIME, "telemetry", pdu, pl);
    size_t n2 = 0;
    ok_(agentProcess(&s_agent, req, rl, V_M2_PROC_MS, out, sizeof out, &n2) ==
        AGENT_RESPONSE, "resp-encap: answered, not dropped");
    uint8_t pduTag; uint32_t reqId2, status, idx;
    BerVarbind vbs[32]; size_t nvbs = 0;
    uint8_t plain[AGENT_MAX_MSG]; size_t plainLen = 0;
    ok_(inspectResponse(out, n2, &pduTag, &reqId2, &status, &idx,
                        vbs, 32, &nvbs, plain, &plainLen) == 0,
        "resp-encap: parses");
    ok_(status == SNMP_ERR_TOO_BIG && nvbs == 0,
        "resp-encap: tooBig with no varbinds");
    (void)reqId2; (void)idx;
  }

  markSummary();
}

int test_agent(void) {
  test_m2();
  test_engine_clock();
  test_counters();
  return fails;
}