// AgentCore.c — SNMPv3 agent request-processing core (M2).
//
// Single-threaded by contract (the Arduino loop() drives it): scratch
// buffers are static. See AgentCore.h for the processing contract.
//
// SPDX-License-Identifier: GPL-3.0
#include "AgentCore.h"

#include <string.h>

#include "../ber/BER.h"
#include "../mib/MIB.h"

static int decodeIncomingPdu(const uint8_t* plain, size_t plainLen,
                             uint8_t* pduTag, uint32_t* reqId,
                             uint32_t* status, uint32_t* idx,
                             BerVarbind* vbs, size_t maxVbs, size_t* nvbs);
static bool statsVarbind(BerVarbind* vb, size_t statIdx, uint32_t value,
                         uint8_t* valueTlv, size_t valueTlvCap);

// usmStats OIDs: 1.3.6.1.6.3.15.1.1.<n>.0  (SNMP-USER-BASED-SM-MIB)
static const uint32_t kUsmStatsBase[] = {1, 3, 6, 1, 6, 3, 15, 1, 1};
#define USM_STATS_BASE_LEN (sizeof kUsmStatsBase / sizeof kUsmStatsBase[0])

#define USM_TIME_WINDOW 150u          // RFC 3414 §2.2.3
// USM_TIME_MAX (RFC 3414 engineTime range) lives in USM.h, shared with the
// usmTimeNow() clamp so both engine-clock paths obey the same bound.

#define AGENT_MAX_VBS 32              // varbinds processed per request

// Scratch buffers — the agent is single-threaded (loop()-driven).
static uint8_t     s_pdu[AGENT_MAX_MSG];
static uint8_t     s_scoped[AGENT_MAX_MSG + 64];
static uint8_t     s_ct[AGENT_MAX_MSG + 64];
static uint8_t     s_sec[256];
static size_t      s_secLen;
static uint8_t     s_plain[AGENT_MAX_MSG];
static uint8_t     s_vbValue[AGENT_MAX_VBS][MIB_VALUE_TLV_MAX];
static BerVarbind  s_vbs[AGENT_MAX_VBS];
static BerVarbind  s_outVbs[AGENT_MAX_VBS];

// --- init / users -----------------------------------------------------------

int agentInit(AgentState* s,
              const uint8_t* engineId, size_t engineIdLen,
              uint32_t boots, uint32_t nowMs, uint32_t maxMessageSize) {
  memset(s, 0, sizeof *s);
  // Fail-don't-clamp (issue #62): a silently clipped engine ID runs under a
  // different identity than the one the caller and the manager configured,
  // breaking discovery and localized keys in ways that are hard to diagnose.
  if (engineId == NULL || engineIdLen > sizeof s->engineId) return -1;
  memcpy(s->engineId, engineId, engineIdLen);
  s->engineIdLen = engineIdLen;
  s->clock.boots = boots;
  s->clock.time = 0;
  s->clock.monotonicMs = nowMs;
  s->maxMessageSize = maxMessageSize ? maxMessageSize : AGENT_MAX_MSG;
  // RFC 3826: salt unique per encrypted message; the boot/time seed keeps
  // uniqueness across reboots.
  s->saltCounter = ((uint64_t)boots << 32) | (uint64_t)(nowMs / 1000);
  return 0;
}

bool agentNextBoots(const AgentStore* store, uint32_t* boots) {
  if (boots == NULL) return false;
  uint32_t stored = 0;
  bool loaded = store != NULL && store->loadBoots != NULL &&
                store->loadBoots(&stored);
  // A missing value means first boot (or an erased NVS): start from 0 and
  // still persist, so the key is created now and later boots resume from it.
  uint32_t next = loaded ? stored : 0;
  if (next < USM_TIME_MAX) next += 1;
  else next = USM_TIME_MAX;   // RFC 3414 §2.3 upper bound
  *boots = next;
  return store != NULL && store->saveBoots != NULL &&
         store->saveBoots(next);
}

int agentAddUser(AgentState* s, const char* name,
                 const uint8_t* authKey, const uint8_t* privKey) {
  if (s->nUsers >= AGENT_MAX_USERS) return -1;
  if (name == NULL || authKey == NULL || privKey == NULL) return -1;
  size_t len = strlen(name);
  if (len == 0 || len >= AGENT_NAME_MAX) return -1;
  for (size_t i = 0; i < s->nUsers; i++) {
    if (s->users[i].nameLen == len &&
        memcmp(s->users[i].name, name, len) == 0)
      return -1;
  }
  AgentUser* u = &s->users[s->nUsers];
  strcpy(u->name, name);
  u->nameLen = len;
  memcpy(u->authKey, authKey, SNMPV3_SHA256_KEY);
  memcpy(u->privKey, privKey, SNMPV3_AES128_KEY);
  return (int)s->nUsers++;
}

// --- small helpers ----------------------------------------------------------

static bool memEq(const void* a, const void* b, size_t n) {
  return memcmp(a, b, n) == 0;
}

// Constant-time equality for MAC verification (RFC 2104 §4 / RFC 7860):
// early-exit memcmp leaks how many leading MAC bytes matched. OR-diffuse the
// XOR of every byte pair and test once at the end.
static bool ctMemEq(const void* a, const void* b, size_t n) {
  const uint8_t* x = (const uint8_t*)a;
  const uint8_t* y = (const uint8_t*)b;
  uint8_t diff = 0;
  for (size_t i = 0; i < n; i++) diff |= (uint8_t)(x[i] ^ y[i]);
  return diff == 0;
}

// Fresh authoritative engine time (seconds), keeping the clock current.
// Advances the monotonic anchor so usmTimeNow() downstream never
// double-counts the elapsed interval.
static uint32_t engineTimeNow(AgentState* s, uint32_t nowMs) {
  uint32_t elapsed = (uint32_t)((nowMs - (uint32_t)s->clock.monotonicMs) / 1000u);
  s->clock.time += elapsed;
  // Consume only the whole seconds just accounted for; keep the sub-second
  // remainder so frequent calls (e.g. 500 ms polling) still advance time.
  s->clock.monotonicMs += (uint64_t)elapsed * 1000u;
  if (s->clock.time > USM_TIME_MAX) s->clock.time = USM_TIME_MAX;
  return s->clock.time;
}

// Encode a MIB value into its BER TLV (application tags for SMI types).
static int encodeMibValue(uint8_t* out, size_t cap, const MibValue* v) {
  switch (v->type) {
    case MIB_T_INT32:
      return berEncodeInt32(out, cap, (int32_t)v->u32);
    case MIB_T_UINT32:
      return berEncodeUintTagged(out, cap, BER_TAG_UNSIGNED32, v->u32);
    case MIB_T_TIMETICKS:
      return berEncodeUintTagged(out, cap, BER_TAG_TIMETICKS, v->u32);
    case MIB_T_COUNTER32:
      return berEncodeUintTagged(out, cap, BER_TAG_COUNTER32, v->u32);
    case MIB_T_OCTETS:
      return berEncodeOctetString(out, cap, v->octets, v->octetsLen);
    case MIB_T_OID:
      return berEncodeOid(out, cap, v->arcs, v->arcsLen);
  }
  return -1;
}

static int encodeException(uint8_t* out, size_t cap, uint8_t tag) {
  return berEncodeTlv(out, cap, tag, NULL, 0);
}

// --- securityParameters -----------------------------------------------------

typedef struct {
  const uint8_t* engineId; size_t engineIdLen;
  uint32_t boots, time;
  const uint8_t* user;     size_t userLen;
  size_t authParamsOff;    // content offset, relative to the SEQUENCE start
  const uint8_t* salt;     // NULL unless the priv flag is set
} SecParams;

static int decodeSecParams(const uint8_t* sp, size_t spLen, uint8_t flags,
                           SecParams* p) {
  memset(p, 0, sizeof *p);
  size_t pos = 0;
  uint8_t tag; size_t len;
  int r = berDecodeTlv(sp, spLen, &pos, &tag, &len);
  if (r < 0 || tag != BER_TAG_SEQUENCE) return -1;
  size_t end = pos + len;

  r = berDecodeTlv(sp, end, &pos, &tag, &len);                 // engineID
  if (r < 0 || tag != BER_TAG_OCTET_STRING) return -1;
  p->engineId = sp + pos; p->engineIdLen = len;
  pos += len;

  r = berDecodeInt32(sp, end, &pos, (int32_t*)&p->boots);      // engineBoots
  if (r < 0) return -1;

  r = berDecodeInt32(sp, end, &pos, (int32_t*)&p->time);       // engineTime
  if (r < 0) return -1;

  r = berDecodeTlv(sp, end, &pos, &tag, &len);                 // userName
  if (r < 0 || tag != BER_TAG_OCTET_STRING) return -1;
  p->user = sp + pos; p->userLen = len;
  pos += len;

  r = berDecodeTlv(sp, end, &pos, &tag, &len);                 // authParams
  if (r < 0 || tag != BER_TAG_OCTET_STRING) return -1;
  if (flags & 0x01) {
    if (len != SNMPV3_SHA256_MAC) return -1;
    p->authParamsOff = pos;
  }
  pos += len;

  r = berDecodeTlv(sp, end, &pos, &tag, &len);                 // privParams
  if (r < 0 || tag != BER_TAG_OCTET_STRING) return -1;
  if (flags & 0x02) {
    if (len != SNMPV3_PRIV_SALT) return -1;
    p->salt = sp + pos;
  }
  pos += len;

  if (pos != end) return -1;
  return 0;
}

// --- message assembly -------------------------------------------------------

// Assemble the v3 message around a prepared PDU; encrypt and MAC-patch as
// flagged. user == NULL builds an unauthenticated report skeleton.
static int assembleMessage(AgentState* s,
                           const AgentUser* user,
                           uint32_t msgId, uint8_t flags,
                           const uint8_t* pdu, size_t pduLen,
                           uint8_t* out, size_t cap, size_t* outLen) {
  static const uint8_t zeroAuth[SNMPV3_SHA256_MAC] = {0};
  uint8_t salt[SNMPV3_PRIV_SALT] = {0};
  bool wantPriv = (flags & 0x02) != 0;

  // scopedPDU (always built in plaintext first)
  int r = berEncodeScopedPdu(s_scoped, sizeof s_scoped,
                             s->engineId, s->engineIdLen, (const uint8_t*)"", 0,
                             pdu, pduLen);
  if (r < 0) return r;
  size_t scopedLen = (size_t)r;

  // privacy: encrypt scoped with a fresh salt (RFC 3826 §3.1.3)
  if (wantPriv) {
    s->saltCounter++;
    for (int i = 0; i < SNMPV3_PRIV_SALT; i++)
      salt[i] = (uint8_t)(s->saltCounter >> (56 - 8 * i));
    uint8_t iv[SNMPV3_AES_IV];
    usmAesMakeIv(iv, s->clock.boots, s->clock.time, salt);
    r = usmAesCfbEncrypt(user->privKey, iv, s_scoped, s_ct, scopedLen);
    if (r < 0) return r;
  }

  // securityParameters (authParams zero — the MAC placeholder)
  static const uint8_t emptyName[1] = {0};
  r = usmBuildSecurityParams(s_sec, sizeof s_sec,
                             s->engineId, s->engineIdLen,
                             s->clock.boots, s->clock.time,
                             user ? (const uint8_t*)user->name : emptyName,
                             user ? user->nameLen : 0,
                             zeroAuth, salt, &s_secLen);
  if (r < 0) return r;

  // message envelope (scopedPDU is ciphertext when the priv flag is set)
  r = berEncodeV3Message(out, cap, msgId, s->maxMessageSize, flags, 3,
                         s_sec, s_secLen,
                         wantPriv ? s_ct : s_scoped,
                         scopedLen);
  if (r < 0) return r;
  size_t msgLen = (size_t)r;

  // MAC over the whole message with zeroed authParams, then patch (RFC 7860)
  if (flags & 0x01) {
    uint8_t ver; uint32_t mid, msize; uint8_t fl, sm;
    size_t spo, spl, sdo, sdl;
    r = berDecodeV3Message(out, msgLen, &ver, &mid, &msize, &fl, &sm,
                           &spo, &spl, &sdo, &sdl);
    if (r < 0) return r;
    SecParams sp;
    r = decodeSecParams(out + spo, spl, fl, &sp);
    if (r < 0) return r;
    uint8_t digest[SNMPV3_SHA256_KEY];
    r = usmHmacSha256(user->authKey, SNMPV3_SHA256_KEY, out, msgLen, digest);
    if (r < 0) return r;
    memcpy(out + spo + sp.authParamsOff, digest, SNMPV3_SHA256_MAC);
  }
  *outLen = msgLen;
  return 0;
}

// --- Report PDU (RFC 3412 §7.2.6, RFC 3414 §4) ------------------------------

static int buildReport(AgentState* s, uint32_t msgId,
                       uint32_t reqId, size_t statIdx, uint32_t statValue,
                       uint8_t* out, size_t cap, size_t* outLen) {
  uint8_t vbuf[8];
  BerVarbind vb;
  if (!statsVarbind(&vb, statIdx, statValue, vbuf, sizeof vbuf)) return -1;
  int r = berEncodePdu(s_pdu, sizeof s_pdu, BER_TAG_REPORT, reqId, 0, 0,
                       &vb, 1);
  if (r < 0) return r;
  // Reports are unauthenticated/unencrypted; the securityParameters carry
  // OUR engine ID/boots/time (that IS the discovery payload), empty user.
  return assembleMessage(s, NULL, msgId, 0x04, s_pdu, (size_t)r,
                         out, cap, outLen);
}

// usmStats report varbind: OID 1.3.6.1.6.3.15.1.1.<idx+1>.0 + Counter32.
static bool statsVarbind(BerVarbind* vb, size_t statIdx, uint32_t value,
                         uint8_t* valueTlv, size_t valueTlvCap) {
  if (statIdx >= 6) return false;
  memcpy(vb->name, kUsmStatsBase, sizeof kUsmStatsBase);
  vb->name[USM_STATS_BASE_LEN] = (uint32_t)(statIdx + 1);
  vb->name[USM_STATS_BASE_LEN + 1] = 0;
  vb->nameLen = USM_STATS_BASE_LEN + 2;
  int n = berEncodeUintTagged(valueTlv, valueTlvCap, BER_TAG_COUNTER32, value);
  if (n < 0) return false;
  vb->valueTlv = valueTlv;
  vb->valueLen = (size_t)n;
  return true;
}

// --- request parsing helpers ------------------------------------------------

// ScopedPDU region -> PDU header fields only. The VarBindList is skipped
// without decoding, so the result does not depend on the varbind count.
static int decodeIncomingPduHeader(const uint8_t* plain, size_t plainLen,
                                   uint8_t* pduTag, uint32_t* reqId,
                                   uint32_t* status, uint32_t* idx) {
  size_t pos = 0, ceo, cel, cno, cnl, po, pl;
  int r = berDecodeScopedPdu(plain, plainLen, &pos, &ceo, &cel, &cno, &cnl,
                             &po, &pl);
  if (r < 0) return r;
  pos = 0;
  return berDecodePduHeader(plain + po, pl, &pos, pduTag, reqId, status, idx,
                            NULL, NULL);
}

// Pull request-id out of a plaintext scopedPDU TLV region (best effort).
static void extractReqId(const uint8_t* scoped, size_t scopedLen,
                         uint32_t* reqId) {
  *reqId = 0;
  if (scoped == NULL || scopedLen < 8) return;
  uint8_t tag; uint32_t status, idx;
  if (decodeIncomingPduHeader(scoped, scopedLen, &tag, reqId,
                              &status, &idx) < 0)
    *reqId = 0;
}

// --- MIB dispatch helpers ---------------------------------------------------

// GET varbind: value or per-varbind exception. Returns 0 ok.
static int vbForGet(const BerVarbind* reqVb, BerVarbind* outVb,
                    uint8_t* valueBuf, size_t valueCap) {
  MibValue val;
  int r = mibGet(reqVb->name, reqVb->nameLen, &val);
  int n;
  if (r == 1) {
    n = encodeMibValue(valueBuf, valueCap, &val);
    if (n < 0) return -1;
  } else if (r == 0) {
    uint8_t exc = mibNoSuchInstance(reqVb->name, reqVb->nameLen)
                      ? BER_TAG_NOSUCHINSTANCE : BER_TAG_NOSUCHOBJECT;
    n = encodeException(valueBuf, valueCap, exc);
    if (n < 0) return -1;
  } else {
    return -1;  // getter failure -> caller emits genErr
  }
  memcpy(outVb->name, reqVb->name, reqVb->nameLen * sizeof outVb->name[0]);
  outVb->nameLen = reqVb->nameLen;
  outVb->valueTlv = valueBuf;
  outVb->valueLen = (size_t)n;
  return 0;
}

// GETNEXT varbind: successor or endOfMibView. Returns 0 ok (1 = eomv built).
static int vbForGetNext(const BerVarbind* reqVb, BerVarbind* outVb,
                        uint8_t* valueBuf, size_t valueCap) {
  uint32_t nextName[BER_OID_MAX_ARCS];
  size_t nextLen;
  if (mibNext(reqVb->name, reqVb->nameLen, nextName, &nextLen) == 0) {
    int n = encodeException(valueBuf, valueCap, BER_TAG_ENDOFMIBVIEW);
    if (n < 0) return -1;
    memcpy(outVb->name, reqVb->name, reqVb->nameLen * sizeof outVb->name[0]);
    outVb->nameLen = reqVb->nameLen;
    outVb->valueTlv = valueBuf;
    outVb->valueLen = (size_t)n;
    return 1;
  }
  MibValue val;
  if (mibGet(nextName, nextLen, &val) != 1) return -1;
  int n = encodeMibValue(valueBuf, valueCap, &val);
  if (n < 0) return -1;
  memcpy(outVb->name, nextName, nextLen * sizeof outVb->name[0]);
  outVb->nameLen = nextLen;
  outVb->valueTlv = valueBuf;
  outVb->valueLen = (size_t)n;
  return 0;
}

// Map a MIB set result to a PDU error-status (RFC 3416 §3 guidance).
static uint32_t setStatusFor(int mibResult) {
  switch (mibResult) {
    case MIB_SET_APPLIED:    return SNMP_ERR_NO_ERROR;
    case MIB_SET_NO_SUCH:    return SNMP_ERR_NOT_WRITABLE;
    case MIB_SET_READ_ONLY:  return SNMP_ERR_NOT_WRITABLE;
    case MIB_SET_WRONG_TYPE: return SNMP_ERR_WRONG_TYPE;
    case MIB_SET_REJECTED:   return SNMP_ERR_WRONG_VALUE;
    default:                 return SNMP_ERR_GEN_ERR;
  }
}

// Decode a varbind value TLV into a MibValue (SET support).
// `off`/`len` point at the value CONTENT octets (the TLV was already split by
// the varbind decoder), so INTEGER is decoded directly from those bytes.
static int decodeMibValue(const uint8_t* in, size_t off, size_t len,
                          uint8_t tag, MibValue* out) {
  memset(out, 0, sizeof *out);
  switch (tag) {
    case BER_TAG_INTEGER: {
      if (len == 0 || len > 4) return BER_ERR_OVERFLOW;
      // Reject non-minimal bodies (X.690 §8.3.2), same rule berDecodeInt32()
      // enforces: the leading 9 bits must not be all zeros or all ones.
      if (len > 1) {
        uint8_t b0 = in[off], b1 = in[off + 1];
        if ((b0 == 0x00 && !(b1 & 0x80)) || (b0 == 0xFF && (b1 & 0x80)))
          return BER_ERR_LENGTH;                     // non-minimal
      }
      // Unsigned accumulator avoids left-shifting a negative signed value.
      uint32_t v = (in[off] & 0x80) ? 0xFFFFFFFFu : 0;
      for (size_t i = 0; i < len; i++) v = (v << 8) | in[off + i];
      out->type = MIB_T_INT32;
      out->u32 = v;
      return 0;
    }
    case BER_TAG_OCTET_STRING:
      if (len > MIB_OCTETS_MAX) return BER_ERR_OVERFLOW;
      memcpy(out->octets, in + off, len);
      out->type = MIB_T_OCTETS;
      out->octetsLen = len;
      return 0;
    default:
      return BER_ERR_TYPE;
  }
}

// Echo a request varbind into the response list (error responses per
// RFC 3416 §4.2.x: "same values in request-id and variable-bindings").
static int echoVarbind(const BerVarbind* reqVb, const uint8_t* in,
                       BerVarbind* outVb, uint8_t* valueBuf, size_t valueCap) {
  int n = berEncodeTlv(valueBuf, valueCap, reqVb->decValueTag,
                       in + reqVb->decValueOff, reqVb->decValueLen);
  if (n < 0) return -1;
  memcpy(outVb->name, reqVb->name, reqVb->nameLen * sizeof outVb->name[0]);
  outVb->nameLen = reqVb->nameLen;
  outVb->valueTlv = valueBuf;
  outVb->valueLen = (size_t)n;
  return 0;
}

// --- main entry -------------------------------------------------------------

int agentProcess(AgentState* s, const uint8_t* in0, size_t inLen,
                 uint32_t nowMs, uint8_t* out, size_t cap, size_t* outLen) {
  *outLen = 0;
  if (inLen < 16 || inLen > AGENT_MAX_MSG) return AGENT_ERR_DROP;
  // Working copy: the MAC check zeroes authParams in place, so the
  // input must be mutable (callers may pass const/read-only memory).
  static uint8_t s_msg[AGENT_MAX_MSG];
  memcpy(s_msg, in0, inLen);
  const uint8_t* in = s_msg;

  engineTimeNow(s, nowMs);  // keep the authoritative clock fresh

  // 1) envelope
  uint8_t ver; uint32_t msgId, msgMax; uint8_t flags, secModel;
  size_t spo, spl, sdo, sdl;
  int r = berDecodeV3Message(in, inLen, &ver, &msgId, &msgMax, &flags,
                             &secModel, &spo, &spl, &sdo, &sdl);
  if (r < 0 || secModel != 3) return AGENT_ERR_DROP;

  // 2) securityParameters
  SecParams sp;
  if (decodeSecParams(in + spo, spl, flags, &sp) < 0) return AGENT_ERR_DROP;

  bool reportable = (flags & 0x04) != 0;
  bool wantAuth = (flags & 0x01) != 0;
  bool wantPriv = (flags & 0x02) != 0;

  // Best-effort request-id for reports (plaintext scopedPDU only).
  uint32_t reqId = 0;
  if (!wantPriv && sdl >= 8 && sdl <= sizeof s_plain) {
    memcpy(s_plain, in + sdo, sdl);
    extractReqId(s_plain, sdl, &reqId);
  }

  // --- security gate (RFC 3414 §3.2 order) --------------------------------
  if (!wantAuth || (wantAuth && !wantPriv)) {
    // noAuthNoPriv discovery (empty/unknown engine or user) is served; a
    // KNOWN user below its security level gets UnsupportedSecLevels.
    // authNoPriv is never served: the agent speaks authPriv only.
    bool engineUnknown = sp.engineIdLen != s->engineIdLen ||
                         (s->engineIdLen != 0 &&
                          !memEq(sp.engineId, s->engineId, s->engineIdLen));
    bool userKnown = false;
    for (size_t i = 0; i < s->nUsers; i++) {
      if (s->users[i].nameLen == sp.userLen &&
          memcmp(s->users[i].name, sp.user, sp.userLen) == 0) {
        userKnown = true;
        break;
      }
    }
    size_t statIdx;
    if (!wantAuth && engineUnknown) statIdx = 3;   // usmStatsUnknownEngineIDs
    else if (!wantAuth && !userKnown) statIdx = 2; // usmStatsUnknownUserNames
    else statIdx = 0;                               // usmStatsUnsupportedSecLevels
    s->stats[statIdx]++;
    if (!reportable) return AGENT_NO_RESPONSE;
    size_t n = 0;
    if (buildReport(s, msgId, reqId, statIdx, s->stats[statIdx],
                    out, cap, &n) == 0) {
      *outLen = n;
      return AGENT_RESPONSE;
    }
    return AGENT_ERR_DROP;
  }

  // authenticated paths: engineID must match (empty engineID is tolerated
  // for robustness — the MAC still pins the identity via localized keys).
  if (sp.engineIdLen != 0 &&
      (sp.engineIdLen != s->engineIdLen ||
       !memEq(sp.engineId, s->engineId, s->engineIdLen))) {
    s->stats[3]++;
    if (!reportable) return AGENT_NO_RESPONSE;
    size_t n = 0;
    if (buildReport(s, msgId, reqId, 3, s->stats[3], out, cap, &n) == 0) {
      *outLen = n;
      return AGENT_RESPONSE;
    }
    return AGENT_ERR_DROP;
  }

  // user lookup
  AgentUser* user = NULL;
  for (size_t i = 0; i < s->nUsers; i++) {
    if (s->users[i].nameLen == sp.userLen &&
        memcmp(s->users[i].name, sp.user, sp.userLen) == 0) {
      user = &s->users[i];
      break;
    }
  }
  if (user == NULL) {
    s->stats[2]++;
    if (!reportable) return AGENT_NO_RESPONSE;
    size_t n = 0;
    if (buildReport(s, msgId, reqId, 2, s->stats[2], out, cap, &n) == 0) {
      *outLen = n;
      return AGENT_RESPONSE;
    }
    return AGENT_ERR_DROP;
  }

  // MAC verify first (RFC 3414 §3.2 step 5: usmStatsWrongDigests), then the
  // timeliness window (step 6: usmStatsNotInTimeWindows). Zero authParams in
  // place, HMAC, compare, restore.
  {
    uint8_t digest[SNMPV3_SHA256_KEY];
    const uint8_t* macRcv = in + spo + sp.authParamsOff;
    uint8_t saved[SNMPV3_SHA256_MAC];
    memcpy(saved, macRcv, SNMPV3_SHA256_MAC);
    memset((void*)macRcv, 0, SNMPV3_SHA256_MAC);
    r = usmHmacSha256(user->authKey, SNMPV3_SHA256_KEY, in, inLen, digest);
    memcpy((void*)macRcv, saved, SNMPV3_SHA256_MAC);
    if (r < 0 || !ctMemEq(digest, saved, SNMPV3_SHA256_MAC)) {
      s->stats[4]++;
      if (!reportable) return AGENT_NO_RESPONSE;
      size_t n = 0;
      if (buildReport(s, msgId, reqId, 4, s->stats[4], out, cap, &n) == 0) {
        *outLen = n;
        return AGENT_RESPONSE;
      }
      return AGENT_ERR_DROP;
    }
  }

  // timeliness (RFC 3414 §3.2 step 6: after MAC verification)
  if (usmTimelinessCheck(&s->clock, sp.boots, sp.time, nowMs) < 0) {
    s->stats[1]++;
    if (!reportable) return AGENT_NO_RESPONSE;
    size_t n = 0;
    if (buildReport(s, msgId, reqId, 1, s->stats[1], out, cap, &n) == 0) {
      *outLen = n;
      return AGENT_RESPONSE;
    }
    return AGENT_ERR_DROP;
  }

  // replay cache (authenticated messages only; silent drop on repeat)
  for (size_t i = 0; i < AGENT_REPLAY_CACHE; i++) {
    if (s->seen[i].used && s->seen[i].msgId == msgId &&
        s->seen[i].userIdx == (size_t)(user - s->users)) {
      return AGENT_NO_RESPONSE;
    }
  }
  s->seen[s->seenCursor].used = true;
  s->seen[s->seenCursor].msgId = msgId;
  s->seen[s->seenCursor].userIdx = (size_t)(user - s->users);
  s->seenCursor = (s->seenCursor + 1) % AGENT_REPLAY_CACHE;

  // privacy: decrypt the scopedPDU (RFC 3826 §3.1.4)
  size_t plainLen;
  if (wantPriv) {
    if (sp.salt == NULL || sdl == 0 || sdl > sizeof s_plain) {
      // RFC 3414 §3.2.7: undecryptable ciphertext -> decryptionError
      s->stats[5]++;
      if (!reportable) return AGENT_NO_RESPONSE;
      size_t n = 0;
      if (buildReport(s, msgId, reqId, 5, s->stats[5], out, cap, &n) == 0) {
        *outLen = n;
        return AGENT_RESPONSE;
      }
      return AGENT_ERR_DROP;
    }
    uint8_t iv[SNMPV3_AES_IV];
    usmAesMakeIv(iv, sp.boots, sp.time, sp.salt);
    if (usmAesCfbDecrypt(user->privKey, iv, in + sdo, s_plain, sdl) < 0) {
      // Decrypt primitive failure (crypto backend error): count and report
      // like the sibling security-gate failures instead of silently dropping.
      s->stats[5]++;
      if (!reportable) return AGENT_NO_RESPONSE;
      size_t n = 0;
      if (buildReport(s, msgId, reqId, 5, s->stats[5], out, cap, &n) == 0) {
        *outLen = n;
        return AGENT_RESPONSE;
      }
      return AGENT_ERR_DROP;
    }
    plainLen = sdl;
  } else {
    if (sdl < 2 || sdl > sizeof s_plain) return AGENT_ERR_DROP;
    memcpy(s_plain, in + sdo, sdl);
    plainLen = sdl;
  }

  // scopedPDU + PDU parse
  uint8_t pduTag; uint32_t status, idx;
  size_t nvbs = 0;
  r = decodeIncomingPdu(s_plain, plainLen, &pduTag, &reqId, &status, &idx,
                        s_vbs, AGENT_MAX_VBS, &nvbs);
  if (r < 0) {
    if (r == BER_ERR_TOO_MANY_VBS) {
      // The message authenticated fine — the varbind list just exceeds the
      // agent's capacity (issue #50). Answer with a tooBig Response echoing
      // the request-id (reqId was parsed by the PDU header decode) instead
      // of misreporting a decryption failure (RFC 3416 §4.2.1).
      r = berEncodePdu(s_pdu, sizeof s_pdu, BER_TAG_RESPONSE, reqId,
                       SNMP_ERR_TOO_BIG, 0, NULL, 0);
      if (r < 0) return AGENT_ERR_DROP;
      size_t nOut = 0;
      if (assembleMessage(s, user, msgId, (uint8_t)(flags & 0x03),
                          s_pdu, (size_t)r, out, cap, &nOut) < 0)
        return AGENT_ERR_DROP;
      *outLen = nOut;
      return AGENT_RESPONSE;
    }
    // garbage after decrypt (or malformed plaintext)
    if (wantPriv) {
      s->stats[5]++;
      if (!reportable) return AGENT_NO_RESPONSE;
      size_t n = 0;
      if (buildReport(s, msgId, 0, 5, s->stats[5], out, cap, &n) == 0) {
        *outLen = n;
        return AGENT_RESPONSE;
      }
    }
    return AGENT_ERR_DROP;
  }

  // context: our engine only, default (empty) context only
  {
    size_t pos = 0, ceo, cel, cno, cnl, po, pl;
    if (berDecodeScopedPdu(s_plain, plainLen, &pos, &ceo, &cel, &cno, &cnl,
                           &po, &pl) < 0)
      return AGENT_ERR_DROP;
    if (cel != 0 && (cel != s->engineIdLen ||
                     memcmp(s_plain + ceo, s->engineId, cel) != 0))
      return AGENT_ERR_DROP;
    if (cnl != 0) return AGENT_ERR_DROP;
  }

  // --- dispatch -------------------------------------------------------------
  uint32_t errStatus = SNMP_ERR_NO_ERROR;
  uint32_t errIndex = 0;
  size_t nvbOut = 0;

  if (pduTag == BER_TAG_GET_REQ) {
    for (size_t i = 0; i < nvbs; i++) {
      if (vbForGet(&s_vbs[i], &s_outVbs[nvbOut],
                   s_vbValue[nvbOut], sizeof s_vbValue[nvbOut]) < 0) {
        errStatus = SNMP_ERR_GEN_ERR;
        errIndex = (uint32_t)(i + 1);
        break;
      }
      nvbOut++;
    }
  } else if (pduTag == BER_TAG_GET_NEXT_REQ) {
    for (size_t i = 0; i < nvbs; i++) {
      if (vbForGetNext(&s_vbs[i], &s_outVbs[nvbOut],
                       s_vbValue[nvbOut], sizeof s_vbValue[nvbOut]) < 0) {
        errStatus = SNMP_ERR_GEN_ERR;
        errIndex = (uint32_t)(i + 1);
        break;
      }
      nvbOut++;
    }
  } else if (pduTag == BER_TAG_GET_BULK) {
    // status = non-repeaters, idx = max-repetitions (RFC 3416 §4.2.3)
    size_t nonRep = status > nvbs ? nvbs : status;
    size_t maxRep = idx > 32 ? 32 : idx;
    for (size_t i = 0; i < nonRep && errStatus == SNMP_ERR_NO_ERROR; i++) {
      if (vbForGetNext(&s_vbs[i], &s_outVbs[nvbOut],
                       s_vbValue[nvbOut], sizeof s_vbValue[nvbOut]) < 0) {
        errStatus = SNMP_ERR_GEN_ERR;
        errIndex = (uint32_t)(i + 1);
      } else {
        nvbOut++;
      }
    }

    // Repeating varbinds (RFC 3416 §4.2.3): one successor per repeater per
    // iteration, in request order (issue #91), so each value stays paired
    // with the OID a manager de-interleaves for that column. A column that
    // reaches endOfMibView is latched and keeps emitting endOfMibView in
    // later iterations to preserve that R-group alignment.
    size_t nCol = nvbs - nonRep;
    bool colDone[AGENT_MAX_VBS] = { false };
    for (size_t rep = 0; rep < maxRep && errStatus == SNMP_ERR_NO_ERROR; rep++) {
      size_t nDone = 0;
      for (size_t i = nonRep; i < nvbs; i++) {
        if (nvbOut >= AGENT_MAX_VBS) {
          // Varbind table full with repetitions still owed (issue #86):
          // RFC 3416 §4.2.3 — answer tooBig rather than silently
          // truncating the repeating columns.
          errStatus = SNMP_ERR_TOO_BIG;
          errIndex = 0;
          break;
        }
        // cursor: this column's last successor; a latched column re-queries
        // its request OID, which yields endOfMibView again.
        const BerVarbind* cursor =
            (!colDone[i] && rep > 0)
                ? &s_outVbs[nonRep + (rep - 1) * nCol + (i - nonRep)]
                : &s_vbs[i];
        int n = vbForGetNext(cursor, &s_outVbs[nvbOut],
                             s_vbValue[nvbOut], sizeof s_vbValue[nvbOut]);
        if (n < 0) {
          errStatus = SNMP_ERR_GEN_ERR;
          errIndex = (uint32_t)(i + 1);
          break;
        }
        nvbOut++;
        if (n == 1) {  // endOfMibView built for this column
          colDone[i] = true;
          nDone++;
        }
      }
      if (errStatus == SNMP_ERR_NO_ERROR && nDone == nCol)
        break;  // every column is exhausted: stop repeating
    }
  } else if (pduTag == BER_TAG_SET_REQ) {
    // Atomic SET (RFC 3416 §4.2.5): decode/validate all varbinds, snapshot
    // current values, then apply in order. On any failure restore the prefix
    // that was already applied so a failed multi-varbind SET commits nothing.
    static MibValue s_setVals[AGENT_MAX_VBS];
    static MibValue s_oldVals[AGENT_MAX_VBS];
    static bool s_hadOld[AGENT_MAX_VBS];

    for (size_t i = 0; i < nvbs && errStatus == SNMP_ERR_NO_ERROR; i++) {
      s_hadOld[i] = false;
      // decValueOff is rebased to the decrypted plaintext (s_plain).
      if (decodeMibValue(s_plain, s_vbs[i].decValueOff, s_vbs[i].decValueLen,
                         s_vbs[i].decValueTag, &s_setVals[i]) < 0) {
        errStatus = SNMP_ERR_WRONG_TYPE;
        errIndex = (uint32_t)(i + 1);
      }
    }
    size_t applied = 0;
    for (size_t i = 0; i < nvbs && errStatus == SNMP_ERR_NO_ERROR; i++) {
      if (mibGet(s_vbs[i].name, s_vbs[i].nameLen, &s_oldVals[i]) == 1)
        s_hadOld[i] = true;
      int mr = mibSet(s_vbs[i].name, s_vbs[i].nameLen, &s_setVals[i]);
      if (mr != MIB_SET_APPLIED) {
        errStatus = setStatusFor(mr);
        errIndex = (uint32_t)(i + 1);
        break;
      }
      applied = i + 1;
    }
    if (errStatus != SNMP_ERR_NO_ERROR) {
      // Roll back in reverse order; best-effort restore of prior values.
      for (size_t j = applied; j > 0; j--) {
        if (s_hadOld[j - 1])
          (void)mibSet(s_vbs[j - 1].name, s_vbs[j - 1].nameLen, &s_oldVals[j - 1]);
      }
    } else {
      // success: echo the CURRENT (post-set) values (RFC 3416 §4.2.5)
      for (size_t i = 0; i < nvbs; i++) {
        MibValue val;
        if (mibGet(s_vbs[i].name, s_vbs[i].nameLen, &val) != 1) {
          errStatus = SNMP_ERR_GEN_ERR;
          errIndex = (uint32_t)(i + 1);
          break;
        }
        int n = encodeMibValue(s_vbValue[i], sizeof s_vbValue[i], &val);
        if (n < 0) {
          errStatus = SNMP_ERR_GEN_ERR;
          errIndex = (uint32_t)(i + 1);
          break;
        }
        memcpy(s_outVbs[i].name, s_vbs[i].name,
               s_vbs[i].nameLen * sizeof s_outVbs[i].name[0]);
        s_outVbs[i].nameLen = s_vbs[i].nameLen;
        s_outVbs[i].valueTlv = s_vbValue[i];
        s_outVbs[i].valueLen = (size_t)n;
        nvbOut++;
      }
    }
  } else {
    // Responses/Reports/Traps/Informs/unknown PDUs: agent role ignores them.
    return AGENT_NO_RESPONSE;
  }

  // Error responses echo the REQUEST varbinds (RFC 3416 §4.2.x) except
  // tooBig which carries an empty list (§4.2.1/§4.2.2/§4.2.5).
  if (errStatus != SNMP_ERR_NO_ERROR && errStatus != SNMP_ERR_TOO_BIG) {
    nvbOut = 0;
    for (size_t i = 0; i < nvbs; i++) {
      if (echoVarbind(&s_vbs[i], s_plain, &s_outVbs[i],
                      s_vbValue[i], sizeof s_vbValue[i]) < 0) {
        // Echo buffer too small for this request varbind's value TLV
        // (issue #52): fall back to a tooBig response with an empty varbind
        // list — the same fallback used for oversized normal responses —
        // rather than dropping the error response entirely.
        errStatus = SNMP_ERR_TOO_BIG;
        nvbOut = 0;
        break;
      }
      nvbOut++;
    }
  }

  size_t nOut = 0;
  if (errStatus == SNMP_ERR_TOO_BIG) {
    r = berEncodePdu(s_pdu, sizeof s_pdu, BER_TAG_RESPONSE, reqId,
                     SNMP_ERR_TOO_BIG, 0, NULL, 0);
    if (r < 0) return AGENT_ERR_DROP;
  } else {
    r = berEncodePdu(s_pdu, sizeof s_pdu, BER_TAG_RESPONSE, reqId,
                     errStatus, errStatus == SNMP_ERR_NO_ERROR ? 0 : errIndex,
                     s_outVbs, nvbOut);
    if (r < 0) {
      // Legitimate request but the response cannot be encoded (fixed BER
      // scratch buffers, issue #87): fall back to the small empty-varbind
      // tooBig response rather than dropping the packet (RFC 3416 §4.2.1).
      r = berEncodePdu(s_pdu, sizeof s_pdu, BER_TAG_RESPONSE, reqId,
                       SNMP_ERR_TOO_BIG, 0, NULL, 0);
      if (r < 0) return AGENT_ERR_DROP;
    }
  }

  // mirror the request's security level; tooBig-clamp oversized responses
  {
    uint8_t rflags = (uint8_t)(flags & 0x03);
    uint32_t limit = msgMax < s->maxMessageSize ? msgMax : s->maxMessageSize;
    if (assembleMessage(s, user, msgId, rflags, s_pdu, (size_t)r,
                        out, cap, &nOut) < 0) {
      if (errStatus == SNMP_ERR_TOO_BIG) return AGENT_ERR_DROP;
      // Assembly failed for a normal response (issue #87): retry with the
      // empty-varbind tooBig response; only drop if that fails too.
      r = berEncodePdu(s_pdu, sizeof s_pdu, BER_TAG_RESPONSE, reqId,
                       SNMP_ERR_TOO_BIG, 0, NULL, 0);
      if (r < 0) return AGENT_ERR_DROP;
      if (assembleMessage(s, user, msgId, rflags, s_pdu, (size_t)r,
                          out, cap, &nOut) < 0)
        return AGENT_ERR_DROP;
    }
    if (nOut > limit) {
      r = berEncodePdu(s_pdu, sizeof s_pdu, BER_TAG_RESPONSE, reqId,
                       SNMP_ERR_TOO_BIG, 0, NULL, 0);
      if (r < 0) return AGENT_ERR_DROP;
      if (assembleMessage(s, user, msgId, rflags, s_pdu, (size_t)r,
                          out, cap, &nOut) < 0)
        return AGENT_ERR_DROP;
    }
  }
  *outLen = nOut;
  return AGENT_RESPONSE;
}

// decodeIncomingPdu: scopedPDU region -> PDU fields + varbinds.
// The varbind value offsets are rebased to the FULL plaintext buffer (the
// caller's `plain`), so SET/echo can read value octets directly from it.
static int decodeIncomingPdu(const uint8_t* plain, size_t plainLen,
                             uint8_t* pduTag, uint32_t* reqId,
                             uint32_t* status, uint32_t* idx,
                             BerVarbind* vbs, size_t maxVbs, size_t* nvbs) {
  size_t pos = 0, ceo, cel, cno, cnl, po, pl;
  int r = berDecodeScopedPdu(plain, plainLen, &pos, &ceo, &cel, &cno, &cnl,
                             &po, &pl);
  if (r < 0) return r;
  pos = 0;
  r = berDecodePdu(plain + po, pl, &pos, pduTag, reqId, status, idx,
                   vbs, maxVbs, nvbs);
  if (r < 0) return r;
  for (size_t i = 0; i < *nvbs; i++) vbs[i].decValueOff += po;
  return r;
}

// --- v3 notifications: traps / informs (M3) ---------------------------------

AgentUser* agentFindUser(AgentState* s, const char* name) {
  if (s == NULL || name == NULL) return NULL;
  size_t len = strlen(name);
  for (size_t i = 0; i < s->nUsers; i++) {
    if (s->users[i].nameLen == len &&
        memcmp(s->users[i].name, name, len) == 0)
      return &s->users[i];
  }
  return NULL;
}

// Standard notification varbind OIDs (RFC 3416 §4.2.6).
static const uint32_t kSysUpTimeOid[]   = {1, 3, 6, 1, 2, 1, 1, 3, 0};
static const uint32_t kSnmpTrapOidOid[] = {1, 3, 6, 1, 6, 3, 1, 1, 4, 1, 0};

int agentBuildNotification(AgentState* s, const AgentUser* user,
                           uint8_t pduTag, uint32_t msgId, uint32_t reqId,
                           const uint32_t* trapOid, size_t trapOidLen,
                           uint32_t uptimeTicks, uint32_t nowMs,
                           uint8_t* out, size_t cap, size_t* outLen) {
  if (s == NULL || user == NULL || trapOid == NULL || out == NULL ||
      outLen == NULL)
    return -1;
  if (trapOidLen == 0 || trapOidLen > BER_OID_MAX_ARCS) return -1;
  if (pduTag != BER_TAG_TRAP_V2 && pduTag != BER_TAG_INFORM_REQ) return -1;

  engineTimeNow(s, nowMs);   // refresh the authoritative clock

  uint8_t vb0[8], vb1[BER_OID_MAX_ARCS * 5 + 8], vb2[MIB_VALUE_TLV_MAX];
  BerVarbind vbs[3];
  size_t nvbs = 0;

  // 0) sysUpTime.0 = TimeTicks(uptimeTicks)
  int n = berEncodeUintTagged(vb0, sizeof vb0, BER_TAG_TIMETICKS, uptimeTicks);
  if (n < 0) return n;
  memset(&vbs[nvbs], 0, sizeof vbs[nvbs]);
  memcpy(vbs[nvbs].name, kSysUpTimeOid, sizeof kSysUpTimeOid);
  vbs[nvbs].nameLen = sizeof kSysUpTimeOid / sizeof kSysUpTimeOid[0];
  vbs[nvbs].valueTlv = vb0;
  vbs[nvbs].valueLen = (size_t)n;
  nvbs++;

  // 1) snmpTrapOID.0 = OID(trapOid)
  n = berEncodeOid(vb1, sizeof vb1, trapOid, trapOidLen);
  if (n < 0) return n;
  memset(&vbs[nvbs], 0, sizeof vbs[nvbs]);
  memcpy(vbs[nvbs].name, kSnmpTrapOidOid, sizeof kSnmpTrapOidOid);
  vbs[nvbs].nameLen = sizeof kSnmpTrapOidOid / sizeof kSnmpTrapOidOid[0];
  vbs[nvbs].valueTlv = vb1;
  vbs[nvbs].valueLen = (size_t)n;
  nvbs++;

  // 2) trapOid = current value (only when the object is registered)
  MibValue val;
  if (mibGet(trapOid, trapOidLen, &val) == 1) {
    n = encodeMibValue(vb2, sizeof vb2, &val);
    if (n < 0) return n;
    memset(&vbs[nvbs], 0, sizeof vbs[nvbs]);
    memcpy(vbs[nvbs].name, trapOid, trapOidLen * sizeof vbs[nvbs].name[0]);
    vbs[nvbs].nameLen = trapOidLen;
    vbs[nvbs].valueTlv = vb2;
    vbs[nvbs].valueLen = (size_t)n;
    nvbs++;
  }

  int r = berEncodePdu(s_pdu, sizeof s_pdu, pduTag, reqId, 0, 0, vbs, nvbs);
  if (r < 0) return r;

  // Traps are fire-and-forget (reportable=0); informs expect a Response
  // (reportable=1) so the manager can Report on error (RFC 3412 §7.1).
  uint8_t flags = (pduTag == BER_TAG_INFORM_REQ) ? 0x07 : 0x03;
  if (assembleMessage(s, user, msgId, flags, s_pdu, (size_t)r,
                      out, cap, outLen) < 0)
    return -1;
  // Never emit a notification exceeding our own msgMaxSize (issue #60):
  // receivers enforcing RFC 3412 msgMaxSize would silently discard it, and
  // the inbound path drops datagrams larger than AGENT_MAX_MSG as well.
  if (*outLen == 0 || *outLen > s->maxMessageSize) return -1;
  return 0;
}

int agentInformStart(AgentInform* inf, const uint8_t* msg, size_t msgLen,
                     uint32_t msgId, uint32_t reqId, uint32_t nowMs) {
  if (inf == NULL || msg == NULL || msgLen == 0 || msgLen > sizeof inf->msg) {
    if (inf != NULL) memset(inf, 0, sizeof *inf);
    return -1;
  }
  memset(inf, 0, sizeof *inf);
  memcpy(inf->msg, msg, msgLen);
  inf->msgLen = msgLen;
  inf->msgId = msgId;
  inf->reqId = reqId;
  inf->startMs = nowMs;
  inf->sentMs = nowMs;
  inf->attempts = 1;
  inf->active = true;
  return 0;
}

int agentInformTick(AgentInform* inf, uint32_t nowMs) {
  if (inf == NULL || !inf->active) return -1;
  if ((uint32_t)(nowMs - inf->startMs) >= AGENT_INFORM_TOTAL_MS) {
    inf->active = false;
    return -1;
  }
  if ((uint32_t)(nowMs - inf->sentMs) >= AGENT_INFORM_ATTEMPT_MS) {
    if (inf->attempts > AGENT_INFORM_MAX_RETRIES) {
      inf->active = false;
      return -1;
    }
    inf->attempts++;
    inf->sentMs = nowMs;
    return 1;
  }
  return 0;
}

int agentInformAck(AgentInform* inf, AgentState* s, const AgentUser* user,
                   const uint8_t* resp, size_t respLen, uint32_t nowMs) {
  if (inf == NULL || !inf->active || s == NULL || user == NULL) return 0;
  if (respLen < 16 || respLen > AGENT_MAX_MSG) return 0;

  static uint8_t buf[AGENT_MAX_MSG];
  memcpy(buf, resp, respLen);

  uint8_t ver; uint32_t msgId, msgMax; uint8_t flags, secModel;
  size_t spo, spl, sdo, sdl;
  if (berDecodeV3Message(buf, respLen, &ver, &msgId, &msgMax, &flags,
                         &secModel, &spo, &spl, &sdo, &sdl) < 0)
    return 0;
  if (secModel != 3) return 0;

  SecParams sp;
  if (decodeSecParams(buf + spo, spl, flags, &sp) < 0) return 0;

  // The authoritative engine is us (the inform sender): the manager echoes
  // our engineID and the user name (RFC 3412 §7.1).
  if (sp.engineIdLen != s->engineIdLen ||
      memcmp(sp.engineId, s->engineId, s->engineIdLen) != 0)
    return 0;
  if (sp.userLen != user->nameLen ||
      memcmp(sp.user, user->name, user->nameLen) != 0)
    return 0;

  // Keep the authoritative clock fresh and enforce timeliness (RFC 3414 §3.2)
  // before accepting an authenticated inform response.
  engineTimeNow(s, nowMs);
  if (usmTimelinessCheck(&s->clock, sp.boots, sp.time, nowMs) < 0) return 0;

  // Inform responses must be authPriv, mirroring the securityLevel the inform
  // was sent with (issue #77, RFC 3412 §7.1): an authNoPriv "ack" would
  // downgrade the confidentiality this agent established on the request.
  if ((flags & 0x03) != 0x03) return 0;
  {
    uint8_t digest[SNMPV3_SHA256_KEY];
    uint8_t saved[SNMPV3_SHA256_MAC];
    const uint8_t* mac = buf + spo + sp.authParamsOff;
    memcpy(saved, mac, SNMPV3_SHA256_MAC);
    memset((void*)mac, 0, SNMPV3_SHA256_MAC);
    int r = usmHmacSha256(user->authKey, SNMPV3_SHA256_KEY, buf, respLen,
                          digest);
    memcpy((void*)mac, saved, SNMPV3_SHA256_MAC);
    if (r < 0 || !ctMemEq(digest, saved, SNMPV3_SHA256_MAC)) return 0;
  }

  static uint8_t plain[AGENT_MAX_MSG];
  size_t plainLen;
  if (flags & 0x02) {
    if (sp.salt == NULL || sdl == 0 || sdl > sizeof plain) return 0;
    uint8_t iv[SNMPV3_AES_IV];
    usmAesMakeIv(iv, sp.boots, sp.time, sp.salt);
    if (usmAesCfbDecrypt(user->privKey, iv, buf + sdo, plain, sdl) < 0)
      return 0;
    plainLen = sdl;
  } else {
    if (sdl < 2 || sdl > sizeof plain) return 0;
    memcpy(plain, buf + sdo, sdl);
    plainLen = sdl;
  }

  static BerVarbind vbs[AGENT_MAX_VBS];
  uint8_t pduTag; uint32_t reqId, status, idx;
  size_t nvbs = 0;
  if (decodeIncomingPdu(plain, plainLen, &pduTag, &reqId, &status, &idx,
                        vbs, AGENT_MAX_VBS, &nvbs) < 0)
    return 0;
  if (pduTag != BER_TAG_RESPONSE || reqId != inf->reqId) return 0;

  inf->active = false;
  return 1;
}