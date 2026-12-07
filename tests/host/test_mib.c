// test_mib.c — MIB registry tests (src/mib/MIB.c): parse/resolve/next/set/
// exceptions/tables/standard subtrees. No wire, no crypto.
//
// SPDX-License-Identifier: GPL-3.0
#include <stdio.h>
#include <string.h>

#include "mib/MIB.h"
#include "snmpv3_version.h"

static int fails = 0;
static int checks = 0;

#define ok_(cond, name) \
  do { checks++; if (!(cond)) { fails++; printf("  FAIL %s\n", name); } } while (0)

static uint32_t hook_uptime(void) { return 987654; }
static const uint8_t* hook_engid(void) { return (const uint8_t*)"\x80\x06\xaa\xbb\xcc\xdd\xee\xff"; }
static size_t hook_engidLen(void) { return 8; }
static uint32_t hook_boots(void) { return 7; }
static uint32_t hook_time(void)  { return 300; }
static uint32_t hook_maxmsg(void) { return 1500; }
static uint32_t hook_stat(size_t i) { return 100 + (uint32_t)i; }

static size_t tbl_rows(void) { return 2; }
static int32_t tbl_cell(size_t row, size_t col) { (void)col; return (int32_t)(row * 10); }

static size_t tbl2_rows(void) { return 2; }
static int32_t tbl2_cell(size_t row, size_t col) { (void)col; return (int32_t)(100 + row); }
static size_t tbl_empty_rows(void) { return 0; }
static int32_t tbl_empty_cell(size_t row, size_t col) { (void)row; (void)col; return 0; }

static int32_t g_appVal = -17;
static int32_t app_get(void) { return g_appVal; }
static bool app_set(int32_t v) { if (v > 1000) return false; g_appVal = v; return true; }

static int32_t app2_get(void) { return 42; }
static bool app2_set(int32_t v) { (void)v; return false; }   // always rejects

// typed app scalars
static uint32_t u32_get(void) { return 0xDEADBEEFu; }
static uint32_t ctr_get(void) { return 4294967295u; }   // Counter32 max
static uint32_t tt_get(void)  { return 987654321u; }
static size_t oct_get(char* out, size_t cap) {
  const char* s = "hello, snmp";
  size_t n = strlen(s);
  if (n >= cap) return cap + 1;               // did not fit -> genErr
  memcpy(out, s, n);
  return n;
}
static bool g_octFail = false;                // on-demand genErr for oct_big
static size_t oct_big_get(char* out, size_t cap) {
  (void)out;
  if (g_octFail) return cap + 1;              // never fits -> genErr
  const char* s = "ovr";
  memcpy(out, s, 3);
  return 3;
}

int test_mib(void) {
  printf("== MIB registry ==\n");

  // --- parse ---
  uint32_t a[MIB_ARCS_MAX];
  ok_(mibParseOid("1.3.6.1.4.1.67018.1.1.0", a, MIB_ARCS_MAX) == 10 &&
      a[6] == 67018, "parse: arcs + big arc");
  ok_(mibParseOid("", a, MIB_ARCS_MAX) == -1, "parse: empty");
  ok_(mibParseOid("1.3.6.", a, MIB_ARCS_MAX) == -1, "parse: trailing dot");
  ok_(mibParseOid("1.3.6.x", a, MIB_ARCS_MAX) == -1, "parse: garbage");
  ok_(mibParseOid("4294967295.1", a, MIB_ARCS_MAX) == 2 &&
      a[0] == 4294967295u, "parse: u32 arc");
  ok_(mibParseOid("4294967296.1", a, MIB_ARCS_MAX) == -1, "parse: >u32 arc");

  // --- hooks + system leaves ---
  MibSystemHooks h;
  memset(&h, 0, sizeof h);
  h.sysUpTime = hook_uptime;
  h.engineId = hook_engid;
  h.engineIdLen = hook_engidLen;
  h.engineBoots = hook_boots;
  h.engineTime = hook_time;
  h.engineMaxMessage = hook_maxmsg;
  h.usmStat = hook_stat;
  mibSetSystemHooks(&h);
  ok_(mibRegisterSystem() == 0, "system: register");
  ok_(mibRegisterSystem() == 0, "system: register idempotent");

  MibValue v;
  ok_(mibGet((uint32_t[]){1,3,6,1,2,1,1,1,0}, 9, &v) == 1 &&
      v.type == MIB_T_OCTETS &&
      v.octetsLen == strlen(SNMPV3_AGENT_NAME_VERSION) &&
      memcmp(v.octets, SNMPV3_AGENT_NAME_VERSION,
             strlen(SNMPV3_AGENT_NAME_VERSION)) == 0, "sys: sysDescr default");
  ok_(mibGet((uint32_t[]){1,3,6,1,2,1,1,2,0}, 9, &v) == 1 &&
      v.type == MIB_T_OID && v.arcsLen == 8 &&
      v.arcs[6] == 67018 && v.arcs[7] == 1, "sys: sysObjectID PEN 67018");
  ok_(mibGet((uint32_t[]){1,3,6,1,2,1,1,3,0}, 9, &v) == 1 &&
      v.type == MIB_T_TIMETICKS && v.u32 == 987654, "sys: sysUpTime");
  ok_(mibGet((uint32_t[]){1,3,6,1,2,1,1,7,0}, 9, &v) == 1 &&
      v.type == MIB_T_INT32 && v.u32 == 72, "sys: sysServices");
  ok_(mibGet((uint32_t[]){1,3,6,1,6,3,1,1,4,0}, 10, &v) == 1 &&
      v.type == MIB_T_OCTETS && v.octetsLen == 8 &&
      v.octets[2] == 0xaa, "sys: snmpEngineID");
  ok_(mibGet((uint32_t[]){1,3,6,1,6,3,1,1,5,0}, 10, &v) == 1 &&
      v.type == MIB_T_UINT32 && v.u32 == 7, "sys: snmpEngineBoots");
  ok_(mibGet((uint32_t[]){1,3,6,1,6,3,1,1,6,0}, 10, &v) == 1 &&
      v.type == MIB_T_UINT32 && v.u32 == 300, "sys: snmpEngineTime");
  ok_(mibGet((uint32_t[]){1,3,6,1,6,3,15,1,1,4,0}, 11, &v) == 1 &&
      v.type == MIB_T_COUNTER32 && v.u32 == 103, "sys: usmStats[3]");

  // --- app scalars (public-API style) ---
  ok_(mibRegisterInt32("1.3.6.1.4.1.67018.10.1.0", app_get, app_set) >= 0,
      "app: register RW");
  ok_(mibRegisterInt32("1.3.6.1.4.1.67018.10.1.0", app_get, app_set) == -1,
      "app: duplicate rejected");
  ok_(mibRegisterInt32("1.3.6.1.4.1.67018.10.2.0", app2_get, app2_set) >= 0,
      "app: register rejecting-setter");
  ok_(mibRegisterInt32("1.3.6.1.4.1.67018.10.3.0", app_get, NULL) >= 0,
      "app: register RO");
  ok_(mibRegisterInt32("1.3.6.1.4.1.67018.10.4.0", NULL, NULL) == -1,
      "app: getter NULL rejected");

  uint32_t kApp1[] = {1,3,6,1,4,1,67018,10,1,0};
  ok_(mibGet(kApp1, 10, &v) == 1 && v.type == MIB_T_INT32 && v.u32 == 0xFFFFFFEFu,
      "app: get initial -17");
  MibValue in;
  memset(&in, 0, sizeof in);
  in.type = MIB_T_INT32; in.u32 = 5;
  ok_(mibSet(kApp1, 10, &in) == MIB_SET_APPLIED, "app: set applied");
  ok_(mibGet(kApp1, 10, &v) == 1 && v.u32 == 5, "app: get after set");
  in.u32 = 2000;   // setter rejects >1000
  ok_(mibSet(kApp1, 10, &in) == MIB_SET_REJECTED, "app: setter rejection");
  in.type = MIB_T_OCTETS; in.u32 = 5;
  ok_(mibSet(kApp1, 10, &in) == MIB_SET_WRONG_TYPE, "app: wrong type");
  uint32_t kApp3[] = {1,3,6,1,4,1,67018,10,3,0};
  in.type = MIB_T_INT32; in.u32 = 5;
  ok_(mibSet(kApp3, 10, &in) == MIB_SET_READ_ONLY, "app: RO rejected");
  uint32_t kNo[] = {1,3,6,1,4,1,67018,99,9,0};
  ok_(mibSet(kNo, 10, &in) == MIB_SET_NO_SUCH, "app: unknown OID");

  // --- typed app scalars (Uint32 / Counter32 / TimeTicks / Octets) ---
  ok_(mibRegisterUint32("1.3.6.1.4.1.67018.11.1.0", u32_get) >= 0,
      "typed: register uint32");
  ok_(mibRegisterCounter32("1.3.6.1.4.1.67018.11.2.0", ctr_get) >= 0,
      "typed: register counter32");
  ok_(mibRegisterTimeTicks("1.3.6.1.4.1.67018.11.3.0", tt_get) >= 0,
      "typed: register timeticks");
  ok_(mibRegisterOctets("1.3.6.1.4.1.67018.11.4.0", oct_get) >= 0,
      "typed: register octets");
  ok_(mibRegisterUint32("1.3.6.1.4.1.67018.11.1.0", u32_get) == -1,
      "typed: duplicate rejected");
  ok_(mibRegisterUint32("1.3.6.1.4.1.67018.11.5.0", NULL) == -1,
      "typed: getter NULL rejected");
  ok_(mibRegisterCounter32("1.3.6.1.4.1.67018.11.1.0", ctr_get) == -1,
      "typed: dup across types rejected");
  ok_(mibRegisterUint32("1.3.6.1.4.1.67018.11.bad", u32_get) == -1,
      "typed: malformed OID rejected");

  uint32_t kU[] = {1,3,6,1,4,1,67018,11,1,0};
  ok_(mibGet(kU, 10, &v) == 1 && v.type == MIB_T_UINT32 &&
      v.u32 == 0xDEADBEEFu, "typed: get uint32");
  uint32_t kC[] = {1,3,6,1,4,1,67018,11,2,0};
  ok_(mibGet(kC, 10, &v) == 1 && v.type == MIB_T_COUNTER32 &&
      v.u32 == 4294967295u, "typed: get counter32 max");
  uint32_t kT[] = {1,3,6,1,4,1,67018,11,3,0};
  ok_(mibGet(kT, 10, &v) == 1 && v.type == MIB_T_TIMETICKS &&
      v.u32 == 987654321u, "typed: get timeticks");
  uint32_t kS[] = {1,3,6,1,4,1,67018,11,4,0};
  ok_(mibGet(kS, 10, &v) == 1 && v.type == MIB_T_OCTETS &&
      v.octetsLen == strlen("hello, snmp") &&
      memcmp(v.octets, "hello, snmp", v.octetsLen) == 0, "typed: get octets");
  in.type = MIB_T_UINT32; in.u32 = 1;
  ok_(mibSet(kU, 10, &in) == MIB_SET_READ_ONLY, "typed: set rejected (RO)");

  // Truncation: getter reports it could not fit -> GET fails (genErr path).
  // The leaf stays registered with a valid value (clear flag) so the shared
  // MIB walks in later suites remain healthy; the failure mode is toggled.
  ok_(mibRegisterOctets("1.3.6.1.4.1.67018.11.6.0", oct_big_get) >= 0,
      "typed: register oversize octets");
  uint32_t kOvr[] = {1,3,6,1,4,1,67018,11,6,0};
  g_octFail = true;
  ok_(mibGet(kOvr, 10, &v) == -1, "typed: oversize octets -> genErr");
  g_octFail = false;
  ok_(mibGet(kOvr, 10, &v) == 1 && v.type == MIB_T_OCTETS && v.octetsLen == 3,
      "typed: oversize octets recovers");

  // Register the dynamic table here so ordering checks below include it.
  uint32_t kTbl[] = {1,3,6,1,4,1,67018,20};
  ok_(mibRegisterTableBase(kTbl, 8, tbl_rows, tbl_cell) >= 0, "table: register");
  // The instance is <base>.<row>, so a MIB_ARCS_MAX-arc base cannot fit in
  // mibNext's MIB_ARCS_MAX-arc candidate buffers; reject it at registration.
  uint32_t kBig[MIB_ARCS_MAX];
  for (size_t i = 0; i < MIB_ARCS_MAX; i++) kBig[i] = 1;
  ok_(mibRegisterTableBase(kBig, MIB_ARCS_MAX, tbl_rows, tbl_cell) == -1,
      "table: full-length base rejected");

  // --- GetNext ordering (incl. the 67018 arc and prefix-first rule) ---
  uint32_t nxt[MIB_ARCS_MAX]; size_t nxtLen;
  uint32_t q[] = {1,3,6,1,4,1,67018,10,1,0};
  ok_(mibNext(q, 10, nxt, &nxtLen) == 1 && nxtLen == 10 &&
      nxt[8] == 2, "next: 10.1.0 -> 10.2.0");
  uint32_t qRoot[] = {1,3,6,1,4,1,67018};
  ok_(mibNext(qRoot, 7, nxt, &nxtLen) == 1 && nxtLen == 10 &&
      nxt[7] == 10 && nxt[8] == 1, "next: prefix-first into .10.1.0");
  uint32_t qMid[] = {1,3,6,1,4,1,67018,10,2,0};
  ok_(mibNext(qMid, 10, nxt, &nxtLen) == 1 && nxtLen == 10 &&
      nxt[8] == 3, "next: 10.2.0 -> 10.3.0");
  uint32_t qLast[] = {1,3,6,1,4,1,67018,10,3,0};
  // The typed app scalars (.11.*) follow the app subtree; the dynamic table
  // row 1 (1.3.6.1.4.1.67018.20.1) follows them.
  ok_(mibNext(qLast, 10, nxt, &nxtLen) == 1 && nxtLen == 10 &&
      nxt[7] == 11 && nxt[8] == 1 && nxt[9] == 0,
      "next: app subtree -> typed scalar");
  uint32_t qTypedLast[] = {1,3,6,1,4,1,67018,11,6,0};
  ok_(mibNext(qTypedLast, 10, nxt, &nxtLen) == 1 && nxtLen == 9 &&
      nxt[7] == 20 && nxt[8] == 1, "next: typed subtree -> table row 1");
  // exact: from the LAST registered leaf overall -> endOfMibView is covered
  // by the agent bulk test; here verify parent navigation:
  uint32_t qUnder[] = {1,3,6,1,4,1,67018,10,1};   // instance-less parent
  ok_(mibNext(qUnder, 9, nxt, &nxtLen) == 1 && nxtLen == 10 &&
      nxt[8] == 1 && nxt[9] == 0, "next: parent -> own instance .0");

  // --- exceptions ---
  uint32_t eUnder[] = {1,3,6,1,4,1,67018,10,1,1};
  ok_(mibNoSuchInstance(eUnder, 10), "exc: under registered -> noSuchInstance");
  uint32_t eParent[] = {1,3,6,1,4,1,67018,10};
  ok_(mibNoSuchInstance(eParent, 8), "exc: parent of registered -> noSuchInstance");
  ok_(!mibNoSuchInstance(kNo, 10), "exc: unrelated -> noSuchObject");
  ok_(!mibNoSuchInstance((uint32_t[]){1,3,6,1,88}, 5), "exc: foreign root");

  // --- table (registered above) ---
  uint32_t t1[] = {1,3,6,1,4,1,67018,20,1};
  ok_(mibGet(t1, 9, &v) == 1 && v.type == MIB_T_INT32 && v.u32 == 0,
      "table: row 1 = 0");
  uint32_t t2[] = {1,3,6,1,4,1,67018,20,2};
  ok_(mibGet(t2, 9, &v) == 1 && v.u32 == 10, "table: row 2 = 10");
  uint32_t t3[] = {1,3,6,1,4,1,67018,20,3};
  ok_(mibGet(t3, 9, &v) == 0, "table: row 3 missing");
  ok_(mibNext(t1, 9, nxt, &nxtLen) == 1 && nxtLen == 9 && nxt[8] == 2,
      "table: next row");
  uint32_t tq[] = {1,3,6,1,4,1,67018,20};
  ok_(mibNext(tq, 8, nxt, &nxtLen) == 1 && nxtLen == 9 && nxt[8] == 1,
      "table: base -> row 1");
  ok_(mibNoSuchInstance((uint32_t[]){1,3,6,1,4,1,67018,20,5}, 9),
      "table: out-of-range instance -> noSuchInstance");
  in.type = MIB_T_INT32; in.u32 = 1;
  ok_(mibSet(t1, 9, &in) == MIB_SET_READ_ONLY, "table: not settable");

  // --- multiple dynamic tables: walk across table boundaries (#3) ---
  // Registration order matters: the empty table sits between the two live
  // tables so a stale per-table candidate length would be exercised too.
  uint32_t kTbl2[] = {1,3,6,1,4,1,67018,30};
  ok_(mibRegisterTableBase(kTbl2, 8, tbl2_rows, tbl2_cell) >= 0,
      "tables: register second");
  uint32_t kTblEmpty[] = {1,3,6,1,4,1,67018,25};
  ok_(mibRegisterTableBase(kTblEmpty, 8, tbl_empty_rows, tbl_empty_cell) >= 0,
      "tables: register empty");

  // Just after the app scalars (.10.*) and before the first table (.20.*):
  // the table candidate must beat the later system subtrees (1.3.6.1.6.*).
  uint32_t aRoot[] = {1,3,6,1,4,1,67018,19};
  ok_(mibNext(aRoot, 8, nxt, &nxtLen) == 1 && nxtLen == 9 &&
      nxt[7] == 20 && nxt[8] == 1,
      "tables: before first table -> first table row 1");
  uint32_t a2[] = {1,3,6,1,4,1,67018,20,2};
  ok_(mibNext(t1, 9, nxt, &nxtLen) == 1 && nxtLen == 9 &&
      nxt[8] == 2,
      "tables: first table row 1 -> row 2");
  ok_(mibNext(a2, 9, nxt, &nxtLen) == 1 && nxtLen == 9 &&
      nxt[7] == 30 && nxt[8] == 1,
      "tables: cross boundary to second table row 1");
  uint32_t b1[] = {1,3,6,1,4,1,67018,30,1};
  uint32_t b2[] = {1,3,6,1,4,1,67018,30,2};
  ok_(mibNext(b1, 9, nxt, &nxtLen) == 1 && nxtLen == 9 &&
      nxt[8] == 2,
      "tables: second table row 1 -> row 2");
  // Second table is the last before the system subtrees; ensure the empty
  // table never yields a phantom candidate.
  ok_(mibNext(b2, 9, nxt, &nxtLen) == 1 &&
      !(nxtLen == 9 && nxt[7] == 25),
      "tables: empty table yields no candidate");

  // #22: NULL getter must be rejected at registration time.
  {
    uint32_t bad[] = {1,3,6,1,4,1,67018,99,0};
    ok_(mibRegisterCtx(bad, 9, MIB_T_INT32, NULL, NULL, NULL) == -1,
        "register: NULL getter rejected (#22)");
  }

  // #24: system text setter keeps bounds and NUL-terminates.
  {
    char longDescr[MIB_OCTETS_MAX + 8];
    memset(longDescr, 'd', sizeof longDescr - 1);
    longDescr[sizeof longDescr - 1] = '\0';
    mibSetSystemText(longDescr, NULL, NULL, NULL);
    MibValue dv;
    uint32_t sysDescrOid[] = {1,3,6,1,2,1,1,1,0};
    ok_(mibGet(sysDescrOid, 9, &dv) == 1 && dv.type == MIB_T_OCTETS &&
        dv.octetsLen < MIB_OCTETS_MAX,
        "sysDescr: oversized value not stored (#24)");
    char maxDescr[MIB_OCTETS_MAX];
    memset(maxDescr, 'x', MIB_OCTETS_MAX - 1);
    maxDescr[MIB_OCTETS_MAX - 1] = '\0';
    mibSetSystemText(maxDescr, NULL, NULL, NULL);
    ok_(mibGet(sysDescrOid, 9, &dv) == 1 && dv.octetsLen == MIB_OCTETS_MAX - 1,
        "sysDescr: max-length value stored (#24)");
    mibSetSystemText(SNMPV3_AGENT_NAME, "esp32-snmp", "", "");

    // Selective update: NULL keeps the current value of a string.
    mibSetSystemText(NULL, "new-name", NULL, "rack-4");
    uint32_t sysNameOid[] = {1,3,6,1,2,1,1,5,0};
    uint32_t sysLocOid[]  = {1,3,6,1,2,1,1,6,0};
    ok_(mibGet(sysNameOid, 9, &dv) == 1 && dv.octetsLen == 8 &&
        memcmp(dv.octets, "new-name", 8) == 0, "sys: sysName updated");
    ok_(mibGet(sysLocOid, 9, &dv) == 1 && dv.octetsLen == 6 &&
        memcmp(dv.octets, "rack-4", 6) == 0, "sys: sysLocation updated");
    ok_(mibGet(sysDescrOid, 9, &dv) == 1 &&
        dv.octetsLen == strlen(SNMPV3_AGENT_NAME) &&
        memcmp(dv.octets, SNMPV3_AGENT_NAME,
               strlen(SNMPV3_AGENT_NAME)) == 0,
        "sys: NULL keeps sysDescr");
  }

  // #17: registration must return post-sort leaf index.
  {
    int idx20 = mibRegisterInt32("1.3.6.1.4.1.67018.90.20.0", app_get, NULL);
    int idx10 = mibRegisterInt32("1.3.6.1.4.1.67018.90.10.0", app_get, NULL);
    int idx30 = mibRegisterInt32("1.3.6.1.4.1.67018.90.30.0", app_get, NULL);
    int idx15 = mibRegisterInt32("1.3.6.1.4.1.67018.90.15.0", app_get, NULL);
    ok_(idx20 >= 0 && idx10 == idx20,
        "register: index reflects post-sort position (#17)");
    ok_(idx30 == idx20 + 2 && idx15 == idx20 + 1,
        "register: later inserts return post-sort indices (#17)");
  }

  // #47: OID nested deeper under a dynamic table row is noSuchInstance.
  {
    uint32_t qDeep[] = {1,3,6,1,4,1,67018,30,1,999};  // kTbl2.<row>.extra
    ok_(mibNoSuchInstance(qDeep, 10),
        "tables: noSuchInstance for nested table OID (#47)");
  }

  printf("  %d checks, %d failures\n", checks, fails);
  return fails;
}