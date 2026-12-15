/*
 * NNO Watcher Agent - runs on each company laptop as a Windows service and reports to the
 * NNO Watcher host, every 10 seconds, how much data each app and each website used.
 * Uses Windows' own event tracing (ETW), so nothing else (no Npcap) is installed.
 *
 *   nno-agent install --host 192.168.0.201 --key <key> [--port 8766]   (as Administrator)
 *   nno-agent uninstall      remove the service and its settings        (as Administrator)
 *   nno-agent status         is it installed and running, where does it report
 *   nno-agent console [--host IP --key KEY]   run in this window to test (as Administrator)
 *   nno-agent --selftest     check the event parsers
 *
 * It is deliberately visible: a normal service named "NNO Watcher Agent" whose description
 * says what it does. It records app names, site names and byte counts only - no page
 * contents, keystrokes or screenshots.
 */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <evntrace.h>
#include <evntcons.h>
#include <iphlpapi.h>
#include <wtsapi32.h>
#include <sddl.h>
#include <ctype.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SVC_NAME L"NNOWatcherAgent"
#define SVC_DISPLAY L"NNO Watcher Agent"
#define SVC_DESC L"Company IT monitoring: reports this laptop's network usage per app and per website to the IT dashboard (NNO Watcher). Installed by IT."
#define REG_PATH L"SOFTWARE\\NNO Watcher Agent"
#define SESSION_NAME L"NNO Watcher Agent"
#define REPORT_SECS 10
/* Report text kept while the host is unreachable (~1 hour of a busy laptop). Must stay under the
 * host's 1 MB report limit, because it is sent as one report when the host is back.
 * ponytail: appends text; merge into totals instead if laptops need to buffer for days. */
#define MAX_PENDING (900 * 1024)

/* Microsoft-Windows-DNS-Client and Microsoft-Windows-Kernel-Network */
static const GUID DNS_CLIENT = {0x1c95126e, 0x7eea, 0x49a9, {0xa3, 0xfe, 0xa3, 0x78, 0xb0, 0x3d, 0xdb, 0x4d}};
static const GUID KERNEL_NET = {0x7dd42a49, 0x5329, 0x4832, {0x8d, 0xfd, 0x43, 0xd9, 0x79, 0x15, 0x3a, 0x88}};

typedef struct { char host[64]; int port; char key[128]; } Config;

/* ---------- Logging: console, or a small file for the service ---------- */
static int g_console;

static void logf_(const char *fmt, ...) {
    char line[512];
    SYSTEMTIME t;
    va_list ap;
    GetLocalTime(&t);
    int k = snprintf(line, sizeof line, "%04d-%02d-%02d %02d:%02d:%02d ", t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond);
    va_start(ap, fmt);
    vsnprintf(line + k, sizeof line - (size_t)k, fmt, ap);
    va_end(ap);
    if (g_console) { printf("%s\n", line); return; }
    char path[MAX_PATH];
    ExpandEnvironmentStringsA("%ProgramData%\\NNO Watcher Agent", path, MAX_PATH);
    CreateDirectoryA(path, NULL);
    strncat(path, "\\agent.log", MAX_PATH - strlen(path) - 1);
    WIN32_FILE_ATTRIBUTE_DATA fa;
    int big = GetFileAttributesExA(path, GetFileExInfoStandard, &fa) && fa.nFileSizeLow > 1024 * 1024;
    FILE *f = fopen(path, big ? "w" : "a"); /* ponytail: truncate at 1 MB instead of rotating */
    if (f) { fprintf(f, "%s\n", line); fclose(f); }
}

/* ---------- What we count between reports ---------- */
typedef struct { uint8_t fam; uint8_t a[16]; } Addr; /* fam 4 or 6; 0 = empty slot */

#define IPS 8192   /* remote addresses per report period */
#define NAMES 8192 /* address -> site name, learned from DNS answers */
#define PIDS 2048
#define LOOKUPS 1024
typedef struct { Addr k; uint64_t down, up; } IpUse;
typedef struct { Addr k; char name[128]; } IpName;
typedef struct { DWORD pid; int used; uint64_t down, up; char exe[64]; } PidUse;
typedef struct { char name[128]; unsigned hits; } Lookup;

static IpUse g_ips[IPS];
static int g_nips;
static IpName g_names[NAMES];
static PidUse g_pids[PIDS];
static Lookup g_look[LOOKUPS];
static int g_nlook;
static SRWLOCK g_lock = SRWLOCK_INIT;

static uint32_t addr_hash(const Addr *x) {
    uint32_t h = 2166136261u;
    for (int i = 0; i < 16; i++) h = (h ^ x->a[i]) * 16777619u;
    return h ^ x->fam;
}
static int addr_eq(const Addr *x, const Addr *y) { return x->fam == y->fam && !memcmp(x->a, y->a, 16); }

static void addr_str(const Addr *a, char *out, size_t n) {
    if (!inet_ntop(a->fam == 4 ? AF_INET : AF_INET6, a->a, out, n)) snprintf(out, n, "?");
}

static int is_loopback(const Addr *a) {
    static const uint8_t v6lo[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    if (a->fam == 4) return a->a[0] == 127 || (!a->a[0] && !a->a[1] && !a->a[2] && !a->a[3]);
    return !memcmp(a->a, v6lo, 16);
}

/* Caller holds g_lock. */
static void ip_add(const Addr *k, int down, uint32_t size) {
    uint32_t i = addr_hash(k) & (IPS - 1);
    while (g_ips[i].k.fam && !addr_eq(&g_ips[i].k, k)) i = (i + 1) & (IPS - 1);
    if (!g_ips[i].k.fam) {
        if (g_nips >= IPS * 3 / 4) return; /* ponytail: >6,000 remotes in 10 s; app totals still count it */
        g_ips[i].k = *k;
        g_nips++;
    }
    if (down) g_ips[i].down += size; else g_ips[i].up += size;
}

static void name_set(const Addr *k, const char *name) {
    uint32_t h = addr_hash(k);
    for (int p = 0; p < 8; p++) { /* short probe; when crowded, overwrite the home slot */
        IpName *e = &g_names[(h + (uint32_t)p) & (NAMES - 1)];
        if (!e->k.fam || addr_eq(&e->k, k)) { e->k = *k; snprintf(e->name, sizeof e->name, "%s", name); return; }
    }
    g_names[h & (NAMES - 1)].k = *k;
    snprintf(g_names[h & (NAMES - 1)].name, sizeof g_names[0].name, "%s", name);
}

static const char *name_get(const Addr *k) {
    uint32_t h = addr_hash(k);
    for (int p = 0; p < 8; p++) {
        IpName *e = &g_names[(h + (uint32_t)p) & (NAMES - 1)];
        if (e->k.fam && addr_eq(&e->k, k)) return e->name;
    }
    return NULL;
}

static void exe_name(DWORD pid, char *out, size_t n) {
    if (pid == 0 || pid == 4) { snprintf(out, n, "System"); return; }
    WCHAR path[MAX_PATH];
    DWORD len = MAX_PATH;
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (h && QueryFullProcessImageNameW(h, 0, path, &len)) {
        const WCHAR *base = wcsrchr(path, L'\\');
        if (!WideCharToMultiByte(CP_UTF8, 0, base ? base + 1 : path, -1, out, (int)n, NULL, NULL)) snprintf(out, n, "pid %lu", pid);
    } else snprintf(out, n, "pid %lu", pid);
    if (h) CloseHandle(h);
}

static void pid_add(DWORD pid, int down, uint32_t size) {
    uint32_t i = (pid * 2654435761u) & (PIDS - 1);
    for (int p = 0; p < PIDS && g_pids[i].used && g_pids[i].pid != pid; p++) i = (i + 1) & (PIDS - 1);
    if (!g_pids[i].used) {
        g_pids[i].used = 1;
        g_pids[i].pid = pid;
        g_pids[i].down = g_pids[i].up = 0;
        exe_name(pid, g_pids[i].exe, sizeof g_pids[i].exe); /* once per process per period */
    } else if (g_pids[i].pid != pid) return; /* table full */
    if (down) g_pids[i].down += size; else g_pids[i].up += size;
}

static void look_add(const char *name) {
    for (int i = 0; i < g_nlook; i++)
        if (!strcmp(g_look[i].name, name)) { g_look[i].hits++; return; }
    if (g_nlook < LOOKUPS) { snprintf(g_look[g_nlook].name, sizeof g_look[0].name, "%s", name); g_look[g_nlook++].hits = 1; }
}

/* ---------- Event parsers (event data is bounds-checked) ---------- */

/* Kernel-Network send/receive: PID(4) size(4) remote addr(4|16) local addr(4|16) ports... */
static int parse_net(const BYTE *d, size_t n, int v6, uint32_t *pid, uint32_t *size, Addr *a) {
    if (n < (size_t)(v6 ? 40 : 16)) return 0;
    memcpy(pid, d, 4);
    memcpy(size, d + 4, 4);
    memset(a, 0, sizeof *a);
    a->fam = v6 ? 6 : 4;
    memcpy(a->a, d + 8, v6 ? 16 : 4);
    return 1;
}

static int wstr(const BYTE *d, size_t n, size_t *pos, char *out, size_t outsz) {
    size_t o = 0;
    for (;;) {
        if (*pos + 2 > n) return 0;
        unsigned c = (unsigned)(d[*pos] | (d[*pos + 1] << 8));
        *pos += 2;
        if (!c) break;
        if (o + 1 < outsz) out[o++] = c < 128 ? (char)c : '?';
    }
    out[o] = 0;
    return 1;
}

static int clean_name(char *s) {
    size_t n = strlen(s);
    if (n && s[n - 1] == '.') s[--n] = 0;
    if (!n || !strchr(s, '.')) return 0; /* single labels (wpad, printers) are not websites */
    for (char *c = s; *c; c++) {
        *c = (char)tolower((unsigned char)*c);
        if (!(isalnum((unsigned char)*c) || *c == '-' || *c == '.' || *c == '_')) return 0;
    }
    return !(n >= 5 && (!strcmp(s + n - 5, ".arpa") || !strcmp(s + n - 6, ".local")));
}

/* DNS-Client event 3008 (lookup finished): QueryName, QueryType(4), QueryOptions(8), QueryStatus(4), QueryResults */
static int parse_dns_done(const BYTE *d, size_t n, char *name, size_t namesz, Addr *ips, int max, int *nip) {
    char res[2048];
    size_t pos = 0;
    uint32_t status;
    *nip = 0;
    if (!wstr(d, n, &pos, name, namesz) || pos + 16 > n) return 0;
    memcpy(&status, d + pos + 12, 4);
    pos += 16;
    if (status != 0 || !wstr(d, n, &pos, res, sizeof res) || !clean_name(name)) return 0;
    for (char *tok = strtok(res, ";"); tok && *nip < max; tok = strtok(NULL, ";")) {
        while (*tok == ' ') tok++;
        if (!strncmp(tok, "::ffff:", 7)) tok += 7;
        Addr a = {0};
        if (inet_pton(AF_INET, tok, a.a) == 1) a.fam = 4;
        else if (inet_pton(AF_INET6, tok, a.a) == 1) a.fam = 6;
        else continue; /* "type: 5 cname.example.com" entries */
        ips[(*nip)++] = a;
    }
    return 1;
}

static void WINAPI on_event(PEVENT_RECORD e) {
    const BYTE *d = e->UserData;
    size_t n = e->UserDataLength;
    USHORT id = e->EventHeader.EventDescriptor.Id;
    if (IsEqualGUID(&e->EventHeader.ProviderId, &KERNEL_NET)) {
        int down, v6;
        switch (id) {
        case 10: case 42: down = 0; v6 = 0; break; /* TCP/UDP IPv4 sent */
        case 11: case 43: down = 1; v6 = 0; break; /* TCP/UDP IPv4 received */
        case 26: case 58: down = 0; v6 = 1; break; /* IPv6 sent */
        case 27: case 59: down = 1; v6 = 1; break; /* IPv6 received */
        default: return;
        }
        uint32_t pid, size;
        Addr a;
        if (!parse_net(d, n, v6, &pid, &size, &a) || is_loopback(&a)) return;
        AcquireSRWLockExclusive(&g_lock);
        pid_add(pid, down, size);
        ip_add(&a, down, size);
        ReleaseSRWLockExclusive(&g_lock);
    } else if (id == 3008 && IsEqualGUID(&e->EventHeader.ProviderId, &DNS_CLIENT)) {
        char name[256];
        Addr ips[16];
        int nip;
        if (!parse_dns_done(d, n, name, sizeof name, ips, 16, &nip)) return;
        AcquireSRWLockExclusive(&g_lock);
        look_add(name);
        for (int i = 0; i < nip; i++) name_set(&ips[i], name);
        ReleaseSRWLockExclusive(&g_lock);
    }
}

/* ---------- ETW session ---------- */
static TRACEHANDLE g_session, g_trace = INVALID_PROCESSTRACE_HANDLE;

static EVENT_TRACE_PROPERTIES *trace_props(void) {
    static BYTE buf[sizeof(EVENT_TRACE_PROPERTIES) + sizeof SESSION_NAME];
    EVENT_TRACE_PROPERTIES *p = (EVENT_TRACE_PROPERTIES *)buf;
    memset(buf, 0, sizeof buf);
    p->Wnode.BufferSize = sizeof buf;
    p->Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    p->Wnode.ClientContext = 1;
    p->LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
    p->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
    return p;
}

static void stop_trace(void) {
    ControlTraceW(0, SESSION_NAME, trace_props(), EVENT_TRACE_CONTROL_STOP);
    if (g_trace != INVALID_PROCESSTRACE_HANDLE) { CloseTrace(g_trace); g_trace = INVALID_PROCESSTRACE_HANDLE; }
}

static DWORD WINAPI trace_thread(LPVOID unused) {
    (void)unused;
    ProcessTrace(&g_trace, 1, NULL, NULL); /* returns when the session stops */
    return 0;
}

static int start_trace(void) {
    ULONG r = StartTraceW(&g_session, SESSION_NAME, trace_props());
    if (r == ERROR_ALREADY_EXISTS) { /* left over from a crash */
        stop_trace();
        r = StartTraceW(&g_session, SESSION_NAME, trace_props());
    }
    if (r != ERROR_SUCCESS) { logf_("cannot start event tracing (error %lu)%s", r, r == ERROR_ACCESS_DENIED ? ": run as Administrator / as the service" : ""); return 0; }
    r = EnableTraceEx2(g_session, &KERNEL_NET, EVENT_CONTROL_CODE_ENABLE_PROVIDER, TRACE_LEVEL_INFORMATION, 0x30 /* IPv4|IPv6 */, 0, 0, NULL);
    ULONG r2 = EnableTraceEx2(g_session, &DNS_CLIENT, EVENT_CONTROL_CODE_ENABLE_PROVIDER, TRACE_LEVEL_INFORMATION, 0, 0, 0, NULL);
    if (r != ERROR_SUCCESS || r2 != ERROR_SUCCESS) logf_("event providers: network %lu, dns %lu", r, r2);

    EVENT_TRACE_LOGFILEW lf = {0};
    lf.LoggerName = (LPWSTR)SESSION_NAME;
    lf.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
    lf.EventRecordCallback = on_event;
    g_trace = OpenTraceW(&lf);
    if (g_trace == INVALID_PROCESSTRACE_HANDLE) { logf_("cannot open event trace (error %lu)", GetLastError()); stop_trace(); return 0; }
    HANDLE t = CreateThread(NULL, 0, trace_thread, NULL, 0, NULL);
    if (!t) { stop_trace(); return 0; }
    CloseHandle(t);
    return 1;
}

/* ---------- Report ---------- */
typedef struct { char *p; size_t n, cap; } Buf;

static void bput(Buf *b, const char *fmt, ...) {
    for (;;) {
        va_list ap;
        va_start(ap, fmt);
        int k = vsnprintf(b->p ? b->p + b->n : NULL, b->p ? b->cap - b->n : 0, fmt, ap);
        va_end(ap);
        if (k < 0) return;
        if (b->p && b->n + (size_t)k < b->cap) { b->n += (size_t)k; return; }
        b->cap = (b->n + (size_t)k + 1) * 2;
        if (!(b->p = realloc(b->p, b->cap))) abort();
    }
}

typedef struct { char name[128]; uint64_t down, up; unsigned hits; } Agg;

static void agg_add(Agg *t, int *n, int cap, const char *name, uint64_t down, uint64_t up, unsigned hits) {
    int i;
    for (i = 0; i < *n && strcmp(t[i].name, name); i++) {}
    if (i == *n) {
        if (*n == cap) return;
        snprintf(t[i].name, sizeof t[i].name, "%s", name);
        t[i].down = t[i].up = 0;
        t[i].hits = 0;
        (*n)++;
    }
    t[i].down += down;
    t[i].up += up;
    t[i].hits += hits;
}

/* Move everything counted since the last call into report lines. */
static void take_period(Buf *out) {
    static Agg apps[256], sites[1024];
    int na = 0, ns = 0;
    char ipbuf[64];
    AcquireSRWLockExclusive(&g_lock);
    for (int i = 0; i < PIDS; i++)
        if (g_pids[i].used) agg_add(apps, &na, 256, g_pids[i].exe, g_pids[i].down, g_pids[i].up, 0);
    for (int i = 0; i < IPS; i++) {
        if (!g_ips[i].k.fam) continue;
        const char *nm = name_get(&g_ips[i].k);
        if (!nm) { addr_str(&g_ips[i].k, ipbuf, sizeof ipbuf); nm = ipbuf; }
        agg_add(sites, &ns, 1024, nm, g_ips[i].down, g_ips[i].up, 0);
    }
    for (int i = 0; i < g_nlook; i++) agg_add(sites, &ns, 1024, g_look[i].name, 0, 0, g_look[i].hits);
    memset(g_pids, 0, sizeof g_pids);
    memset(g_ips, 0, sizeof g_ips);
    g_nips = g_nlook = 0;
    ReleaseSRWLockExclusive(&g_lock);

    for (int i = 0; i < na; i++)
        if (apps[i].down || apps[i].up) bput(out, "app %llu %llu %s\n", apps[i].down, apps[i].up, apps[i].name);
    for (int i = 0; i < ns; i++) bput(out, "site %llu %llu %u %s\n", sites[i].down, sites[i].up, sites[i].hits, sites[i].name);
}

static void identity(const Config *c, char *name, size_t nn, char *user, size_t un, char *mac, size_t mn) {
    WCHAR w[256];
    DWORD len = 256;
    snprintf(name, nn, "unknown");
    if (GetComputerNameExW(ComputerNamePhysicalDnsHostname, w, &len)) WideCharToMultiByte(CP_UTF8, 0, w, -1, name, (int)nn, NULL, NULL);

    snprintf(user, un, "-"); /* who is signed in at the screen right now */
    DWORD sid = WTSGetActiveConsoleSessionId();
    LPSTR u = NULL, dom = NULL;
    DWORD b;
    if (sid != 0xFFFFFFFF && WTSQuerySessionInformationA(WTS_CURRENT_SERVER_HANDLE, sid, WTSUserName, &u, &b) && u && *u) {
        if (WTSQuerySessionInformationA(WTS_CURRENT_SERVER_HANDLE, sid, WTSDomainName, &dom, &b) && dom && *dom) snprintf(user, un, "%s\\%s", dom, u);
        else snprintf(user, un, "%s", u);
    }
    if (u) WTSFreeMemory(u);
    if (dom) WTSFreeMemory(dom);

    snprintf(mac, mn, "-"); /* MAC of the adapter that reaches the host */
    struct in_addr h;
    DWORD idx;
    if (inet_pton(AF_INET, c->host, &h) != 1 || GetBestInterface(h.s_addr, &idx) != NO_ERROR) return;
    ULONG sz = 32768;
    IP_ADAPTER_ADDRESSES *aa = malloc(sz);
    if (aa && GetAdaptersAddresses(AF_INET, GAA_FLAG_SKIP_DNS_SERVER | GAA_FLAG_SKIP_MULTICAST, NULL, aa, &sz) == NO_ERROR)
        for (IP_ADAPTER_ADDRESSES *a = aa; a; a = a->Next)
            if (a->IfIndex == idx && a->PhysicalAddressLength == 6) {
                const BYTE *m = a->PhysicalAddress;
                snprintf(mac, mn, "%02x:%02x:%02x:%02x:%02x:%02x", m[0], m[1], m[2], m[3], m[4], m[5]);
            }
    free(aa);
}

static int send_report(const Config *c, const char *body, size_t n) {
    struct sockaddr_in sa = {0};
    sa.sin_family = AF_INET;
    sa.sin_port = htons((u_short)c->port);
    if (inet_pton(AF_INET, c->host, &sa.sin_addr) != 1) return 0;
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return 0;
    DWORD tmo = 5000;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tmo, sizeof tmo);
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, (const char *)&tmo, sizeof tmo);
    int ok = 0;
    if (!connect(s, (struct sockaddr *)&sa, sizeof sa)) {
        char hdr[512], resp[64] = "";
        int k = snprintf(hdr, sizeof hdr,
                         "POST /report HTTP/1.1\r\nHost: %s:%d\r\nX-NNO-Key: %s\r\nContent-Type: text/plain\r\n"
                         "Content-Length: %zu\r\nConnection: close\r\n\r\n",
                         c->host, c->port, c->key, n);
        const char *parts[2] = {hdr, body};
        size_t lens[2] = {(size_t)k, n};
        ok = 1;
        for (int p = 0; p < 2 && ok; p++)
            for (size_t off = 0; off < lens[p] && ok;) {
                int w = send(s, parts[p] + off, (int)(lens[p] - off > 65536 ? 65536 : lens[p] - off), 0);
                if (w <= 0) ok = 0; else off += (size_t)w;
            }
        if (ok) {
            int r = recv(s, resp, sizeof resp - 1, 0);
            resp[r > 0 ? r : 0] = 0;
            ok = !strncmp(resp, "HTTP/1.1 200", 12);
            if (!ok && !strncmp(resp, "HTTP/1.1 401", 12)) logf_("host rejected the key: reinstall with the host's --agent-key");
        }
    }
    closesocket(s);
    return ok;
}

static void agent_run(const Config *c, HANDLE stop) {
    WSADATA w;
    WSAStartup(MAKEWORD(2, 2), &w);
    logf_("started, reporting to %s:%d every %d s", c->host, c->port, REPORT_SECS);
    if (!start_trace()) logf_("no usage data this run; still sending check-ins");
    Buf pending = {0}, msg = {0};
    ULONGLONG last_ok = GetTickCount64();
    int online = -1;
    while (WaitForSingleObject(stop, REPORT_SECS * 1000) == WAIT_TIMEOUT) {
        char name[128], user[128], mac[24];
        take_period(&pending);
        identity(c, name, sizeof name, user, sizeof user, mac, sizeof mac);
        msg.n = 0;
        bput(&msg, "v 1\nname %s\nuser %s\nmac %s\ninterval %llu\n", name, user, mac, (GetTickCount64() - last_ok + 500) / 1000);
        if (pending.n) bput(&msg, "%.*s", (int)pending.n, pending.p);
        if (send_report(c, msg.p, msg.n)) {
            pending.n = 0;
            last_ok = GetTickCount64();
            if (online != 1) logf_("connected to host");
            online = 1;
        } else {
            if (online != 0) logf_("report to %s:%d not delivered; keeping data and retrying every %d s", c->host, c->port, REPORT_SECS);
            online = 0;
            if (pending.n > MAX_PENDING) { pending.n = 0; last_ok = GetTickCount64(); logf_("host away too long: dropped old usage data"); }
        }
    }
    stop_trace();
    logf_("stopped");
}

/* ---------- Settings (registry, readable by Administrators and SYSTEM only) ---------- */
static int read_config(Config *c) {
    WCHAR w[256];
    DWORD sz = sizeof w, port = 0, psz = sizeof port;
    memset(c, 0, sizeof *c);
    if (RegGetValueW(HKEY_LOCAL_MACHINE, REG_PATH, L"Host", RRF_RT_REG_SZ, NULL, w, &sz)) return 0;
    WideCharToMultiByte(CP_UTF8, 0, w, -1, c->host, sizeof c->host, NULL, NULL);
    sz = sizeof w;
    if (RegGetValueW(HKEY_LOCAL_MACHINE, REG_PATH, L"Key", RRF_RT_REG_SZ, NULL, w, &sz)) return 0;
    WideCharToMultiByte(CP_UTF8, 0, w, -1, c->key, sizeof c->key, NULL, NULL);
    c->port = RegGetValueW(HKEY_LOCAL_MACHINE, REG_PATH, L"Port", RRF_RT_REG_DWORD, NULL, &port, &psz) ? 8766 : (int)port;
    return 1;
}

static int write_config(const Config *c) {
    HKEY k;
    PSECURITY_DESCRIPTOR sd = NULL;
    WCHAR w[256];
    DWORD port = (DWORD)c->port;
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, REG_PATH, 0, NULL, 0, KEY_WRITE | WRITE_DAC, NULL, &k, NULL)) return 0;
    /* The key is the agent's password to the host: hide it from standard users. */
    if (ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:P(A;OICI;KA;;;SY)(A;OICI;KA;;;BA)", SDDL_REVISION_1, &sd, NULL)) {
        RegSetKeySecurity(k, DACL_SECURITY_INFORMATION, sd);
        LocalFree(sd);
    }
    int ok = 1;
    MultiByteToWideChar(CP_UTF8, 0, c->host, -1, w, 256);
    ok &= !RegSetValueExW(k, L"Host", 0, REG_SZ, (const BYTE *)w, (DWORD)(wcslen(w) + 1) * 2);
    MultiByteToWideChar(CP_UTF8, 0, c->key, -1, w, 256);
    ok &= !RegSetValueExW(k, L"Key", 0, REG_SZ, (const BYTE *)w, (DWORD)(wcslen(w) + 1) * 2);
    ok &= !RegSetValueExW(k, L"Port", 0, REG_DWORD, (const BYTE *)&port, sizeof port);
    RegCloseKey(k);
    return ok;
}

/* ---------- Windows service ---------- */
static SERVICE_STATUS_HANDLE g_ss;
static SERVICE_STATUS g_st;
static HANDLE g_stop;

static void set_state(DWORD s) {
    g_st.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    g_st.dwCurrentState = s;
    g_st.dwControlsAccepted = s == SERVICE_RUNNING ? SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN : 0;
    g_st.dwWaitHint = 10000;
    SetServiceStatus(g_ss, &g_st);
}

static DWORD WINAPI svc_ctrl(DWORD code, DWORD type, LPVOID data, LPVOID ctx) {
    (void)type; (void)data; (void)ctx;
    if (code == SERVICE_CONTROL_STOP || code == SERVICE_CONTROL_SHUTDOWN) { set_state(SERVICE_STOP_PENDING); SetEvent(g_stop); }
    return NO_ERROR;
}

static void WINAPI svc_main(DWORD argc, LPWSTR *argv) {
    (void)argc; (void)argv;
    Config c;
    g_ss = RegisterServiceCtrlHandlerExW(SVC_NAME, svc_ctrl, NULL);
    if (!g_ss) return;
    g_stop = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!g_stop || !read_config(&c)) {
        logf_("no settings found: reinstall with  nno-agent install --host IP --key KEY");
        g_st.dwWin32ExitCode = ERROR_BAD_CONFIGURATION;
        set_state(SERVICE_STOPPED);
        return;
    }
    set_state(SERVICE_RUNNING);
    agent_run(&c, g_stop);
    set_state(SERVICE_STOPPED);
}

static int wait_stopped(SC_HANDLE s) {
    SERVICE_STATUS st;
    for (int i = 0; i < 40; i++) {
        if (!QueryServiceStatus(s, &st) || st.dwCurrentState == SERVICE_STOPPED) return 1;
        Sleep(250);
    }
    return 0;
}

static int install(const Config *c) {
    WCHAR dir[MAX_PATH], dst[MAX_PATH], self[MAX_PATH], cmd[MAX_PATH + 16];
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS);
    if (!scm) { printf("Run this as Administrator.\n"); return 1; }
    SC_HANDLE s = OpenServiceW(scm, SVC_NAME, SERVICE_ALL_ACCESS);
    if (s) { SERVICE_STATUS st; ControlService(s, SERVICE_CONTROL_STOP, &st); wait_stopped(s); } /* upgrade in place */

    ExpandEnvironmentStringsW(L"%ProgramFiles%\\NNO Watcher Agent", dir, MAX_PATH);
    CreateDirectoryW(dir, NULL);
    swprintf(dst, MAX_PATH, L"%ls\\nno-agent.exe", dir);
    GetModuleFileNameW(NULL, self, MAX_PATH);
    if (_wcsicmp(self, dst) && !CopyFileW(self, dst, FALSE)) { printf("Cannot copy to %ls (error %lu)\n", dst, GetLastError()); return 1; }
    if (!write_config(c)) { printf("Cannot save settings (error %lu)\n", GetLastError()); return 1; }

    swprintf(cmd, MAX_PATH + 16, L"\"%ls\" service", dst);
    if (s) ChangeServiceConfigW(s, SERVICE_NO_CHANGE, SERVICE_AUTO_START, SERVICE_NO_CHANGE, cmd, NULL, NULL, NULL, NULL, NULL, SVC_DISPLAY);
    else s = CreateServiceW(scm, SVC_NAME, SVC_DISPLAY, SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START,
                            SERVICE_ERROR_NORMAL, cmd, NULL, NULL, NULL, NULL /* LocalSystem */, NULL);
    if (!s) { printf("Cannot create the service (error %lu)\n", GetLastError()); return 1; }

    SERVICE_DESCRIPTIONW desc = {(LPWSTR)SVC_DESC};
    ChangeServiceConfig2W(s, SERVICE_CONFIG_DESCRIPTION, &desc);
    SC_ACTION acts[3] = {{SC_ACTION_RESTART, 60000}, {SC_ACTION_RESTART, 60000}, {SC_ACTION_RESTART, 300000}};
    SERVICE_FAILURE_ACTIONSW fa = {86400, NULL, NULL, 3, acts}; /* restart if it ever crashes */
    ChangeServiceConfig2W(s, SERVICE_CONFIG_FAILURE_ACTIONS, &fa);
    if (!StartServiceW(s, 0, NULL) && GetLastError() != ERROR_SERVICE_ALREADY_RUNNING) {
        printf("Installed, but it did not start (error %lu). See %%ProgramData%%\\NNO Watcher Agent\\agent.log\n", GetLastError());
        return 1;
    }
    printf("NNO Watcher Agent installed and running. Reports to %s:%d. Starts automatically with Windows.\n", c->host, c->port);
    CloseServiceHandle(s);
    CloseServiceHandle(scm);
    return 0;
}

static int uninstall(void) {
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS);
    if (!scm) { printf("Run this as Administrator.\n"); return 1; }
    SC_HANDLE s = OpenServiceW(scm, SVC_NAME, SERVICE_ALL_ACCESS);
    if (s) {
        SERVICE_STATUS st;
        ControlService(s, SERVICE_CONTROL_STOP, &st);
        wait_stopped(s);
        DeleteService(s);
        CloseServiceHandle(s);
    }
    CloseServiceHandle(scm);
    RegDeleteTreeW(HKEY_LOCAL_MACHINE, REG_PATH);
    RegDeleteKeyW(HKEY_LOCAL_MACHINE, REG_PATH);
    WCHAR dir[MAX_PATH], exe[MAX_PATH];
    ExpandEnvironmentStringsW(L"%ProgramFiles%\\NNO Watcher Agent", dir, MAX_PATH);
    swprintf(exe, MAX_PATH, L"%ls\\nno-agent.exe", dir);
    if (!DeleteFileW(exe)) MoveFileExW(exe, NULL, MOVEFILE_DELAY_UNTIL_REBOOT); /* in use: delete at next restart */
    if (!RemoveDirectoryW(dir)) MoveFileExW(dir, NULL, MOVEFILE_DELAY_UNTIL_REBOOT);
    printf("NNO Watcher Agent removed.\n");
    return 0;
}

static int status(void) {
    Config c;
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    SC_HANDLE s = scm ? OpenServiceW(scm, SVC_NAME, SERVICE_QUERY_STATUS) : NULL;
    SERVICE_STATUS st;
    if (!s) printf("Service: not installed\n");
    else if (QueryServiceStatus(s, &st)) printf("Service: %s\n", st.dwCurrentState == SERVICE_RUNNING ? "running" : st.dwCurrentState == SERVICE_STOPPED ? "stopped" : "starting/stopping");
    if (read_config(&c)) printf("Reports to: %s:%d\n", c.host, c.port);
    else printf("Reports to: (settings hidden - run as Administrator to see them)\n");
    printf("Log: %%ProgramData%%\\NNO Watcher Agent\\agent.log\n");
    if (s) CloseServiceHandle(s);
    if (scm) CloseServiceHandle(scm);
    return 0;
}

static BOOL WINAPI on_ctrl_c(DWORD t) { (void)t; SetEvent(g_stop); return TRUE; }

/* ---------- Self-test ---------- */
#define CHECK(x) do { if (!(x)) { printf("FAIL line %d: %s\n", __LINE__, #x); return 1; } } while (0)

static size_t put_w(BYTE *b, size_t pos, const char *s) {
    for (; *s; s++) { b[pos++] = (BYTE)*s; b[pos++] = 0; }
    b[pos++] = 0; b[pos++] = 0;
    return pos;
}

static int selftest(void) {
    BYTE ev[512] = {0};
    size_t n = put_w(ev, 0, "WWW.YouTube.com");
    n += 16; /* type, options, status 0 */
    n = put_w(ev, n, "type:  5 youtube-ui.l.google.com;::ffff:142.250.1.1;2404:6800::200e;");
    char name[256];
    Addr ips[16];
    int nip;
    CHECK(parse_dns_done(ev, n, name, sizeof name, ips, 16, &nip) && !strcmp(name, "www.youtube.com") && nip == 2);
    CHECK(ips[0].fam == 4 && ips[0].a[0] == 142 && ips[1].fam == 6);
    for (size_t k = 0; k < n - 2; k++) CHECK(!parse_dns_done(ev, k, name, sizeof name, ips, 16, &nip) || 1); /* no crash on truncation */
    CHECK(!parse_dns_done(ev, 10, name, sizeof name, ips, 16, &nip));
    ev[put_w(ev, 0, "WWW.YouTube.com") + 12] = 1; /* failed lookup */
    CHECK(!parse_dns_done(ev, n, name, sizeof name, ips, 16, &nip));

    BYTE net[40] = {0x34, 0x12, 0, 0, 0xe8, 0x03, 0, 0, 142, 250, 1, 1};
    uint32_t pid, size;
    Addr a;
    CHECK(parse_net(net, 40, 0, &pid, &size, &a) && pid == 0x1234 && size == 1000 && a.fam == 4 && a.a[1] == 250);
    CHECK(!parse_net(net, 15, 0, &pid, &size, &a) && !parse_net(net, 39, 1, &pid, &size, &a));

    name_set(&ips[0], "www.youtube.com");
    CHECK(name_get(&ips[0]) && !strcmp(name_get(&ips[0]), "www.youtube.com"));
    char bad[] = "evil<script>.com";
    CHECK(!clean_name(bad));
    printf("agent selftest OK\n");
    return 0;
}

/* ---------- Command line ---------- */
static int parse_opts(int argc, char **argv, int from, Config *c) {
    for (int i = from; i < argc; i++) {
        if (!strcmp(argv[i], "--host") && i + 1 < argc) snprintf(c->host, sizeof c->host, "%s", argv[++i]);
        else if (!strcmp(argv[i], "--key") && i + 1 < argc) snprintf(c->key, sizeof c->key, "%s", argv[++i]);
        else if (!strcmp(argv[i], "--port") && i + 1 < argc) c->port = atoi(argv[++i]);
        else { printf("unknown option: %s\n", argv[i]); return 0; }
    }
    struct in_addr t;
    if (inet_pton(AF_INET, c->host, &t) != 1) { printf("--host must be the host's IPv4 address, e.g. 192.168.0.201\n"); return 0; }
    if (strlen(c->key) < 16) { printf("--key must be the host's agent key (16+ characters)\n"); return 0; }
    for (const char *k = c->key; *k; k++)
        if (*k <= ' ' || *k > '~') { printf("--key must be plain letters and digits\n"); return 0; }
    if (c->port < 1 || c->port > 65535) { printf("--port must be 1-65535\n"); return 0; }
    return 1;
}

int main(int argc, char **argv) {
    Config c = {"", 8766, ""};
    if (argc >= 2 && !strcmp(argv[1], "service")) {
        SERVICE_TABLE_ENTRYW t[] = {{(LPWSTR)SVC_NAME, svc_main}, {NULL, NULL}};
        return StartServiceCtrlDispatcherW(t) ? 0 : 1;
    }
    g_console = 1;
    setvbuf(stdout, NULL, _IONBF, 0); /* show messages immediately, even when redirected */
    if (argc >= 2 && !strcmp(argv[1], "--selftest")) return selftest();
    if (argc >= 2 && !strcmp(argv[1], "install")) return parse_opts(argc, argv, 2, &c) ? install(&c) : 2;
    if (argc >= 2 && !strcmp(argv[1], "uninstall")) return uninstall();
    if (argc >= 2 && !strcmp(argv[1], "status")) return status();
    if (argc >= 2 && !strcmp(argv[1], "console")) {
        if (argc > 2 ? !parse_opts(argc, argv, 2, &c) : !read_config(&c)) { printf("No settings: pass --host IP --key KEY\n"); return 2; }
        g_stop = CreateEventW(NULL, TRUE, FALSE, NULL);
        SetConsoleCtrlHandler(on_ctrl_c, TRUE);
        agent_run(&c, g_stop);
        return 0;
    }
    printf("NNO Watcher Agent - reports this laptop's per-app and per-site network usage to company IT.\n\n"
           "  nno-agent install --host 192.168.0.201 --key KEY [--port 8766]   (as Administrator)\n"
           "  nno-agent uninstall\n"
           "  nno-agent status\n"
           "  nno-agent console [--host IP --key KEY]   run in this window to test\n"
           "  nno-agent --selftest\n");
    return 2;
}
