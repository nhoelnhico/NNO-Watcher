/*
 * NNO Watcher - see the devices on your network, their live bandwidth,
 * and the sites each one is visiting. Windows, plain C, Npcap.
 *
 *   nno-watcher.exe [--port 8765]   then open http://127.0.0.1:8765
 *   nno-watcher.exe --dns [--upstream 1.1.1.1]
 *                                   also act as the network's DNS server (see README, "DNS mode")
 *   nno-watcher.exe --agent-key KEY [--agent-port 8766]
 *                                   also receive reports from nno-agent on company laptops
 *   nno-watcher.exe --new-key       print a random key for --agent-key
 *   nno-watcher.exe --selftest      checks the packet parsers
 */
#define _CRT_RAND_S /* rand_s: OS-backed random numbers for DNS query IDs */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <ctype.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* ---------- Npcap, loaded at runtime so building needs no SDK ---------- */
typedef struct pcap pcap_t;
struct pcap_pkthdr { struct timeval ts; unsigned caplen, len; };
typedef struct pcap_addr { struct pcap_addr *next; struct sockaddr *addr, *netmask, *broadaddr, *dstaddr; } pcap_addr_t;
typedef struct pcap_if { struct pcap_if *next; char *name, *description; pcap_addr_t *addresses; unsigned flags; } pcap_if_t;

static int (*p_findalldevs)(pcap_if_t **, char *);
static void (*p_freealldevs)(pcap_if_t *);
static pcap_t *(*p_open_live)(const char *, int, int, int, char *);
static int (*p_next_ex)(pcap_t *, struct pcap_pkthdr **, const unsigned char **);
static int (*p_datalink)(pcap_t *);
static void (*p_close)(pcap_t *);

static int load_npcap(void) {
    char dir[MAX_PATH];
    UINT n = GetSystemDirectoryA(dir, MAX_PATH);
    if (!n || n + 8 >= MAX_PATH) return 0;
    strcat(dir, "\\Npcap");
    SetDllDirectoryA(dir);
    HMODULE h = LoadLibraryA("wpcap.dll");
    SetDllDirectoryA(NULL);
    if (!h) return 0;
#define LOAD(var, sym) (*(FARPROC *)&(var) = GetProcAddress(h, sym))
    return LOAD(p_findalldevs, "pcap_findalldevs") && LOAD(p_freealldevs, "pcap_freealldevs") &&
           LOAD(p_open_live, "pcap_open_live") && LOAD(p_next_ex, "pcap_next_ex") &&
           LOAD(p_datalink, "pcap_datalink") && LOAD(p_close, "pcap_close");
}

/* ---------- Device table ---------- */
#define MAX_DEV 1024 /* ponytail: linear scan; switch to a hash map if you watch more than ~1,000 hosts */
#define MAX_DOM 128 /* live sites remembered per device; the least recently seen is dropped (history keeps all) */
#define MAX_APP 48  /* apps per device, reported by the agent */

typedef struct { char name[192]; char kind[5]; time_t last; unsigned hits; uint64_t down, up; } Site;
typedef struct { char name[64]; uint64_t down, up; time_t last; } App;
typedef struct {
    uint32_t ip; /* host byte order */
    unsigned char mac[6];
    int has_mac, is_self, is_gw, host_tried;
    char host[128], user[96];
    uint64_t up, down, prev_up, prev_down, rate_up, rate_down;
    time_t first_seen, last_seen, agent_seen;
    Site site[MAX_DOM];
    int nsite;
    App app[MAX_APP];
    int napp;
} Device;

static Device g_dev[MAX_DEV];
static int g_ndev;
static SRWLOCK g_lock = SRWLOCK_INIT;
static volatile int g_dns_mode;          /* set once the DNS server is listening */
static volatile unsigned g_fwd_port;     /* local port our forwarded lookups leave from */
static void ipstr(uint32_t ip, char out[16]);

static int is_lan(uint32_t ip) {
    unsigned last = ip & 0xff;
    if (last == 0 || last == 255) return 0;
    return (ip >> 24) == 10 || (ip >> 20) == 0xAC1 || (ip >> 16) == 0xC0A8;
}

/* Caller holds g_lock (exclusive if create). */
static Device *dev_get(uint32_t ip, int create) {
    for (int i = 0; i < g_ndev; i++)
        if (g_dev[i].ip == ip) return &g_dev[i];
    if (!create || g_ndev == MAX_DEV) return NULL;
    Device *d = &g_dev[g_ndev++];
    memset(d, 0, sizeof *d);
    d->ip = ip;
    d->first_seen = d->last_seen = time(NULL);
    return d;
}

/* ---------- History: hourly totals per device per site, saved as CSV ----------
 * Rows build up in memory for the current hour and are appended at the hour's end to
 *   history\YYYY-MM\<device>.csv   (device = MAC like dc-97-ba-c5-d9-65, or the IP if no MAC)
 * ponytail: plain CSV files, no database. Saved every 10 min and at each hour, so a crash loses at most 10 min;
 * Ctrl+C or closing the window saves too. Delete old month folders by hand to free space. */
#define HIST_ROWS 32768
#define HIST_SLOTS 65536
#define HIST_HEADER "hour,device_id,ip,device,user,site,seen_via,download_bytes,upload_bytes,hits\n"
typedef struct { int dev; char site[192]; char kind[5]; uint64_t down, up; unsigned hits; } HistRow;
static HistRow g_hist[HIST_ROWS];
static int g_nhist, g_hist_slot[HIST_SLOTS]; /* slot -> row index + 1 */
static time_t g_hist_hour;                    /* start of the hour being collected */
static char g_hist_dir[MAX_PATH];
static void hist_flush(void);

static time_t hour_start(time_t t) { return t - t % 3600; }

/* Caller holds g_lock. */
static void hist_add(int dev, const char *site, const char *kind, unsigned hits, uint64_t down, uint64_t up) {
    if (!g_hist_dir[0]) return;
    if (g_nhist == HIST_ROWS) hist_flush(); /* very busy hour: write early, queries add the rows up */
    if (!g_nhist) g_hist_hour = hour_start(time(NULL));
    uint32_t h = 2166136261u ^ (uint32_t)dev;
    for (const char *c = site; *c; c++) h = (h ^ (unsigned char)*c) * 16777619u;
    uint32_t i = h & (HIST_SLOTS - 1);
    while (g_hist_slot[i]) {
        HistRow *r = &g_hist[g_hist_slot[i] - 1];
        if (r->dev == dev && !strcmp(r->site, site)) break;
        i = (i + 1) & (HIST_SLOTS - 1);
    }
    if (!g_hist_slot[i]) {
        HistRow *r = &g_hist[g_nhist];
        r->dev = dev;
        snprintf(r->site, sizeof r->site, "%s", site);
        r->down = r->up = 0;
        r->hits = 0;
        g_hist_slot[i] = ++g_nhist;
    }
    HistRow *r = &g_hist[g_hist_slot[i] - 1];
    snprintf(r->kind, sizeof r->kind, "%s", kind);
    r->down += down;
    r->up += up;
    r->hits += hits;
}

/* Caller holds g_lock. Records live (for the dashboard) and into history. */
static void add_site(Device *d, const char *name, const char *kind, unsigned hits, uint64_t down, uint64_t up) {
    int slot = -1;
    for (int i = 0; i < d->nsite; i++)
        if (!strcmp(d->site[i].name, name)) { slot = i; break; }
    if (slot < 0) {
        if (d->nsite < MAX_DOM) slot = d->nsite++;
        else {
            slot = 0;
            for (int i = 1; i < MAX_DOM; i++)
                if (d->site[i].last < d->site[slot].last) slot = i;
        }
        snprintf(d->site[slot].name, sizeof d->site[slot].name, "%s", name);
        d->site[slot].hits = 0;
        d->site[slot].down = d->site[slot].up = 0;
    }
    snprintf(d->site[slot].kind, sizeof d->site[slot].kind, "%s", kind);
    d->site[slot].last = time(NULL);
    d->site[slot].hits += hits;
    d->site[slot].down += down;
    d->site[slot].up += up;
    hist_add((int)(d - g_dev), name, kind, hits, down, up);
}

static void add_app(Device *d, const char *name, uint64_t down, uint64_t up) {
    int slot = -1;
    for (int i = 0; i < d->napp; i++)
        if (!strcmp(d->app[i].name, name)) { slot = i; break; }
    if (slot < 0) {
        if (d->napp < MAX_APP) slot = d->napp++;
        else {
            slot = 0;
            for (int i = 1; i < MAX_APP; i++)
                if (d->app[i].last < d->app[slot].last) slot = i;
        }
        snprintf(d->app[slot].name, sizeof d->app[slot].name, "%s", name);
        d->app[slot].down = d->app[slot].up = 0;
    }
    d->app[slot].down += down;
    d->app[slot].up += up;
    d->app[slot].last = time(NULL);
}

/* ---------- Packet parsers (input is untrusted: every read is bounds-checked) ---------- */

/* Copy a hostname lower-cased; reject anything that is not a plain DNS name. */
static int clean_host(const unsigned char *s, size_t n, char *out, size_t outsz) {
    if (n == 0 || n >= outsz) return 0;
    for (size_t i = 0; i < n; i++) {
        int c = tolower(s[i]);
        if (!(isalnum(c) || c == '-' || c == '.' || c == '_')) return 0;
        out[i] = (char)c;
    }
    out[n] = 0;
    return 1;
}

static int ends_with(const char *s, const char *suffix) {
    size_t a = strlen(s), b = strlen(suffix);
    return a >= b && !strcmp(s + a - b, suffix);
}

/* DNS query (UDP payload) -> first question name. */
static int parse_dns_query(const unsigned char *p, size_t n, char *out, size_t outsz) {
    if (n < 13 || (p[2] & 0x80) || ((p[4] << 8) | p[5]) == 0) return 0; /* responses / no question */
    size_t pos = 12, o = 0;
    while (pos < n && p[pos]) {
        size_t len = p[pos++];
        if (len > 63 || pos + len > n || o + len + 1 >= outsz) return 0;
        if (o) out[o++] = '.';
        if (!clean_host(p + pos, len, out + o, outsz - o)) return 0;
        o += len;
        pos += len;
    }
    if (pos >= n || o == 0) return 0;
    out[o] = 0;
    return 1;
}

/* TLS ClientHello (TCP payload) -> SNI host name.
 * ponytail: first segment only, no TCP reassembly; if a huge ClientHello puts SNI
 * in the second segment, the DNS lookup for the same site still records it. */
static int parse_sni(const unsigned char *p, size_t n, char *out, size_t outsz) {
    if (n < 44 || p[0] != 0x16 || p[1] != 3 || p[5] != 1) return 0;
    size_t pos = 43; /* record(5) + handshake(4) + version(2) + random(32) */
#define NEED(k) do { if (pos + (k) > n) return 0; } while (0)
    NEED(1); pos += 1 + (size_t)p[pos];                       /* session id */
    NEED(2); pos += 2 + (size_t)((p[pos] << 8) | p[pos + 1]); /* cipher suites */
    NEED(1); pos += 1 + (size_t)p[pos];                       /* compression */
    NEED(2); pos += 2;                                        /* extensions length */
#undef NEED
    while (pos + 4 <= n) {
        size_t type = (size_t)((p[pos] << 8) | p[pos + 1]), len = (size_t)((p[pos + 2] << 8) | p[pos + 3]);
        pos += 4;
        if (type == 0) { /* server_name: list len(2) name type(1) name len(2) name */
            if (pos + 5 > n || p[pos + 2] != 0) return 0;
            size_t nl = (size_t)((p[pos + 3] << 8) | p[pos + 4]);
            if (pos + 5 + nl > n) return 0;
            return clean_host(p + pos + 5, nl, out, outsz);
        }
        pos += len;
    }
    return 0;
}

/* Plain HTTP request (TCP payload) -> full URL. */
static int parse_http(const unsigned char *p, size_t n, char *out, size_t outsz) {
    static const char *methods[] = {"GET ", "POST ", "HEAD ", "PUT ", "DELETE ", "PATCH ", "OPTIONS "};
    size_t pos = 0;
    for (int i = 0; i < 7 && !pos; i++) {
        size_t l = strlen(methods[i]);
        if (n > l && !memcmp(p, methods[i], l)) pos = l;
    }
    if (!pos) return 0;
    size_t ps = pos;
    while (pos < n && p[pos] > 0x20 && p[pos] < 0x7f) pos++;
    if (pos >= n || p[pos] != ' ' || pos == ps) return 0;
    size_t plen = pos - ps;
    if (plen > 200) plen = 200;
    for (size_t i = pos; i + 8 < n; i++) {
        if (p[i] != '\n' || _strnicmp((const char *)p + i + 1, "host:", 5)) continue;
        size_t h = i + 6, e;
        while (h < n && p[h] == ' ') h++;
        for (e = h; e < n && p[e] != '\r' && p[e] != '\n' && p[e] != ':'; e++) {}
        char host[256];
        if (e >= n || !clean_host(p + h, e - h, host, sizeof host)) return 0;
        snprintf(out, outsz, "http://%s%.*s", host, (int)plen, (const char *)p + ps);
        return 1;
    }
    return 0;
}

/* ---------- Capture ---------- */
static void on_packet(const unsigned char *pkt, size_t caplen, size_t wirelen) {
    if (caplen < 14) return;
    size_t off = 14;
    unsigned et = (unsigned)((pkt[12] << 8) | pkt[13]);
    if (et == 0x8100 && caplen >= 18) { et = (unsigned)((pkt[16] << 8) | pkt[17]); off = 18; }
    /* ponytail: IPv4 only. Windows Mobile Hotspot hands out IPv4 only, so nothing is lost there. */
    if (et != 0x0800 || caplen < off + 20) return;
    const unsigned char *ip = pkt + off;
    size_t ihl = (size_t)(ip[0] & 15) * 4, tot = (size_t)((ip[2] << 8) | ip[3]);
    if (ihl < 20 || caplen < off + ihl) return;
    uint32_t src, dst;
    memcpy(&src, ip + 12, 4); src = ntohl(src);
    memcpy(&dst, ip + 16, 4); dst = ntohl(dst);

    const unsigned char *l4 = ip + ihl;
    size_t l4n = caplen - off - ihl;
    if (tot >= ihl && tot - ihl < l4n) l4n = tot - ihl; /* drop Ethernet padding */

    char name[300];
    const char *kind = NULL;
    /* In DNS mode our own forwarded lookups (sent from g_fwd_port) would credit every device's sites to this PC. */
    if (ip[9] == 17 && l4n >= 8 && ((l4[2] << 8) | l4[3]) == 53 && !(g_dns_mode && (unsigned)((l4[0] << 8) | l4[1]) == g_fwd_port)) {
        if (parse_dns_query(l4 + 8, l4n - 8, name, sizeof name) && !ends_with(name, ".arpa") && !ends_with(name, ".local"))
            kind = "DNS";
    } else if (ip[9] == 6 && l4n >= 20) {
        size_t doff = (size_t)(l4[12] >> 4) * 4;
        unsigned dport = (unsigned)((l4[2] << 8) | l4[3]);
        if (doff >= 20 && doff < l4n) {
            if (dport == 443 && parse_sni(l4 + doff, l4n - doff, name, sizeof name)) kind = "TLS";
            else if (dport == 80 && parse_http(l4 + doff, l4n - doff, name, sizeof name)) kind = "HTTP";
        }
    }

    time_t now = time(NULL);
    AcquireSRWLockExclusive(&g_lock);
    Device *d;
    /* In DNS mode the DNS server logs lookups sent to this PC itself; don't count them twice. */
    if (kind && kind[0] == 'D' && g_dns_mode && (d = dev_get(dst, 0)) && d->is_self) kind = NULL;
    if (is_lan(src) && (d = dev_get(src, 1))) {
        d->up += wirelen;
        d->last_seen = now;
        if (!d->has_mac) { memcpy(d->mac, pkt + 6, 6); d->has_mac = 1; }
        if (kind) add_site(d, name, kind, 1, 0, 0);
    }
    if (is_lan(dst) && (d = dev_get(dst, 1))) {
        d->down += wirelen;
        d->last_seen = now;
    }
    ReleaseSRWLockExclusive(&g_lock);
}

static DWORD WINAPI capture_thread(LPVOID arg) {
    pcap_t *pc = arg;
    struct pcap_pkthdr *h;
    const unsigned char *data;
    int r;
    while ((r = p_next_ex(pc, &h, &data)) >= 0)
        if (r == 1) on_packet(data, h->caplen, h->len);
    fprintf(stderr, "capture stopped on one adapter (error %d)\n", r);
    p_close(pc);
    return 0;
}

/* ponytail: adapters are picked once at start; restart after turning the hotspot on. */
static int start_capture(void) {
    pcap_if_t *all;
    char err[256];
    int started = 0;
    if (p_findalldevs(&all, err) != 0) { fprintf(stderr, "Npcap: %s\n", err); return 0; }
    for (pcap_if_t *d = all; d; d = d->next) {
        const char *label = d->description ? d->description : d->name;
        if (strstr(label, "Hyper-V")) continue;
        int lan = 0;
        for (pcap_addr_t *a = d->addresses; a; a = a->next)
            if (a->addr && a->addr->sa_family == AF_INET &&
                is_lan(ntohl(((struct sockaddr_in *)a->addr)->sin_addr.s_addr))) lan = 1;
        if (!lan) continue;
        pcap_t *pc = p_open_live(d->name, 2048, 0, 500, err);
        if (!pc) { fprintf(stderr, "  cannot capture on %s: %s\n", label, err); continue; }
        if (p_datalink(pc) != 1) { p_close(pc); continue; } /* Ethernet framing only */
        HANDLE t = CreateThread(NULL, 0, capture_thread, pc, 0, NULL);
        if (!t) { p_close(pc); continue; }
        CloseHandle(t);
        printf("  capturing on: %s\n", label);
        started++;
    }
    p_freealldevs(all);
    return started;
}

/* ---------- Discovery: ARP sweep of each local /24, then name lookup ---------- */
typedef struct { uint32_t ip; volatile LONG *left; HANDLE done; } ArpJob;

static void CALLBACK arp_job(PTP_CALLBACK_INSTANCE inst, void *ctx) {
    (void)inst;
    ArpJob *j = ctx;
    ULONG mac[2], len = 6;
    if (SendARP(htonl(j->ip), 0, mac, &len) == NO_ERROR && len == 6) {
        AcquireSRWLockExclusive(&g_lock);
        Device *d = dev_get(j->ip, 1);
        if (d) { memcpy(d->mac, mac, 6); d->has_mac = 1; d->last_seen = time(NULL); }
        ReleaseSRWLockExclusive(&g_lock);
    }
    if (InterlockedDecrement(j->left) == 0) SetEvent(j->done);
}

/* Physical LAN adapters (Wi-Fi / Ethernet, not Hyper-V or WSL); caller frees. */
static IP_ADAPTER_ADDRESSES *lan_adapters(void) {
    ULONG sz = 32768, r;
    ULONG flags = GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    IP_ADAPTER_ADDRESSES *aa = malloc(sz);
    if (!aa) return NULL;
    r = GetAdaptersAddresses(AF_INET, flags, NULL, aa, &sz);
    if (r == ERROR_BUFFER_OVERFLOW) {
        free(aa);
        if (!(aa = malloc(sz))) return NULL;
        r = GetAdaptersAddresses(AF_INET, flags, NULL, aa, &sz);
    }
    if (r != NO_ERROR) { free(aa); return NULL; }
    return aa;
}

static int usable_adapter(const IP_ADAPTER_ADDRESSES *a) {
    return a->OperStatus == IfOperStatusUp && (a->IfType == IF_TYPE_ETHERNET_CSMACD || a->IfType == IF_TYPE_IEEE80211) &&
           wcsncmp(a->FriendlyName, L"vEthernet", 9) != 0;
}

#define MIN_PREFIX 19 /* ponytail: sweeps at most a /19 (8,190 hosts); widen if your LAN is bigger */

static void sweep(void) {
    IP_ADAPTER_ADDRESSES *aa = lan_adapters();
    if (!aa) return;
    enum { CAP = 8190 * 2 };
    static uint32_t targets[CAP];
    static ArpJob jobs[CAP];
    int nt = 0;
    time_t now = time(NULL);
    for (IP_ADAPTER_ADDRESSES *a = aa; a; a = a->Next) {
        if (!usable_adapter(a)) continue;
        for (IP_ADAPTER_UNICAST_ADDRESS *u = a->FirstUnicastAddress; u; u = u->Next) {
            uint32_t me = ntohl(((struct sockaddr_in *)u->Address.lpSockaddr)->sin_addr.s_addr);
            unsigned plen = u->OnLinkPrefixLength;
            if (!is_lan(me) || plen > 30) continue;
            AcquireSRWLockExclusive(&g_lock);
            Device *d = dev_get(me, 1);
            if (d) { d->is_self = 1; d->last_seen = now; }
            ReleaseSRWLockExclusive(&g_lock);
            if (plen < MIN_PREFIX) plen = MIN_PREFIX;
            uint32_t base = me & (0xFFFFFFFFu << (32 - plen)), hosts = (1u << (32 - plen)) - 2;
            for (uint32_t h = 1; h <= hosts && nt < CAP; h++)
                if ((base + h) != me && is_lan(base + h)) targets[nt++] = base + h;
        }
        for (IP_ADAPTER_GATEWAY_ADDRESS *g = a->FirstGatewayAddress; g; g = g->Next) {
            uint32_t gw = ntohl(((struct sockaddr_in *)g->Address.lpSockaddr)->sin_addr.s_addr);
            if (!is_lan(gw)) continue;
            AcquireSRWLockExclusive(&g_lock);
            Device *d = dev_get(gw, 1);
            if (d) d->is_gw = 1;
            ReleaseSRWLockExclusive(&g_lock);
        }
    }
    free(aa);
    if (!nt) return;

    volatile LONG left = nt;
    HANDLE done = CreateEventA(NULL, TRUE, FALSE, NULL);
    if (!done) return;
    for (int i = 0; i < nt; i++) {
        jobs[i].ip = targets[i]; jobs[i].left = &left; jobs[i].done = done;
        if (!TrySubmitThreadpoolCallback(arp_job, &jobs[i], NULL) && InterlockedDecrement(&left) == 0) SetEvent(done);
    }
    WaitForSingleObject(done, INFINITE);
    CloseHandle(done);
}

static void resolve_names(void) {
    uint32_t todo[MAX_DEV];
    int n = 0;
    AcquireSRWLockExclusive(&g_lock);
    for (int i = 0; i < g_ndev; i++)
        if (!g_dev[i].host_tried) { g_dev[i].host_tried = 1; todo[n++] = g_dev[i].ip; }
    ReleaseSRWLockExclusive(&g_lock);
    for (int i = 0; i < n; i++) {
        struct sockaddr_in sa = {0};
        char host[NI_MAXHOST];
        sa.sin_family = AF_INET;
        sa.sin_addr.s_addr = htonl(todo[i]);
        /* Windows tries DNS, then LLMNR/NetBIOS, so PCs usually report their own name. */
        if (getnameinfo((struct sockaddr *)&sa, sizeof sa, host, sizeof host, NULL, 0, NI_NAMEREQD)) continue;
        AcquireSRWLockExclusive(&g_lock);
        Device *d = dev_get(todo[i], 0);
        if (d) snprintf(d->host, sizeof d->host, "%s", host);
        ReleaseSRWLockExclusive(&g_lock);
    }
}

static DWORD WINAPI scan_thread(LPVOID unused) {
    (void)unused;
    /* Every 5 min: a /19 sweep is ~8,000 ARP requests, so don't flood the LAN. Busy devices also appear from their traffic. */
    for (;;) { sweep(); resolve_names(); Sleep(5 * 60000); }
}

/* ---------- DNS mode: devices send name lookups to this PC; we log them and forward to a public resolver ---------- */
typedef struct { struct sockaddr_in client; uint16_t id; ULONGLONG at; } Pending;

/* This PC's address on the network that has the router (the one devices can reach). */
static uint32_t lan_address(void) {
    IP_ADAPTER_ADDRESSES *aa = lan_adapters();
    uint32_t found = 0;
    for (IP_ADAPTER_ADDRESSES *a = aa; a && !found; a = a->Next) {
        if (!usable_adapter(a) || !a->FirstGatewayAddress) continue;
        for (IP_ADAPTER_UNICAST_ADDRESS *u = a->FirstUnicastAddress; u && !found; u = u->Next) {
            uint32_t me = ntohl(((struct sockaddr_in *)u->Address.lpSockaddr)->sin_addr.s_addr);
            if (is_lan(me)) found = me;
        }
    }
    free(aa);
    return found;
}

static DWORD WINAPI dns_thread(LPVOID arg) {
    struct sockaddr_in up = *(struct sockaddr_in *)arg;
    static Pending pend[65536];
    static unsigned char buf[4096];
    char me_s[16], up_s[16];
    uint32_t me = lan_address();
    if (!me) { fprintf(stderr, "DNS mode: no network adapter with a router found\n"); return 1; }
    ipstr(me, me_s);
    ipstr(ntohl(up.sin_addr.s_addr), up_s);

    SOCKET srv = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP), fwd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    struct sockaddr_in sa = {0};
    sa.sin_family = AF_INET;
    sa.sin_port = htons(53);
    sa.sin_addr.s_addr = htonl(me); /* our LAN address only: Windows' Connection Sharing may hold 0.0.0.0:53 */
    if (srv == INVALID_SOCKET || bind(srv, (struct sockaddr *)&sa, sizeof sa)) {
        fprintf(stderr, "DNS mode: cannot use %s:53 (error %d). Run as Administrator.\n", me_s, WSAGetLastError());
        return 1;
    }
    struct sockaddr_in any = {0};
    int alen = sizeof any;
    any.sin_family = AF_INET;
    if (fwd == INVALID_SOCKET || bind(fwd, (struct sockaddr *)&any, sizeof any) || getsockname(fwd, (struct sockaddr *)&any, &alen)) {
        fprintf(stderr, "DNS mode: cannot open the forwarding socket\n");
        return 1;
    }
    g_fwd_port = ntohs(any.sin_port);
    g_dns_mode = 1;
    printf("  DNS mode: answering on %s:53, forwarding to %s\n", me_s, up_s);

    for (;;) {
        fd_set rd;
        FD_ZERO(&rd);
        FD_SET(srv, &rd);
        FD_SET(fwd, &rd);
        if (select(0, &rd, NULL, NULL, NULL) <= 0) continue;

        if (FD_ISSET(srv, &rd)) { /* a device asks us */
            struct sockaddr_in cli;
            int cl = sizeof cli;
            int n = recvfrom(srv, (char *)buf, sizeof buf, 0, (struct sockaddr *)&cli, &cl);
            uint32_t cip = ntohl(cli.sin_addr.s_addr);
            if (n >= 12 && is_lan(cip) && !(buf[2] & 0x80)) { /* LAN clients only: never an open resolver */
                char name[300];
                if (parse_dns_query(buf, (size_t)n, name, sizeof name) && !ends_with(name, ".arpa") && !ends_with(name, ".local")) {
                    AcquireSRWLockExclusive(&g_lock);
                    Device *d = dev_get(cip, 1);
                    if (d) { add_site(d, name, "DNS", 1, 0, 0); d->last_seen = time(NULL); }
                    ReleaseSRWLockExclusive(&g_lock);
                }
                /* Random upstream ID so a spoofed answer can't guess it; retry if that slot is still waiting. */
                unsigned r = 0;
                ULONGLONG now = GetTickCount64();
                for (int tries = 0; tries < 8; tries++) {
                    if (rand_s(&r)) break;
                    if (now - pend[r & 0xFFFF].at > 10000 || !pend[r & 0xFFFF].at) break;
                }
                Pending *p = &pend[r & 0xFFFF];
                p->client = cli;
                p->id = (uint16_t)((buf[0] << 8) | buf[1]);
                p->at = now;
                buf[0] = (unsigned char)((r >> 8) & 0xFF);
                buf[1] = (unsigned char)(r & 0xFF);
                sendto(fwd, (const char *)buf, n, 0, (struct sockaddr *)&up, sizeof up);
            }
            /* ponytail: UDP only. A client retrying a huge answer over TCP gets no reply; add TCP/53 if that ever matters. */
        }

        if (FD_ISSET(fwd, &rd)) { /* the resolver answers: hand it back to whoever asked */
            struct sockaddr_in from;
            int fl = sizeof from;
            int n = recvfrom(fwd, (char *)buf, sizeof buf, 0, (struct sockaddr *)&from, &fl);
            if (n >= 12 && from.sin_addr.s_addr == up.sin_addr.s_addr && from.sin_port == up.sin_port) {
                Pending *p = &pend[(buf[0] << 8) | buf[1]];
                if (p->at && GetTickCount64() - p->at < 10000) {
                    buf[0] = (unsigned char)(p->id >> 8);
                    buf[1] = (unsigned char)(p->id & 0xFF);
                    p->at = 0;
                    sendto(srv, (const char *)buf, n, 0, (struct sockaddr *)&p->client, sizeof p->client);
                }
            }
        }
    }
}

static DWORD WINAPI rate_thread(LPVOID unused) {
    (void)unused;
    for (;;) {
        Sleep(1000);
        time_t now = time(NULL);
        AcquireSRWLockExclusive(&g_lock);
        for (int i = 0; i < g_ndev; i++) {
            Device *d = &g_dev[i];
            if (d->agent_seen && now - d->agent_seen < 25) { /* agent sets its own 10 s average */
                d->prev_up = d->up;
                d->prev_down = d->down;
                continue;
            }
            d->rate_up = d->up - d->prev_up;
            d->rate_down = d->down - d->prev_down;
            d->prev_up = d->up;
            d->prev_down = d->down;
        }
        ReleaseSRWLockExclusive(&g_lock);
    }
}

/* Best guess only: the network never says what a device is. */
static const char *guess_type(const Device *d) {
    static const char *tablet[] = {"ipad", "tab", 0}, *phone[] = {"iphone", "android", "galaxy", "pixel", "redmi", "xiaomi", "poco", "oppo", "vivo", "realme", "huawei", "infinix", "tecno", "phone", 0},
                      *pc[] = {"desktop", "laptop", "macbook", "imac", "pc", "-mbp", 0};
    char h[128];
    size_t i;
    if (d->is_self) return "This PC";
    if (d->agent_seen) return "Company laptop";
    if (d->is_gw) return "Router";
    for (i = 0; d->host[i] && i < sizeof h - 1; i++) h[i] = (char)tolower((unsigned char)d->host[i]);
    h[i] = 0;
    for (i = 0; tablet[i]; i++) if (strstr(h, tablet[i])) return "Tablet";
    for (i = 0; phone[i]; i++) if (strstr(h, phone[i])) return "Phone";
    for (i = 0; pc[i]; i++) if (strstr(h, pc[i])) return "PC";
    if (d->has_mac && (d->mac[0] & 2)) return "Phone/Tablet"; /* randomized "private" MAC = modern phone/tablet */
    return "Unknown";
}

/* ---------- JSON ---------- */
typedef struct { char *p; size_t n, cap; } Buf;

static void bput(Buf *b, const char *fmt, ...) {
    for (;;) {
        va_list ap;
        va_start(ap, fmt);
        int k = vsnprintf(b->p + b->n, b->cap - b->n, fmt, ap);
        va_end(ap);
        if (k < 0) return;
        if (b->n + (size_t)k < b->cap) { b->n += (size_t)k; return; }
        b->cap = (b->n + (size_t)k + 1) * 2;
        if (!(b->p = realloc(b->p, b->cap))) abort();
    }
}

static void bstr(Buf *b, const char *s) {
    bput(b, "\"");
    for (; *s; s++) {
        unsigned char c = (unsigned char)*s;
        if (c == '"' || c == '\\') bput(b, "\\%c", c);
        else if (c < 0x20 || c > 0x7e) bput(b, "\\u%04x", c);
        else bput(b, "%c", c);
    }
    bput(b, "\"");
}

static void ipstr(uint32_t ip, char out[16]) {
    snprintf(out, 16, "%u.%u.%u.%u", ip >> 24, (ip >> 16) & 255, (ip >> 8) & 255, ip & 255);
}

static void json_devices(Buf *b) {
    bput(b, "[");
    AcquireSRWLockShared(&g_lock);
    for (int i = 0; i < g_ndev; i++) {
        const Device *d = &g_dev[i];
        char ip[16], mac[18] = "";
        ipstr(d->ip, ip);
        if (d->has_mac)
            snprintf(mac, sizeof mac, "%02x:%02x:%02x:%02x:%02x:%02x", d->mac[0], d->mac[1], d->mac[2], d->mac[3], d->mac[4], d->mac[5]);
        bput(b, "%s{\"ip\":\"%s\",\"mac\":\"%s\",\"host\":", i ? "," : "", ip, mac);
        bstr(b, d->host);
        bput(b, ",\"user\":");
        bstr(b, d->user);
        bput(b, ",\"agentSeen\":%lld,\"apps\":%d", (long long)d->agent_seen, d->napp);
        bput(b, ",\"type\":\"%s\",\"up\":%llu,\"down\":%llu,\"rateUp\":%llu,\"rateDown\":%llu,\"firstSeen\":%lld,\"lastSeen\":%lld,\"sites\":%d}",
             guess_type(d), (unsigned long long)d->up, (unsigned long long)d->down, (unsigned long long)d->rate_up,
             (unsigned long long)d->rate_down, (long long)d->first_seen, (long long)d->last_seen, d->nsite);
    }
    ReleaseSRWLockShared(&g_lock);
    bput(b, "]");
}

static void json_sites(Buf *b, uint32_t ip) {
    bput(b, "[");
    AcquireSRWLockShared(&g_lock);
    const Device *d = dev_get(ip, 0);
    for (int i = 0; d && i < d->nsite; i++) {
        bput(b, "%s{\"name\":", i ? "," : "");
        bstr(b, d->site[i].name);
        bput(b, ",\"kind\":\"%s\",\"last\":%lld,\"hits\":%u,\"down\":%llu,\"up\":%llu}", d->site[i].kind, (long long)d->site[i].last,
             d->site[i].hits, (unsigned long long)d->site[i].down, (unsigned long long)d->site[i].up);
    }
    ReleaseSRWLockShared(&g_lock);
    bput(b, "]");
}

static void json_apps(Buf *b, uint32_t ip) {
    bput(b, "[");
    AcquireSRWLockShared(&g_lock);
    const Device *d = dev_get(ip, 0);
    for (int i = 0; d && i < d->napp; i++) {
        bput(b, "%s{\"name\":", i ? "," : "");
        bstr(b, d->app[i].name);
        bput(b, ",\"down\":%llu,\"up\":%llu,\"last\":%lld}", (unsigned long long)d->app[i].down, (unsigned long long)d->app[i].up, (long long)d->app[i].last);
    }
    ReleaseSRWLockShared(&g_lock);
    bput(b, "]");
}

/* ---------- History files ---------- */
static void dev_key(const Device *d, char out[18]) {
    if (d->has_mac) snprintf(out, 18, "%02x-%02x-%02x-%02x-%02x-%02x", d->mac[0], d->mac[1], d->mac[2], d->mac[3], d->mac[4], d->mac[5]);
    else ipstr(d->ip, out);
}

/* CSV-safe copy: no commas, quotes or control characters, and nothing Excel would run as a formula. */
static void csv_field(char *dst, size_t n, const char *src) {
    size_t o = 0;
    if (*src == '=' || *src == '+' || *src == '-' || *src == '@') dst[o++] = '\'';
    for (; *src && o + 1 < n; src++) dst[o++] = (*src == ',' || *src == '"' || (unsigned char)*src < 0x20) ? ' ' : *src;
    dst[o] = 0;
}

static const char *kind_label(const char *k) {
    return !strcmp(k, "DNS") ? "DNS lookup" : !strcmp(k, "TLS") ? "HTTPS" : !strcmp(k, "HTTP") ? "HTTP" : !strcmp(k, "AGT") ? "Agent" : k;
}

static void hour_label(time_t t, char out[20]) {
    struct tm tm;
    localtime_s(&tm, &t);
    strftime(out, 20, "%Y-%m-%d %H:00", &tm);
}

static void format_row(char *out, size_t n, const char *hour, const Device *d, const HistRow *r) {
    char key[18], ip[16], name[128], user[96];
    dev_key(d, key);
    ipstr(d->ip, ip);
    csv_field(name, sizeof name, d->host);
    csv_field(user, sizeof user, d->user);
    snprintf(out, n, "%s,%s,%s,%s,%s,%s,%s,%llu,%llu,%u", hour, key, ip, name, user, r->site, kind_label(r->kind),
             (unsigned long long)r->down, (unsigned long long)r->up, r->hits);
}

static int cmp_row_dev(const void *a, const void *b) { return g_hist[*(const int *)a].dev - g_hist[*(const int *)b].dev; }

/* Caller holds g_lock (exclusive). Appends the collected hour to the files and starts a new one. */
static void hist_flush(void) {
    static int order[HIST_ROWS];
    char hour[20], dir[MAX_PATH], path[MAX_PATH], line[1024], key[18];
    struct tm tm;
    if (!g_nhist) return;
    hour_label(g_hist_hour, hour);
    localtime_s(&tm, &g_hist_hour);
    snprintf(dir, sizeof dir, "%s\\%04d-%02d", g_hist_dir, tm.tm_year + 1900, tm.tm_mon + 1);
    CreateDirectoryA(g_hist_dir, NULL);
    CreateDirectoryA(dir, NULL);
    for (int i = 0; i < g_nhist; i++) order[i] = i;
    qsort(order, (size_t)g_nhist, sizeof order[0], cmp_row_dev); /* one file open per device */
    FILE *f = NULL;
    int cur = -1, failed = 0;
    for (int i = 0; i < g_nhist; i++) {
        const HistRow *r = &g_hist[order[i]];
        if (r->dev != cur) {
            if (f) fclose(f);
            cur = r->dev;
            dev_key(&g_dev[cur], key);
            snprintf(path, sizeof path, "%s\\%s.csv", dir, key);
            int fresh = GetFileAttributesA(path) == INVALID_FILE_ATTRIBUTES;
            if ((f = fopen(path, "a")) && fresh) fputs(HIST_HEADER, f);
            if (!f) failed++;
        }
        if (f) { format_row(line, sizeof line, hour, &g_dev[cur], r); fprintf(f, "%s\n", line); }
    }
    if (f) fclose(f);
    if (failed) fprintf(stderr, "history: could not write %d device file(s) in %s\n", failed, dir);
    g_nhist = 0;
    memset(g_hist_slot, 0, sizeof g_hist_slot);
}

static DWORD WINAPI hist_thread(LPVOID unused) {
    (void)unused;
    for (;;) {
        Sleep(15000);
        /* At each new hour, and every 10 min so a crash or power cut loses at most 10 min (rows of one hour add up). */
        static ULONGLONG last = 0;
        AcquireSRWLockExclusive(&g_lock);
        if (g_nhist && (hour_start(time(NULL)) != g_hist_hour || GetTickCount64() - last >= 600000)) { hist_flush(); last = GetTickCount64(); }
        ReleaseSRWLockExclusive(&g_lock);
    }
}

static BOOL WINAPI save_on_exit(DWORD type) { /* Ctrl+C, closing the window, logoff, shutdown */
    (void)type;
    AcquireSRWLockExclusive(&g_lock);
    hist_flush();
    ReleaseSRWLockExclusive(&g_lock);
    printf("History saved.\n");
    return FALSE; /* then let Windows close the program as usual */
}

/* f: hour,device_id,ip,device,user,site,seen_via,download_bytes,upload_bytes,hits */
typedef void (*RowFn)(void *ctx, char **f, const char *line);

static void scan_line(const char *line, const char *since, RowFn fn, void *ctx) {
    char copy[1024], *f[10];
    int n = 0;
    snprintf(copy, sizeof copy, "%s", line);
    for (char *c = copy, *start = copy;; c++) {
        if (*c == ',' || !*c) {
            int end = !*c;
            *c = 0;
            if (n < 10) f[n] = start;
            n++;
            start = c + 1;
            if (end) break;
        }
    }
    if (n == 10 && strcmp(f[0], since) >= 0 && strcmp(f[0], "hour")) fn(ctx, f, line);
}

static void scan_file(const char *path, const char *since, RowFn fn, void *ctx) {
    char line[1024];
    FILE *f = fopen(path, "r");
    if (!f) return;
    while (fgets(line, sizeof line, f)) {
        line[strcspn(line, "\r\n")] = 0;
        scan_line(line, since, fn, ctx);
    }
    fclose(f);
}

/* Every history row since 'from', saved or still in memory, for one device (key) or all (key NULL).
 * Holds g_lock shared throughout so the hourly save can't make a row count twice or not at all. */
static void hist_scan(const char *key, time_t from, RowFn fn, void *ctx) {
    char since[20], dir[MAX_PATH], path[MAX_PATH], line[1024], hour[20];
    struct tm a, b;
    hour_label(hour_start(from), since);
    time_t now = time(NULL);
    localtime_s(&a, &from);
    localtime_s(&b, &now);
    AcquireSRWLockShared(&g_lock);
    for (int y = a.tm_year, m = a.tm_mon; y < b.tm_year || (y == b.tm_year && m <= b.tm_mon); m = (m + 1) % 12, y += !m) {
        snprintf(dir, sizeof dir, "%s\\%04d-%02d", g_hist_dir, y + 1900, m + 1);
        if (key) {
            snprintf(path, sizeof path, "%s\\%s.csv", dir, key);
            scan_file(path, since, fn, ctx);
            continue;
        }
        WIN32_FIND_DATAA fd;
        snprintf(path, sizeof path, "%s\\*.csv", dir);
        HANDLE h = FindFirstFileA(path, &fd);
        if (h == INVALID_HANDLE_VALUE) continue;
        do {
            snprintf(path, sizeof path, "%s\\%s", dir, fd.cFileName);
            scan_file(path, since, fn, ctx);
        } while (FindNextFileA(h, &fd));
        FindClose(h);
    }
    hour_label(g_hist_hour, hour);
    for (int i = 0; i < g_nhist; i++) {
        char k[18];
        dev_key(&g_dev[g_hist[i].dev], k);
        if (key && strcmp(k, key)) continue;
        format_row(line, sizeof line, hour, &g_dev[g_hist[i].dev], &g_hist[i]);
        scan_line(line, since, fn, ctx);
    }
    ReleaseSRWLockShared(&g_lock);
}

/* Per-site totals for the dashboard. */
#define AGG_SLOTS 8192
typedef struct { char site[192], via[16], last[20]; uint64_t down, up, hits; } AggRow;
typedef struct { AggRow *rows; int *slot, n; } Agg;

static void agg_row(void *ctx, char **f, const char *line) {
    (void)line;
    Agg *g = ctx;
    uint32_t h = 2166136261u;
    for (const char *c = f[5]; *c; c++) h = (h ^ (unsigned char)*c) * 16777619u;
    uint32_t i = h & (AGG_SLOTS - 1);
    while (g->slot[i] && strcmp(g->rows[g->slot[i] - 1].site, f[5])) i = (i + 1) & (AGG_SLOTS - 1);
    if (!g->slot[i]) {
        if (g->n >= AGG_SLOTS / 2) return; /* ponytail: top 4,096 sites per query */
        AggRow *r = &g->rows[g->n];
        memset(r, 0, sizeof *r);
        snprintf(r->site, sizeof r->site, "%s", f[5]);
        g->slot[i] = ++g->n;
    }
    AggRow *r = &g->rows[g->slot[i] - 1];
    r->down += strtoull(f[7], NULL, 10);
    r->up += strtoull(f[8], NULL, 10);
    r->hits += strtoull(f[9], NULL, 10);
    snprintf(r->via, sizeof r->via, "%s", f[6]);
    if (strcmp(f[0], r->last) > 0) snprintf(r->last, sizeof r->last, "%s", f[0]);
}

static void json_history(Buf *b, const char *key, int days) {
    Agg g = {calloc(AGG_SLOTS / 2, sizeof(AggRow)), calloc(AGG_SLOTS, sizeof(int)), 0};
    if (!g.rows || !g.slot) { free(g.rows); free(g.slot); bput(b, "[]"); return; }
    hist_scan(key, time(NULL) - (time_t)days * 86400, agg_row, &g);
    bput(b, "[");
    for (int i = 0; i < g.n; i++) {
        bput(b, "%s{\"name\":", i ? "," : "");
        bstr(b, g.rows[i].site);
        bput(b, ",\"via\":");
        bstr(b, g.rows[i].via);
        bput(b, ",\"last\":\"%s\",\"down\":%llu,\"up\":%llu,\"hits\":%llu}", g.rows[i].last, g.rows[i].down, g.rows[i].up, g.rows[i].hits);
    }
    bput(b, "]");
    free(g.rows);
    free(g.slot);
}

/* ---------- Agent reports (company laptops running nno-agent) ---------- */
static char g_agent_key[128];
static int g_agent_port = 8766;

static int key_ok(const char *got) { /* compares every character, so timing doesn't leak the key */
    size_t a = strlen(got), b = strlen(g_agent_key);
    unsigned diff = (unsigned)(a != b);
    for (size_t i = 0; i < b; i++) diff |= (unsigned char)(i < a ? got[i] : 0) ^ (unsigned char)g_agent_key[i];
    return b >= 16 && !diff;
}

static void clean_text(char *dst, size_t n, const char *src) {
    size_t o = 0;
    for (; *src && o + 1 < n; src++) dst[o++] = (*src >= ' ' && *src <= '~') ? *src : '?';
    dst[o] = 0;
}

static int site_ok(const char *s) {
    size_t n = strlen(s);
    if (!n || n >= sizeof ((Site *)0)->name) return 0;
    for (; *s; s++)
        if (!(islower((unsigned char)*s) || isdigit((unsigned char)*s) || *s == '.' || *s == '-' || *s == '_' || *s == ':')) return 0;
    return 1;
}

/* Lines: "name X", "user X", "mac aa:bb:..", "interval N", "app DOWN UP name", "site DOWN UP HITS name". */
static void apply_report(uint32_t ip, char *body) {
    uint64_t interval = 10, tdown = 0, tup = 0;
    char *ctx = NULL;
    AcquireSRWLockExclusive(&g_lock);
    Device *d = dev_get(ip, 1);
    if (!d) { ReleaseSRWLockExclusive(&g_lock); return; }
    for (char *line = strtok_s(body, "\n", &ctx); line; line = strtok_s(NULL, "\n", &ctx)) {
        char *p;
        if (!strncmp(line, "name ", 5)) clean_text(d->host, sizeof d->host, line + 5);
        else if (!strncmp(line, "user ", 5)) { clean_text(d->user, sizeof d->user, line + 5); if (!strcmp(d->user, "-")) d->user[0] = 0; }
        else if (!strncmp(line, "mac ", 4)) {
            unsigned m[6];
            if (sscanf(line + 4, "%2x:%2x:%2x:%2x:%2x:%2x", &m[0], &m[1], &m[2], &m[3], &m[4], &m[5]) == 6) {
                for (int i = 0; i < 6; i++) d->mac[i] = (unsigned char)m[i];
                d->has_mac = 1;
            }
        } else if (!strncmp(line, "interval ", 9)) {
            interval = strtoull(line + 9, NULL, 10);
            if (interval < 1) interval = 1;
        } else if (!strncmp(line, "app ", 4)) {
            uint64_t dn = strtoull(line + 4, &p, 10), up = strtoull(p, &p, 10);
            char nm[64];
            while (*p == ' ') p++;
            clean_text(nm, sizeof nm, p);
            if (*nm) { add_app(d, nm, dn, up); tdown += dn; tup += up; }
        } else if (!strncmp(line, "site ", 5)) {
            uint64_t dn = strtoull(line + 5, &p, 10), up = strtoull(p, &p, 10);
            unsigned long hits = strtoul(p, &p, 10);
            while (*p == ' ') p++;
            if (site_ok(p)) add_site(d, p, "AGT", (unsigned)hits, dn, up);
        }
    }
    d->down += tdown;
    d->up += tup;
    d->rate_down = tdown / interval;
    d->rate_up = tup / interval;
    d->agent_seen = d->last_seen = time(NULL);
    d->host_tried = 1; /* the agent told us its real name */
    ReleaseSRWLockExclusive(&g_lock);
}

static int header_value(const char *hdr, const char *name, char *out, size_t n) {
    size_t nl = strlen(name);
    for (const char *c = strstr(hdr, "\r\n"); c; c = strstr(c + 2, "\r\n")) {
        if (_strnicmp(c + 2, name, nl) || c[2 + nl] != ':') continue;
        const char *v = c + 3 + nl;
        while (*v == ' ') v++;
        size_t len = strcspn(v, "\r\n");
        if (len >= n) return 0;
        memcpy(out, v, len);
        out[len] = 0;
        return 1;
    }
    return 0;
}

static void respond_plain(SOCKET s, const char *status) {
    char r[160];
    int k = snprintf(r, sizeof r, "HTTP/1.1 %s\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", status);
    send(s, r, k, 0);
}

static DWORD WINAPI agent_thread(LPVOID unused) {
    (void)unused;
    enum { HDR = 8192, BODY = 1 << 20 };
    static char buf[HDR + BODY + 1];
    char me_s[16];
    uint32_t me = lan_address();
    if (!me) { fprintf(stderr, "Agents: no network adapter with a router found\n"); return 1; }
    ipstr(me, me_s);
    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in sa = {0};
    sa.sin_family = AF_INET;
    sa.sin_port = htons((u_short)g_agent_port);
    sa.sin_addr.s_addr = htonl(me);
    BOOL excl = TRUE;
    if (ls == INVALID_SOCKET || setsockopt(ls, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (const char *)&excl, sizeof excl) ||
        bind(ls, (struct sockaddr *)&sa, sizeof sa) || listen(ls, 64)) {
        fprintf(stderr, "Agents: cannot listen on %s:%d (in use?)\n", me_s, g_agent_port);
        return 1;
    }
    printf("  Agents: listening on %s:%d\n", me_s, g_agent_port);
    for (;;) {
        struct sockaddr_in peer;
        int pl = sizeof peer, got = 0, k;
        SOCKET c = accept(ls, (struct sockaddr *)&peer, &pl);
        if (c == INVALID_SOCKET) continue;
        DWORD tmo = 5000;
        setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tmo, sizeof tmo);
        setsockopt(c, SOL_SOCKET, SO_SNDTIMEO, (const char *)&tmo, sizeof tmo);
        char *end = NULL;
        while (got < HDR && (k = recv(c, buf + got, HDR - got, 0)) > 0) {
            got += k;
            buf[got] = 0;
            if ((end = strstr(buf, "\r\n\r\n"))) break;
        }
        uint32_t pip = ntohl(peer.sin_addr.s_addr);
        char key[160] = "", len_s[24] = "";
        if (!end || strncmp(buf, "POST /report ", 13)) { respond_plain(c, "400 Bad Request"); closesocket(c); continue; }
        *end = 0; /* headers are buf..end; body starts at end + 4 */
        if (!is_lan(pip)) { respond_plain(c, "403 Forbidden"); closesocket(c); continue; }
        if (!header_value(buf, "X-NNO-Key", key, sizeof key) || !key_ok(key)) { respond_plain(c, "401 Unauthorized"); closesocket(c); continue; }
        long long len = header_value(buf, "Content-Length", len_s, sizeof len_s) ? atoll(len_s) : -1;
        if (len < 0 || len > BODY) { respond_plain(c, "413 Payload Too Large"); closesocket(c); continue; }
        char *body = end + 4;
        long long have = got - (body - buf);
        memmove(buf, body, (size_t)have); /* body to the start of the buffer, then read the rest */
        while (have < len && (k = recv(c, buf + have, (int)(len - have), 0)) > 0) have += k;
        if (have < len) { respond_plain(c, "400 Bad Request"); closesocket(c); continue; }
        buf[len] = 0;
        apply_report(pip, buf);
        respond_plain(c, "200 OK");
        closesocket(c);
    }
}

/* ---------- Tiny HTTP server, localhost only ---------- */
static void send_all(SOCKET s, const char *p, size_t n) {
    while (n) {
        int k = send(s, p, n > 65536 ? 65536 : (int)n, 0);
        if (k <= 0) return;
        p += k;
        n -= (size_t)k;
    }
}

static void respond(SOCKET s, const char *status, const char *ctype, const char *body, size_t n) {
    char hdr[512];
    int k = snprintf(hdr, sizeof hdr,
                     "HTTP/1.1 %s\r\nContent-Type: %s\r\nContent-Length: %zu\r\nCache-Control: no-store\r\n"
                     "X-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nConnection: close\r\n\r\n",
                     status, ctype, n);
    send_all(s, hdr, (size_t)k);
    send_all(s, body, n);
}

static char *read_file(const char *path, size_t *n) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    long len = ftell(f);
    fseek(f, 0, SEEK_SET);
    char *p = len >= 0 ? malloc((size_t)len + 1) : NULL;
    if (p && fread(p, 1, (size_t)len, f) != (size_t)len) { free(p); p = NULL; }
    fclose(f);
    if (p) *n = (size_t)len;
    return p;
}

/* Value of ?name=... in a request path. Values here are IPs and numbers, so no %-decoding is needed. */
static int qparam(const char *path, const char *name, char *out, size_t n) {
    const char *q = strchr(path, '?');
    size_t nl = strlen(name);
    while (q) {
        q++;
        if (!strncmp(q, name, nl) && q[nl] == '=') {
            size_t len = strcspn(q + nl + 1, "&");
            if (!len || len >= n) return 0;
            memcpy(out, q + nl + 1, len);
            out[len] = 0;
            return 1;
        }
        q = strchr(q, '&');
    }
    return 0;
}

typedef struct { SOCKET s; Buf *b; } CsvOut;

static void csv_row(void *ctx, char **f, const char *line) {
    (void)f;
    CsvOut *o = ctx;
    bput(o->b, "%s\n", line);
    if (o->b->n > 65536) { send_all(o->s, o->b->p, o->b->n); o->b->n = 0; }
}

static void handle(SOCKET s, int port, const char *page_path) {
    char req[4096];
    int got = 0, k;
    while (got < (int)sizeof req - 1 && (k = recv(s, req + got, (int)sizeof req - 1 - got, 0)) > 0) {
        got += k;
        req[got] = 0;
        if (strstr(req, "\r\n\r\n")) break;
    }
    if (got <= 0) return;
    req[got] = 0;
    if (strncmp(req, "GET ", 4)) { respond(s, "405 Method Not Allowed", "text/plain", "GET only", 8); return; }

    /* Only answer to our own address: stops other websites reading this data via DNS rebinding. */
    char ok1[64], ok2[64];
    snprintf(ok1, sizeof ok1, "\r\nhost: 127.0.0.1:%d\r\n", port);
    snprintf(ok2, sizeof ok2, "\r\nhost: localhost:%d\r\n", port);
    for (char *c = req; *c; c++) *c = (char)tolower((unsigned char)*c); /* paths here are all lower-case */
    if (!strstr(req, ok1) && !strstr(req, ok2)) { respond(s, "403 Forbidden", "text/plain", "forbidden", 9); return; }

    char path[256];
    size_t i = 0;
    for (const char *c = req + 4; *c && *c != ' ' && i < sizeof path - 1; c++) path[i++] = *c;
    path[i] = 0;

    Buf b = {malloc(8192), 0, 8192};
    if (!b.p) return;
    if (!strcmp(path, "/") || !strcmp(path, "/index.html")) {
        size_t n;
        char *page = read_file(page_path, &n);
        if (page) respond(s, "200 OK", "text/html; charset=utf-8", page, n);
        else {
            const char *msg = "index.html is missing next to nno-watcher.exe";
            respond(s, "500 Internal Server Error", "text/plain", msg, strlen(msg));
        }
        free(page);
    } else if (!strcmp(path, "/api/devices")) {
        json_devices(&b);
        respond(s, "200 OK", "application/json", b.p, b.n);
    } else if (!strncmp(path, "/api/sites?", 11) || !strncmp(path, "/api/apps?", 10)) {
        char ip_s[20];
        struct in_addr a;
        if (qparam(path, "ip", ip_s, sizeof ip_s) && inet_pton(AF_INET, ip_s, &a) == 1) {
            if (path[5] == 's') json_sites(&b, ntohl(a.s_addr)); else json_apps(&b, ntohl(a.s_addr));
            respond(s, "200 OK", "application/json", b.p, b.n);
        } else respond(s, "400 Bad Request", "text/plain", "bad ip", 6);
    } else if (!strncmp(path, "/api/history?", 13) || !strncmp(path, "/api/history.csv", 16)) {
        char ip_s[20] = "", days_s[8] = "1", key[18] = "";
        struct in_addr a;
        qparam(path, "days", days_s, sizeof days_s);
        int days = atoi(days_s), csv = path[12] == '.';
        if (days < 1 || days > 366) days = 1;
        if (qparam(path, "ip", ip_s, sizeof ip_s)) { /* one device: find its history id (MAC, or IP) */
            if (inet_pton(AF_INET, ip_s, &a) != 1) { respond(s, "400 Bad Request", "text/plain", "bad ip", 6); free(b.p); return; }
            AcquireSRWLockShared(&g_lock);
            const Device *d = dev_get(ntohl(a.s_addr), 0);
            if (d) dev_key(d, key); else snprintf(key, sizeof key, "%s", ip_s);
            ReleaseSRWLockShared(&g_lock);
        } else if (!csv) { respond(s, "400 Bad Request", "text/plain", "bad ip", 6); free(b.p); return; }
        if (!csv) {
            json_history(&b, key, days);
            respond(s, "200 OK", "application/json", b.p, b.n);
        } else {
            char hdr[512];
            int k2 = snprintf(hdr, sizeof hdr,
                              "HTTP/1.1 200 OK\r\nContent-Type: text/csv; charset=utf-8\r\nContent-Disposition: attachment; filename=\"nno-history-%s-%dd.csv\"\r\n"
                              "Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n%s",
                              key[0] ? key : "all-devices", days, HIST_HEADER);
            send_all(s, hdr, (size_t)k2);
            CsvOut o = {s, &b};
            hist_scan(key[0] ? key : NULL, time(NULL) - (time_t)days * 86400, csv_row, &o); /* streamed: no size limit */
            send_all(s, b.p, b.n);
        }
    } else respond(s, "404 Not Found", "text/plain", "not found", 9);
    free(b.p);
}

static int serve(int port) {
    char page_path[MAX_PATH];
    DWORD n = GetModuleFileNameA(NULL, page_path, MAX_PATH);
    char *slash = n && n < MAX_PATH ? strrchr(page_path, '\\') : NULL;
    if (!slash || (size_t)(slash - page_path) + 12 >= MAX_PATH) { fprintf(stderr, "cannot locate exe folder\n"); return 1; }
    strcpy(slash + 1, "index.html");

    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in sa = {0};
    sa.sin_family = AF_INET;
    sa.sin_port = htons((u_short)port);
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK); /* never exposed to the network */
    BOOL excl = TRUE; /* fail loudly if another server (e.g. Apache on 0.0.0.0) already owns the port */
    if (ls == INVALID_SOCKET || setsockopt(ls, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (const char *)&excl, sizeof excl) || bind(ls, (struct sockaddr *)&sa, sizeof sa) || listen(ls, 16)) {
        fprintf(stderr, "cannot listen on 127.0.0.1:%d (in use? try --port 8767)\n", port);
        return 1;
    }
    printf("\nOpen http://127.0.0.1:%d in your browser. Ctrl+C to stop.\n", port);
    for (;;) {
        SOCKET c = accept(ls, NULL, NULL);
        if (c == INVALID_SOCKET) continue;
        DWORD tmo = 2000; /* single-threaded: never let one slow client block the rest */
        setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tmo, sizeof tmo);
        setsockopt(c, SOL_SOCKET, SO_SNDTIMEO, (const char *)&tmo, sizeof tmo);
        handle(c, port, page_path);
        closesocket(c);
    }
}

/* ---------- Self-test of the parsers ---------- */
#define CHECK(x) do { if (!(x)) { printf("FAIL line %d: %s\n", __LINE__, #x); return 1; } } while (0)

static void count_row(void *ctx, char **f, const char *line) { (void)f; (void)line; ++*(int *)ctx; }

static int selftest(void) {
    char out[300];
    unsigned char ch[128] = {0x16, 3, 1, 0, 0, 1, 0, 0, 0, 3, 3};
    size_t n = 11 + 32, k;
    const char *h = "Example.com";
    size_t hl = strlen(h);
    ch[n++] = 0;                                              /* session id */
    ch[n++] = 0; ch[n++] = 2; ch[n++] = 0x13; ch[n++] = 1;    /* cipher suites */
    ch[n++] = 1; ch[n++] = 0;                                 /* compression */
    ch[n++] = 0; ch[n++] = (unsigned char)(5 + 9 + hl);       /* extensions length */
    ch[n++] = 0; ch[n++] = 0x0b; ch[n++] = 0; ch[n++] = 1; ch[n++] = 0; /* an extension to skip */
    ch[n++] = 0; ch[n++] = 0; ch[n++] = 0; ch[n++] = (unsigned char)(hl + 5);
    ch[n++] = 0; ch[n++] = (unsigned char)(hl + 3); ch[n++] = 0; ch[n++] = 0; ch[n++] = (unsigned char)hl;
    memcpy(ch + n, h, hl);
    n += hl;
    CHECK(parse_sni(ch, n, out, sizeof out) && !strcmp(out, "example.com"));
    for (k = 0; k < n; k++) CHECK(!parse_sni(ch, k, out, sizeof out)); /* every truncation fails safely */

    static const unsigned char dns[] = {0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0,
                                        3, 'w', 'w', 'w', 6, 'g', 'o', 'o', 'g', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1};
    CHECK(parse_dns_query(dns, sizeof dns, out, sizeof out) && !strcmp(out, "www.google.com"));
    for (k = 0; k < 28; k++) CHECK(!parse_dns_query(dns, k, out, sizeof out));
    unsigned char resp[sizeof dns];
    memcpy(resp, dns, sizeof dns);
    resp[2] = 0x81;
    CHECK(!parse_dns_query(resp, sizeof resp, out, sizeof out)); /* answers are ignored */

    const char *get = "GET /watch?v=1 HTTP/1.1\r\nHost: Example.com:8080\r\n\r\n";
    CHECK(parse_http((const unsigned char *)get, strlen(get), out, sizeof out) && !strcmp(out, "http://example.com/watch?v=1"));
    CHECK(!clean_host((const unsigned char *)"a<b", 3, out, sizeof out)); /* no markup gets through */

    /* Agent report: totals, apps, sites; junk lines and bad site names are ignored. */
    char rep[] = "v 1\nname LAPTOP-01\nuser CHROMA\\juan\nmac aa:bb:cc:00:11:22\ninterval 10\n"
                 "app 5000 1000 chrome.exe\napp 3000 0 Teams.exe\nsite 4000 900 3 www.youtube.com\nsite 1 1 1 <script>\ngarbage\n";
    uint32_t tip = 0x0A0000FE; /* 10.0.0.254 */
    apply_report(tip, rep);
    Device *td = dev_get(tip, 0);
    CHECK(td && !strcmp(td->host, "LAPTOP-01") && !strcmp(td->user, "CHROMA\\juan") && td->has_mac && td->mac[5] == 0x22);
    CHECK(td->down == 8000 && td->up == 1000 && td->rate_down == 800 && td->napp == 2 && td->nsite == 1);
    CHECK(td->site[0].down == 4000 && td->site[0].hits == 3 && !strcmp(guess_type(td), "Company laptop"));
    g_ndev = 0; /* forget the test device */

    char cf[32];
    csv_field(cf, sizeof cf, "=HYPERLINK(\"x\",1)");
    CHECK(cf[0] == '\'' && !strchr(cf, ',') && !strchr(cf, '"')); /* Excel can't run it as a formula */
    int seen = 0;
    scan_line("2026-12-14 15:00,aa-bb,10.0.0.1,PC,u,x.com,Agent,1,2,3", "2026-12-14 00:00", count_row, &seen);
    scan_line("2026-12-13 15:00,aa-bb,10.0.0.1,PC,u,x.com,Agent,1,2,3", "2026-12-14 00:00", count_row, &seen); /* too old */
    scan_line("2026-12-14 15:00,too,few", "2026-12-14 00:00", count_row, &seen);
    CHECK(seen == 1);

    /* History round trip: collect, save to files, read back (in a temporary folder). */
    char tmp[MAX_PATH];
    GetTempPathA(MAX_PATH, tmp);
    snprintf(g_hist_dir, sizeof g_hist_dir, "%snno-selftest-history-%lu", tmp, GetCurrentProcessId());
    Device *hd = dev_get(0x0A0000FD, 1);
    hd->has_mac = 1;
    memcpy(hd->mac, "\x01\x02\x03\x04\x05\x06", 6);
    add_site(hd, "example.com", "AGT", 2, 100, 50);
    add_site(hd, "example.com", "AGT", 1, 10, 5);
    hist_flush();
    CHECK(g_nhist == 0);
    add_site(hd, "example.com", "AGT", 1, 1, 1); /* still in memory: queries must include it */
    Agg g = {calloc(AGG_SLOTS / 2, sizeof(AggRow)), calloc(AGG_SLOTS, sizeof(int)), 0};
    CHECK(g.rows && g.slot);
    hist_scan("01-02-03-04-05-06", time(NULL) - 3600, agg_row, &g);
    CHECK(g.n == 1 && g.rows[0].down == 111 && g.rows[0].up == 56 && g.rows[0].hits == 4);
    free(g.rows);
    free(g.slot);
    hist_flush();
    char rm[MAX_PATH + 32];
    snprintf(rm, sizeof rm, "rmdir /s /q \"%s\"", g_hist_dir);
    system(rm);
    g_ndev = 0;
    g_hist_dir[0] = 0;
    printf("selftest OK\n");
    return 0;
}

int main(int argc, char **argv) {
    int port = 8765, dns = 0;
    setvbuf(stdout, NULL, _IONBF, 0); /* show messages immediately, even when logging to a file */
    static struct sockaddr_in upstream; /* the public resolver DNS mode forwards to */
    upstream.sin_family = AF_INET;
    upstream.sin_port = htons(53);
    inet_pton(AF_INET, "1.1.1.1", &upstream.sin_addr);
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--selftest")) return selftest();
        if (!strcmp(argv[i], "--port") && i + 1 < argc) port = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--dns")) dns = 1;
        else if (!strcmp(argv[i], "--upstream") && i + 1 < argc) {
            if (inet_pton(AF_INET, argv[++i], &upstream.sin_addr) != 1) { printf("--upstream needs an IPv4 address, e.g. 1.1.1.1\n"); return 2; }
            uint32_t u = ntohl(upstream.sin_addr.s_addr);
            if (is_lan(u)) { printf("--upstream must be a public resolver (e.g. 1.1.1.1), not a LAN address: the router may forward back to us in a loop\n"); return 2; }
        }
        else if (!strcmp(argv[i], "--agent-key") && i + 1 < argc) snprintf(g_agent_key, sizeof g_agent_key, "%s", argv[++i]);
        else if (!strcmp(argv[i], "--agent-port") && i + 1 < argc) g_agent_port = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--new-key")) { /* a random key for --agent-key and the agents' --key */
            unsigned r;
            for (int k = 0; k < 8; k++) { if (rand_s(&r)) return 1; printf("%08x", r); }
            printf("\n");
            return 0;
        }
        else { printf("usage: nno-watcher [--port 8765] [--dns [--upstream 1.1.1.1]] [--agent-key KEY [--agent-port 8766]] [--new-key] [--selftest]\n"); return 2; }
    }
    if (port < 1 || port > 65535 || g_agent_port < 1 || g_agent_port > 65535 || port == g_agent_port) { printf("--port and --agent-port must be different, 1-65535\n"); return 2; }
    if (g_agent_key[0]) {
        if (strlen(g_agent_key) < 16) { printf("--agent-key must be 16+ characters. Make one with: nno-watcher --new-key\n"); return 2; }
        for (const char *k = g_agent_key; *k; k++)
            if (*k <= ' ' || *k > '~') { printf("--agent-key must be plain letters and digits\n"); return 2; }
    }

    /* History lives next to the exe: history\YYYY-MM\<device>.csv */
    DWORD hn = GetModuleFileNameA(NULL, g_hist_dir, MAX_PATH);
    char *hs = hn && hn < MAX_PATH ? strrchr(g_hist_dir, '\\') : NULL;
    if (!hs || (size_t)(hs - g_hist_dir) + 10 >= MAX_PATH) { fprintf(stderr, "cannot locate exe folder\n"); return 1; }
    strcpy(hs + 1, "history");
    SetConsoleCtrlHandler(save_on_exit, TRUE);

    WSADATA w;
    if (WSAStartup(MAKEWORD(2, 2), &w)) { fprintf(stderr, "WSAStartup failed\n"); return 1; }
    printf("NNO Watcher - only monitor networks you own or administer, and tell the people on them.\n");
    if (!load_npcap()) printf("Npcap not found: device list only, no traffic. Install it from https://npcap.com\n");
    else if (!start_capture()) printf("No adapter could be captured: device list only. Run as Administrator.\n");

    HANDLE t1 = CreateThread(NULL, 0, scan_thread, NULL, 0, NULL), t2 = CreateThread(NULL, 0, rate_thread, NULL, 0, NULL);
    if (!t1 || !t2) { fprintf(stderr, "cannot start worker threads\n"); return 1; }
    if (dns && !CreateThread(NULL, 0, dns_thread, &upstream, 0, NULL)) { fprintf(stderr, "cannot start DNS mode\n"); return 1; }
    if (g_agent_key[0] && !CreateThread(NULL, 0, agent_thread, NULL, 0, NULL)) { fprintf(stderr, "cannot start the agent listener\n"); return 1; }
    if (!CreateThread(NULL, 0, hist_thread, NULL, 0, NULL)) { fprintf(stderr, "cannot start history saving\n"); return 1; }
    printf("  History: %s\n", g_hist_dir);
    return serve(port);
}
