/*
 * NNO Watcher - see the devices on your network, their live bandwidth,
 * and the sites each one is visiting. Windows, plain C, Npcap.
 *
 *   nno-watcher.exe [--port 8080]   then open http://127.0.0.1:8080
 *   nno-watcher.exe --selftest      checks the packet parsers
 */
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
#define MAX_DEV 512 /* ponytail: linear scan; switch to a hash map if you watch more than ~512 hosts */
#define MAX_DOM 64  /* sites remembered per device; the least recently seen is dropped */

typedef struct { char name[256]; char kind[5]; time_t last; unsigned hits; } Site;
typedef struct {
    uint32_t ip; /* host byte order */
    unsigned char mac[6];
    int has_mac, is_self, is_gw, host_tried;
    char host[128];
    uint64_t up, down, prev_up, prev_down, rate_up, rate_down;
    time_t first_seen, last_seen;
    Site site[MAX_DOM];
    int nsite;
} Device;

static Device g_dev[MAX_DEV];
static int g_ndev;
static SRWLOCK g_lock = SRWLOCK_INIT;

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

static void add_site(Device *d, const char *name, const char *kind) {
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
    }
    snprintf(d->site[slot].kind, sizeof d->site[slot].kind, "%s", kind);
    d->site[slot].last = time(NULL);
    d->site[slot].hits++;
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
    if (ip[9] == 17 && l4n >= 8 && ((l4[2] << 8) | l4[3]) == 53) {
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
    if (is_lan(src) && (d = dev_get(src, 1))) {
        d->up += wirelen;
        d->last_seen = now;
        if (!d->has_mac) { memcpy(d->mac, pkt + 6, 6); d->has_mac = 1; }
        if (kind) add_site(d, name, kind);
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

static void sweep(void) {
    ULONG sz = 32768, r;
    IP_ADAPTER_ADDRESSES *aa = malloc(sz);
    ULONG flags = GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    if (!aa) return;
    r = GetAdaptersAddresses(AF_INET, flags, NULL, aa, &sz);
    if (r == ERROR_BUFFER_OVERFLOW) {
        free(aa);
        if (!(aa = malloc(sz))) return;
        r = GetAdaptersAddresses(AF_INET, flags, NULL, aa, &sz);
    }
    if (r != NO_ERROR) { free(aa); return; }

    enum { CAP = 254 * 8 };
    static uint32_t targets[CAP];
    static ArpJob jobs[CAP];
    int nt = 0;
    time_t now = time(NULL);
    for (IP_ADAPTER_ADDRESSES *a = aa; a; a = a->Next) {
        if (a->OperStatus != IfOperStatusUp) continue;
        if (a->IfType != IF_TYPE_ETHERNET_CSMACD && a->IfType != IF_TYPE_IEEE80211) continue;
        if (!wcsncmp(a->FriendlyName, L"vEthernet", 9)) continue; /* Hyper-V / WSL */
        for (IP_ADAPTER_UNICAST_ADDRESS *u = a->FirstUnicastAddress; u; u = u->Next) {
            uint32_t me = ntohl(((struct sockaddr_in *)u->Address.lpSockaddr)->sin_addr.s_addr);
            if (!is_lan(me)) continue;
            AcquireSRWLockExclusive(&g_lock);
            Device *d = dev_get(me, 1);
            if (d) { d->is_self = 1; d->last_seen = now; }
            ReleaseSRWLockExclusive(&g_lock);
            /* ponytail: sweeps the /24 around each address; widen if your LAN is bigger than a /24 */
            uint32_t base = me & 0xFFFFFF00u;
            for (uint32_t h = 1; h < 255 && nt < CAP; h++)
                if ((base | h) != me) targets[nt++] = base | h;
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
    for (;;) { sweep(); resolve_names(); Sleep(60000); }
}

static DWORD WINAPI rate_thread(LPVOID unused) {
    (void)unused;
    for (;;) {
        Sleep(1000);
        AcquireSRWLockExclusive(&g_lock);
        for (int i = 0; i < g_ndev; i++) {
            Device *d = &g_dev[i];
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
        bput(b, ",\"kind\":\"%s\",\"last\":%lld,\"hits\":%u}", d->site[i].kind, (long long)d->site[i].last, d->site[i].hits);
    }
    ReleaseSRWLockShared(&g_lock);
    bput(b, "]");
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
    } else if (!strncmp(path, "/api/sites?ip=", 14)) {
        struct in_addr a;
        if (inet_pton(AF_INET, path + 14, &a) == 1) {
            json_sites(&b, ntohl(a.s_addr));
            respond(s, "200 OK", "application/json", b.p, b.n);
        } else respond(s, "400 Bad Request", "text/plain", "bad ip", 6);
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
    if (ls == INVALID_SOCKET || bind(ls, (struct sockaddr *)&sa, sizeof sa) || listen(ls, 16)) {
        fprintf(stderr, "cannot listen on 127.0.0.1:%d (in use? try --port 8081)\n", port);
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
    printf("selftest OK\n");
    return 0;
}

int main(int argc, char **argv) {
    int port = 8080;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--selftest")) return selftest();
        if (!strcmp(argv[i], "--port") && i + 1 < argc) port = atoi(argv[++i]);
        else { printf("usage: nno-watcher [--port 8080] [--selftest]\n"); return 2; }
    }
    if (port < 1 || port > 65535) { printf("--port must be 1-65535\n"); return 2; }

    WSADATA w;
    if (WSAStartup(MAKEWORD(2, 2), &w)) { fprintf(stderr, "WSAStartup failed\n"); return 1; }
    printf("NNO Watcher - only monitor networks you own or administer, and tell the people on them.\n");
    if (!load_npcap()) printf("Npcap not found: device list only, no traffic. Install it from https://npcap.com\n");
    else if (!start_capture()) printf("No adapter could be captured: device list only. Run as Administrator.\n");

    HANDLE t1 = CreateThread(NULL, 0, scan_thread, NULL, 0, NULL), t2 = CreateThread(NULL, 0, rate_thread, NULL, 0, NULL);
    if (!t1 || !t2) { fprintf(stderr, "cannot start worker threads\n"); return 1; }
    return serve(port);
}
