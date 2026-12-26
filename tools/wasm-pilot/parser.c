// SPDX-License-Identifier: BSD-3-Clause
// Freestanding wasm32. One LF per framed input line, one LF per output
// line. Go owns physical limits, CRLF handling, receipts and staging.
typedef unsigned char byte;
static byte in[65536], out[131072];
static unsigned used;
byte *input(void) { return in; }
byte *output(void) { return out; }

static int eq(const byte *s, unsigned n, const char *lit) {
    unsigned i = 0;
    while (i < n && lit[i] && s[i] == lit[i]) i++;
    return i == n && !lit[i];
}

static int reserved(const byte *s, unsigned n) {
    static const char *const names[] = {
        "localhost", "localhost.localdomain", "local", "broadcasthost",
        "ip6-localhost", "ip6-loopback", "ip6-localnet", "ip6-mcastprefix",
        "ip6-allnodes", "ip6-allrouters", "ip6-allhosts"
    };
    for (unsigned i = 0; i < sizeof names / sizeof *names; i++)
        if (eq(s, n, names[i])) return 1;
    return 0;
}

static int name(byte *s, unsigned n, int hosts, unsigned start) {
    if (s[n-1] == '.') n--;
    if (!n || n > 253) return 0;
    for (unsigned i = 0; i < n; i++)
        if (s[i] >= 'A' && s[i] <= 'Z') s[i] += 'a' - 'A';
    if (hosts && reserved(s, n)) return 1;
    unsigned labels = 0, width = 0, value = 0;
    int ipv4 = 1;
    for (unsigned i = 0; i <= n; i++) {
        byte c = i == n ? '.' : s[i];
        if (c == '.') {
            if (!width || s[i-1] == '-') return 0;
            if (width > 3 || value > 255) ipv4 = 0;
            labels++;
            width = value = 0;
        } else {
            if (c >= '0' && c <= '9') {
                if (width && !value) ipv4 = 0;
                value = value * 10 + c - '0';
            } else {
                if (!(c >= 'a' && c <= 'z') && !(width && c == '-')) return 0;
                ipv4 = 0;
            }
            if (++width > 63) return 0;
        }
    }
    if (labels < 2 || (labels == 4 && ipv4) || used + n + 3 > sizeof out) return 0;
    if (used != start) out[used++] = ' ';
    for (unsigned i = 0; i < n; i++) out[used++] = s[i];
    out[used++] = '.';
    return 1;
}

static int space(byte c) { return c == ' ' || c == '\t'; }

static int line(byte *s, unsigned n, int hosts) {
    unsigned end = n, start = used;
    int divider = 1;
    for (unsigned i = 0; i < n; i++) {
        if (s[i] == '\r') return 0;
        if (s[i] == '#' && end == n) end = i;
        if (s[i] != '#' && !space(s[i])) divider = 0;
        if (i < end && !space(s[i]) && (s[i] < 32 || s[i] > 126)) return 0;
    }
    if (divider) return 1;
    for (unsigned i = end+1; i < n; i++) {
        byte c = s[i];
        if (c == '#') return 0;
        if (c != '@' && c != '?' && c != '$' && c != '%') break;
    }
    unsigned fields = 0;
    for (unsigned i = 0; i < end;) {
        if (space(s[i])) { i++; continue; }
        unsigned pos = i;
        while (i < end && !space(s[i])) i++;
        unsigned len = i-pos;
        fields++;
        if (hosts && fields == 1) {
            if (!eq(s+pos,len,"0.0.0.0") && !eq(s+pos,len,"127.0.0.1") &&
                !eq(s+pos,len,"::") && !eq(s+pos,len,"::1")) return 0;
        } else if ((!hosts && fields > 1) || !name(s+pos,len,hosts,start)) return 0;
    }
    return !hosts || fields != 1;
}

int parse(unsigned size, unsigned hosts) {
    if (size > sizeof in || hosts > 1) return -1;
    used = 0;
    for (unsigned pos = 0; pos < size;) {
        unsigned end = pos;
        while (end < size && in[end] != '\n') end++;
        if (end == size || end-pos > 1024 || !line(in+pos,end-pos,hosts) ||
            used == sizeof out) return -1;
        out[used++] = '\n';
        pos = end+1;
    }
    return (int)used;
}
