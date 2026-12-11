// Included by mqtt.cpp. MQTT 5 framing over a bounded nonblocking TCP socket.
struct Packet {
    BYTE* data;
    unsigned size, capacity;
    bool valid;
};
static void release(void* p) { if (p) HeapFree(GetProcessHeap(), 0, p); }
static Packet packet(unsigned capacity) {
    Packet p = {(BYTE*)HeapAlloc(GetProcessHeap(), 0, capacity), 0, capacity, false};
    p.valid = p.data != 0;
    return p;
}
static void bytes(Packet& p, const void* data, unsigned size) {
    if (!p.valid || size > p.capacity - p.size || (size && !data)) {
        p.valid = false;
        return;
    }
    const BYTE* src = (const BYTE*)data;
    for (unsigned i = 0; i < size; ++i) p.data[p.size + i] = src[i];
    p.size += size;
}
static void octet(Packet& p, unsigned v) { BYTE b = (BYTE)v; bytes(p, &b, 1); }
static void word(Packet& p, unsigned v) { octet(p, v >> 8); octet(p, v); }
static void dword(Packet& p, unsigned v) { word(p, v >> 16); word(p, v); }
static void variable(Packet& p, unsigned v) {
    if (v > 268435455) { p.valid = false; return; }
    for (int i = 0; i < 4; ++i) {
        unsigned part = v & 127;
        v >>= 7;
        octet(p, part | (v ? 128 : 0));
        if (!v) return;
    }
}
static void field(Packet& p, const void* data, unsigned size) {
    if (size > 65535) { p.valid = false; return; }
    word(p, size);
    bytes(p, data, size);
}
static bool get_variable(const BYTE* data, unsigned end, unsigned& at, unsigned& value) {
    value = 0;
    for (unsigned i = 0; i < 4 && at < end; ++i) {
        unsigned b = data[at++];
        value |= (b & 127) << (7 * i);
        if (!(b & 128)) return !i || (b & 127) != 0;
    }
    return false;
}
static bool utf8_field(Packet& p, const char* text, bool required, bool topic, bool prefix = true, bool sensitive = false) {
    if (!text || !*text) {
        if (required) return false;
        if (prefix) word(p, 0);
        return p.valid;
    }
    int size = lstrlenA(text);
    if ((prefix && size > 65535) || !p.valid || (unsigned)size > p.capacity - p.size) return false;
    if (topic) {
        for (int i = 0; i < size; ++i)
            if (text[i] == '+' || text[i] == '#') return false;
    }
    WCHAR* wide = (WCHAR*)HeapAlloc(GetProcessHeap(), 0, sizeof(WCHAR) * size);
    if (!wide) return false;
    int w = MultiByteToWideChar(936, MB_ERR_INVALID_CHARS, text, size, wide, size);
    int length = w ? WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, wide, w, 0, 0, 0, 0) : 0;
    bool ok = length > 0 && (!prefix || length <= 65535) && (unsigned)length + (prefix ? 2 : 0) <= p.capacity - p.size;
    if (ok) {
        if (prefix) word(p, length);
        ok = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, wide, w,
            (char*)p.data + p.size, length, 0, 0) == length;
        if (ok) p.size += length;
    }
    if (sensitive) SecureZeroMemory(wide, sizeof(WCHAR) * size);
    release(wide);
    return ok;
}
static int ready(SOCKET s, bool writing, DWORD started, DWORD timeout) {
    DWORD spent = GetTickCount() - started;
    DWORD rest = spent < timeout ? timeout - spent : 0;
    timeval tv = {(long)(rest / 1000), (long)((rest % 1000) * 1000)};
    fd_set set;
    set.fd_count = 1;
    set.fd_array[0] = s;
    return select(0, writing ? 0 : &set, writing ? &set : 0, 0, &tv);
}
static bool transfer(SOCKET s, BYTE* data, unsigned size, bool writing, DWORD start, DWORD timeout) {
    // A packet has a hard size and time limit, including fragmented reads.
    for (unsigned i = 0; size && i < 20; ++i) {
        if (ready(s, writing, start, timeout) <= 0) return false;
        int n = writing ? send(s, (char*)data, size, 0) : recv(s, (char*)data, size, 0);
        if (n <= 0) return false;
        data += n;
        size -= n;
        if (!size) return true;
    }
    return size == 0;
}
#include "mqtt_tls.inc"

static bool transmit(SOCKET s, Tls* tls, BYTE type, Packet& body, DWORD start, DWORD timeout) {
    BYTE header[5];
    Packet h = {header, 0, sizeof(header), true};
    octet(h, type);
    variable(h, body.size);
    return body.valid && h.valid && transport(s, tls, header, h.size, true, start, timeout) &&
        transport(s, tls, body.data, body.size, true, start, timeout);
}
static bool receive(SOCKET s, Tls* tls, BYTE& type, Packet& body, unsigned limit, DWORD start, DWORD timeout) {
    if (!transport(s, tls, &type, 1, false, start, timeout)) return false;
    BYTE length[4];
    unsigned size = 0;
    for (unsigned i = 0; i < 4; ++i) {
        if (!transport(s, tls, length + i, 1, false, start, timeout)) return false;
        if (length[i] & 128) continue;
        unsigned at = 0;
        if (!get_variable(length, i + 1, at, size) || size > limit || i + 2 > limit - size)
            return false;
        body = packet(size ? size : 1);
        body.size = size;
        return body.valid && transport(s, tls, body.data, size, false, start, timeout);
    }
    return false;
}
