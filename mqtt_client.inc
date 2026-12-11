// Called with the individual client lock held. No EPL allocations on timer threads.
struct Record {
    Record* next;
    unsigned size;
    BYTE data[1];
};
struct Queue { Record* first; Record* last; unsigned count, size; };
struct Pending { unsigned id, kind, request, phase; };
struct Client {
    volatile LONG lock;
    unsigned handle, expiry;
    int clean, keepalive, retry_min, retry_max;
    int queue_items, queue_bytes, max_packet;
    SOCKET socket;
    Tls* tls;
    bool secure;
    BYTE pin[32];
    HANDLE timer;
    int state, dropped;
    unsigned sequence, packet_id, broker_max, broker_qos, broker_receive;
    bool broker_retain, ping, connecting;
    DWORD sent, started, timeout, retry_at, retry_delay;
    unsigned connect_request;
    SOCKADDR_IN address;
    Packet identity, will;
    unsigned will_flags, credential_flags;
    Queue messages, events;
    Pending pending[20];
    unsigned received_qos2[20];
};
static void clear_queue(Queue& q) {
    for (Record* r = q.first; r;) {
        Record* next = r->next;
        release(r);
        r = next;
    }
    q.first = q.last = 0;
    q.count = q.size = 0;
}
static bool push(Queue& q, const void* prefix, unsigned head, const BYTE* body, unsigned size,
                 unsigned max_count, unsigned max_bytes) {
    if (q.count >= max_count || q.size > max_bytes || head + size > max_bytes - q.size) return false;
    Record* r = (Record*)HeapAlloc(GetProcessHeap(), 0, sizeof(Record) + head + size);
    if (!r) return false;
    r->next = 0;
    r->size = head + size;
    Packet out = {r->data, 0, r->size, true};
    bytes(out, prefix, head);
    bytes(out, body, size);
    if (q.last) q.last->next = r;
    else q.first = r;
    q.last = r;
    ++q.count;
    q.size += r->size;
    return true;
}
static void event(Client& c, int kind, int request, int reason) {
    int row[] = {kind, request, reason};
    if (!push(c.events, row, sizeof(row), 0, 0, c.queue_items, c.queue_bytes)) {
        if (c.dropped < INT_MAX) ++c.dropped;
    }
}
static bool lock(Client& c) { return InterlockedCompareExchange(&c.lock, 1, 0) == 0; }
static void unlock(Client& c) { InterlockedExchange(&c.lock, 0); }
static int request_id(Client& c) {
    c.sequence = c.sequence == INT_MAX ? 1 : c.sequence + 1;
    return c.sequence;
}
static void close_socket(Client& c, int reason, bool retry) {
    const int previous = c.state;
    if (c.socket != INVALID_SOCKET) closesocket(c.socket);
    c.socket = INVALID_SOCKET;
    tls_close(c.tls);
    c.tls = 0;
    c.ping = c.connecting = false;
    for (unsigned i = 0; i < 20; ++i) {
        Pending& p = c.pending[i];
        if (p.id) event(c, p.kind, p.request, reason);
        p.id = 0;
    }
    if (previous == MqttConnecting || (previous == MqttReconnecting && c.connect_request))
        event(c, MqttEventConnect, c.connect_request, reason);
    else if (previous == MqttConnected && retry) event(c, MqttEventDisconnect, 0, reason);
    c.connect_request = 0;
    if (retry && c.retry_min && c.identity.valid) {
        c.state = MqttReconnecting;
        c.retry_delay = c.retry_delay ? c.retry_delay * 2 : c.retry_min;
        if (c.retry_delay > (unsigned)c.retry_max) c.retry_delay = c.retry_max;
        c.retry_at = GetTickCount() + c.retry_delay;
    } else {
        c.state = MqttDisconnected;
        c.retry_delay = 0;
    }
}
static bool send_packet(Client& c, BYTE type, Packet& data, unsigned timeout) {
    unsigned length = data.size;
    unsigned header = 2 + (length >= 128) + (length >= 16384) + (length >= 2097152);
    if (!data.valid || length + header > c.broker_max) return false;
    bool ok = transmit(c.socket, c.tls, type, data, GetTickCount(), timeout);
    if (ok) c.sent = GetTickCount();
    return ok;
}
static bool simple(Client& c, BYTE type, unsigned id) {
    BYTE storage[2];
    Packet p = {storage, 0, sizeof(storage), true};
    if (id) word(p, id);
    return send_packet(c, type, p, 200);
}
static bool send_connect(Client& c) {
    if (c.secure) {
        c.tls = (Tls*)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(Tls));
        if (!c.tls || !tls_handshake(*c.tls, c.socket, c.pin, c.started, c.timeout & 0xffff)) return false;
    }
    Packet p = packet(c.identity.size + c.will.size + 32);
    field(p, "MQTT", 4);
    octet(p, 5);
    octet(p, c.clean * 2 | c.will_flags | c.credential_flags);
    word(p, c.keepalive);
    variable(p, 13);
    octet(p, 0x11); dword(p, c.expiry);
    octet(p, 0x21); word(p, 20);
    octet(p, 0x27); dword(p, c.max_packet);
    unsigned at = 2 + ((unsigned)c.identity.data[0] << 8) + c.identity.data[1];
    bytes(p, c.identity.data, at);
    bytes(p, c.will.data, c.will.size);
    bytes(p, c.identity.data + at, c.identity.size - at);
    bool ok = send_packet(c, 0x10, p, 200);
    if (p.data) SecureZeroMemory(p.data, p.size);
    release(p.data);
    return ok;
}
static bool begin(Client& c, int state, int request) {
    c.state = state;
    c.connect_request = request;
    c.started = GetTickCount();
    c.broker_max = 268435460;
    c.broker_qos = 2;
    c.broker_receive = 65535;
    c.broker_retain = true;
    c.socket = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (c.socket == INVALID_SOCKET) return false;
    u_long mode = 1;
    if (ioctlsocket(c.socket, FIONBIO, &mode)) return false;
    int result = connect(c.socket, (const SOCKADDR*)&c.address, sizeof(c.address));
    if (result == 0) {
        c.connecting = true;
        return true;
    }
    c.connecting = WSAGetLastError() == WSAEWOULDBLOCK;
    return c.connecting;
}
static bool skip_properties(const Packet& p, unsigned& at, unsigned& end) {
    unsigned length;
    if (!get_variable(p.data, p.size, at, length) || length > p.size - at) return false;
    end = at + length;
    return true;
}
static bool skip_field(const Packet& p, unsigned end, unsigned& at) {
    if (end - at < 2) return false;
    unsigned size = ((unsigned)p.data[at] << 8) | p.data[at + 1];
    at += 2;
    if (size > end - at) return false;
    at += size;
    return true;
}
static bool connack(Client& c, const Packet& p) {
    if (p.size < 3 || p.data[0] > 1 || (p.data[0] && (c.clean || p.data[1]))) return false;
    unsigned at = 2, end;
    if (!skip_properties(p, at, end) || end != p.size) return false;
    unsigned keep = c.keepalive;
    for (unsigned i = 0; at < end && i < 20; ++i) {
        unsigned prop = p.data[at++];
        switch (prop) {
        case 0x24: case 0x25: case 0x28: case 0x29: case 0x2a:
            if (at == end || p.data[at] > 1) return false;
            if (prop == 0x24) c.broker_qos = p.data[at];
            if (prop == 0x25) c.broker_retain = p.data[at] != 0;
            ++at;
            break;
        case 0x13: case 0x21: case 0x22: {
            if (end - at < 2) return false;
            unsigned n = ((unsigned)p.data[at] << 8) | p.data[at + 1];
            if (prop == 0x13) keep = n;
            if (prop == 0x21) { if (!n) return false; c.broker_receive = n; }
            at += 2;
            break;
        }
        case 0x11: case 0x27: {
            if (end - at < 4) return false;
            unsigned n = ((unsigned)p.data[at] << 24) | ((unsigned)p.data[at + 1] << 16) |
                        ((unsigned)p.data[at + 2] << 8) | p.data[at + 3];
            if (prop == 0x27) { if (!n) return false; c.broker_max = n; }
            at += 4;
            break;
        }
        case 0x12: case 0x1a: case 0x1c: case 0x1f:
            if (!skip_field(p, end, at)) return false;
            break;
        case 0x26:
            if (!skip_field(p, end, at) || !skip_field(p, end, at)) return false;
            break;
        default: return false;
        }
    }
    if (at != end) return false;
    if (p.data[1]) { close_socket(c, p.data[1], false); return true; }
    if (!p.data[0]) for (unsigned i = 0; i < 20; ++i) c.received_qos2[i] = 0;
    c.timeout = (c.timeout & 0xffff) | (keep << 16);
    c.state = MqttConnected;
    c.retry_delay = 0;
    event(c, MqttEventConnect, c.connect_request, 0);
    c.connect_request = 0;
    return true;
}
static bool incoming_publish(Client& c, BYTE type, const Packet& p) {
    unsigned at = 0;
    if (!skip_field(p, p.size, at) || at <= 2) return false;
    unsigned topic_size = at - 2, qos = (type >> 1) & 3, id = 0;
    if (qos == 3 || (!qos && (type & 8))) return false;
    if (qos) {
        if (p.size - at < 2) return false;
        id = ((unsigned)p.data[at] << 8) | p.data[at + 1];
        at += 2;
        if (!id) return false;
    }
    unsigned end;
    if (!skip_properties(p, at, end)) return false;
    int index = -1;
    if (qos == 2) {
        for (int i = 0; i < 20; ++i) {
            if (c.received_qos2[i] == id) return simple(c, 0x50, id);
            if (!c.received_qos2[i] && index < 0) index = i;
        }
        if (index < 0) return false;
    }
    unsigned size = topic_size + p.size - end;
    Packet message = packet(size);
    bytes(message, p.data + 2, topic_size);
    bytes(message, p.data + end, p.size - end);
    unsigned row[] = {topic_size, p.size - end, qos, (unsigned)type & 9};
    bool saved = message.valid && push(c.messages, row, sizeof(row), message.data, message.size, c.queue_items, c.queue_bytes);
    release(message.data);
    if (!saved && c.dropped < INT_MAX) ++c.dropped;
    if (qos == 2) c.received_qos2[index] = id;
    return !qos || simple(c, qos == 1 ? 0x40 : 0x50, id);
}
static bool dispatch(Client& c, BYTE type, const Packet& p) {
    if (c.state != MqttConnected) return type == 0x20 && connack(c, p);
    if (type == 0xd0 && !p.size) { c.ping = false; return true; }
    if ((type & 0xf0) == 0x30) return incoming_publish(c, type, p);
    if (type == 0xe0) { close_socket(c, p.size ? p.data[0] : 0, true); return true; }
    if (p.size < 2) return false;
    unsigned id = ((unsigned)p.data[0] << 8) | p.data[1];
    if (!id) return false;
    if (type == 0x62) {
        for (unsigned i = 0; i < 20; ++i) if (c.received_qos2[i] == id) c.received_qos2[i] = 0;
        return simple(c, 0x70, id);
    }
    for (unsigned i = 0; i < 20; ++i) {
        Pending& op = c.pending[i];
        if (op.id != id || op.phase != type) continue;
        unsigned reason = p.size > 2 ? p.data[2] : 0;
        if (type == 0x90 || type == 0xb0) {
            unsigned at = 2, end;
            if (!skip_properties(p, at, end) || end + 1 != p.size) return false;
            reason = p.data[end];
        }
        if (type == 0x50 && reason < 128) {
            op.phase = 0x70;
            return simple(c, 0x62, id);
        }
        event(c, op.kind, op.request, reason);
        op.id = 0;
        return true;
    }
    return false;
}
static void service(Client& c) {
    DWORD now = GetTickCount();
    if (c.socket == INVALID_SOCKET) {
        if (c.state == MqttReconnecting && (LONG)(now - c.retry_at) >= 0 && !begin(c, MqttReconnecting, 0))
            close_socket(c, MqttErrNetwork, true);
        return;
    }
    if (c.state != MqttConnected && now - c.started >= (c.timeout & 0xffff)) {
        close_socket(c, MqttErrTimeout, true);
        return;
    }
    if (c.connecting) {
        fd_set write, error;
        write.fd_count = error.fd_count = 1;
        write.fd_array[0] = error.fd_array[0] = c.socket;
        timeval tv = {0, 0};
        int selected = select(0, 0, &write, &error, &tv);
        if (selected < 0 || error.fd_count) close_socket(c, MqttErrNetwork, true);
        else if (write.fd_count) {
            c.connecting = false;
            if (!send_connect(c)) close_socket(c, MqttErrNetwork, true);
        }
        return;
    }
    for (unsigned i = 0; i < 4 && c.socket != INVALID_SOCKET; ++i) {
        if (!(c.tls && (c.tls->plain_at < c.tls->plain_size || c.tls->encrypted)) &&
            ready(c.socket, false, now, 0) <= 0) break;
        BYTE type;
        Packet p = {0, 0, 0, false};
        bool ok = receive(c.socket, c.tls, type, p, c.max_packet, GetTickCount(), 300) && dispatch(c, type, p);
        release(p.data);
        if (!ok) close_socket(c, MqttErrNetwork, true);
    }
    DWORD keep = (c.timeout >> 16) * 1000;
    if (c.state == MqttConnected && keep && GetTickCount() - c.sent >= keep) {
        if (c.ping || !simple(c, 0xc0, 0)) close_socket(c, MqttErrTimeout, true);
        else c.ping = true;
    }
}
static VOID CALLBACK on_timer(void* ptr, BOOLEAN) {
    Client& c = *(Client*)ptr;
    if (!lock(c)) return;
    if (c.handle) service(c);
    unlock(c);
}
