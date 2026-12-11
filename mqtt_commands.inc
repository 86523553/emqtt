static const char* text_arg(PMDATA_INF a, int n, int i) {
    return i < n && a[i].m_dtDataType == SDT_TEXT ? a[i].m_pText : 0;
}
static bool bin_arg(PMDATA_INF a, int n, int i, const BYTE*& data, unsigned& size) {
    data = 0; size = 0;
    if (i >= n || a[i].m_dtDataType == _SDT_NULL) return true;
    if (a[i].m_dtDataType != SDT_BIN) return false;
    const DWORD* block = (const DWORD*)a[i].m_pBin;
    if (!block) return true;
    if (block[0] != 1 || block[1] > 134217728) return false;
    data = (const BYTE*)(block + 2); size = block[1];
    return true;
}
static bool uint_arg(PMDATA_INF a, int n, int i, unsigned& value) {
    if (i >= n || a[i].m_dtDataType == _SDT_NULL) { value = 0; return true; }
    INT64 v = a[i].m_int64;
    if (v < 0 || v > 0xffffffffUL) return false;
    value = (unsigned)v;
    return true;
}
static int hex_digit(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}
static int endpoint(const char* text, SOCKADDR_IN& target, bool& secure, BYTE (&pin)[32]) {
    if (!text) return MqttErrArg;
    int length = lstrlenA(text);
    if (length > 94) return MqttErrArg;
    secure = length >= 8 && CompareStringA(LOCALE_INVARIANT, 0, text, 8, "mqtts://", 8) == CSTR_EQUAL;
    if (!secure && (length < 7 || CompareStringA(LOCALE_INVARIANT, 0, text, 7, "mqtt://", 7) != CSTR_EQUAL))
        return MqttErrArg;
    text += secure ? 8 : 7;
    unsigned ip = 0;
    for (unsigned i = 0; i < 4; ++i) {
        unsigned part = 0, digits = 0;
        for (; digits < 3 && *text >= '0' && *text <= '9'; ++digits) part = part * 10 + *text++ - '0';
        if (!digits || part > 255) return MqttErrArg;
        ip = (ip << 8) | part;
        if (i < 3) {
            if (*text != '.') return MqttErrArg;
            ++text;
        }
    }
    unsigned port = secure ? 8883 : 1883;
    if (*text == ':') {
        ++text; port = 0;
        for (unsigned i = 0; i < 5 && *text >= '0' && *text <= '9'; ++i) port = port * 10 + *text++ - '0';
    }
    if (secure) {
        if (*text != '#' || lstrlenA(text + 1) != 64) return MqttErrArg;
        ++text;
        for (unsigned i = 0; i < sizeof(pin); ++i) {
            int high = hex_digit(*text++), low = hex_digit(*text++);
            if (high < 0 || low < 0) return MqttErrArg;
            pin[i] = (BYTE)((high << 4) | low);
        }
    }
    if (*text || !port || port > 65535 || !ip || ip == 0xffffffff) return MqttErrArg;
    target.sin_family = AF_INET; target.sin_port = htons((u_short)port); target.sin_addr.s_addr = htonl(ip);
    return 0;
}
CMD(Connect) {
    CLIENT_OR_RETURN();
    if (c->state != MqttDisconnected) DONE(MqttErrState);
    SOCKADDR_IN address = {};
    bool secure;
    BYTE pin[32] = {};
    int rc = endpoint(text_arg(a, n, 1), address, secure, pin);
    if (rc) DONE(rc);
    const char* id = text_arg(a, n, 2);
    const char* user = text_arg(a, n, 3);
    int timeout = optional_int(a, n, 5, 5000);
    bool has_password = n > 4 && a[4].m_dtDataType != _SDT_NULL;
    if ((!c->clean && (!id || !*id)) || (has_password && a[4].m_dtDataType != SDT_TEXT) || timeout < 100 || timeout > 8000)
        DONE(MqttErrArg);
    Packet identity = packet(196611);
    if (!identity.valid) DONE(MqttErrLimit);
    bool ok = utf8_field(identity, id, false, false) && (!user || utf8_field(identity, user, false, false));
    if (has_password && ok) ok = utf8_field(identity, text_arg(a, n, 4), false, false, true, true);
    if (!ok || !identity.valid) { SecureZeroMemory(identity.data, identity.size); release(identity.data); DONE(MqttErrArg); }
    if (c->identity.data) SecureZeroMemory(c->identity.data, c->identity.size);
    release(c->identity.data);
    c->identity = identity;
    c->credential_flags = (user ? 0x80 : 0) | (has_password ? 0x40 : 0);
    c->address = address; c->timeout = timeout;
    c->secure = secure;
    Packet saved_pin = {c->pin, 0, sizeof(c->pin), true};
    bytes(saved_pin, pin, sizeof(pin));
    int request = request_id(*c);
    if (!begin(*c, MqttConnecting, request)) close_socket(*c, MqttErrNetwork, true);
    DONE(request);
}
CMD(ReconnectNow) {
    CLIENT_OR_RETURN();
    if ((c->state != MqttDisconnected && c->state != MqttReconnecting) || c->socket != INVALID_SOCKET || !c->identity.valid)
        DONE(MqttErrState);
    int request = request_id(*c);
    if (!begin(*c, MqttReconnecting, request)) close_socket(*c, MqttErrNetwork, true);
    DONE(request);
}
CMD(Disconnect) {
    CLIENT_OR_RETURN();
    if (c->state == MqttDisconnected) DONE(MqttErrState);
    int id = request_id(*c);
    bool ok = c->state != MqttConnected || simple(*c, 0xe0, 0);
    close_socket(*c, MqttErrNetwork, false);
    event(*c, MqttEventDisconnect, id, ok ? 0 : MqttErrNetwork);
    DONE(id);
}
CMD(Will) {
    CLIENT_OR_RETURN();
    if (c->state != MqttDisconnected) DONE(MqttErrState);
    int qos = optional_int(a, n, 3, 0);
    unsigned delay;
    if (qos < 0 || qos > 2 || !uint_arg(a, n, 5, delay) || n < 3 || a[2].m_dtDataType != SDT_TEXT) DONE(MqttErrArg);
    const char* payload = text_arg(a, n, 2);
    unsigned size = payload ? lstrlenA(payload) : 0;
    if (size > 65535) DONE(MqttErrArg);
    Packet will = packet(65545 + (size * 3 < 65535 ? size * 3 : 65535));
    if (!will.valid) DONE(MqttErrLimit);
    variable(will, delay ? 5 : 0);
    if (delay) { octet(will, 0x18); dword(will, delay); }
    bool ok = utf8_field(will, text_arg(a, n, 1), true, true);
    if (ok) ok = utf8_field(will, payload, false, false);
    if (!ok || !will.valid) { release(will.data); DONE(MqttErrArg); }
    release(c->will.data);
    c->will = will;
    c->will_flags = 4 | (qos << 3) | (optional_int(a, n, 4, 0) ? 32 : 0);
    DONE(0);
}
CMD(ClearWill) {
    CLIENT_OR_RETURN();
    if (c->state != MqttDisconnected) DONE(MqttErrState);
    release(c->will.data);
    c->will.data = 0; c->will.size = 0; c->will_flags = 0;
    DONE(0);
}
static bool valid_filter(const char* text) {
    if (!text || !*text) return false;
    int len = lstrlenA(text);
    if (len > 65535) return false;
    for (int i = 0; i < len; ++i) {
        char ch = text[i];
        if ((ch == '+' || ch == '#') && i && text[i - 1] != '/') return false;
        if (ch == '#' && i + 1 != len) return false;
        if (ch == '+' && i + 1 != len && text[i + 1] != '/') return false;
    }
    return true;
}
static Pending* pending(Client& c, unsigned kind, unsigned phase) {
    Pending* free = 0;
    unsigned count = 0;
    for (unsigned i = 0; i < 20; ++i) {
        Pending& p = c.pending[i];
        if (!p.id && !free) free = &p;
        if (p.id && p.kind == MqttEventPublish) ++count;
    }
    if (!free || (kind == MqttEventPublish && count >= c.broker_receive)) return 0;
    for (unsigned attempts = 0; attempts < 20; ++attempts) {
        c.packet_id = c.packet_id == 65535 ? 1 : c.packet_id + 1;
        bool used = false;
        for (unsigned i = 0; i < 20; ++i) if (c.pending[i].id == c.packet_id) used = true;
        if (!used) {
            free->id = c.packet_id; free->kind = kind; free->phase = phase;
            free->request = request_id(c);
            return free;
        }
    }
    return 0;
}
static int submit(Client& c, BYTE flags, Packet& p, Pending* op, int kind) {
    unsigned length = p.size;
    unsigned header = 2 + (length >= 128) + (length >= 16384) + (length >= 2097152);
    if (length + header > c.broker_max) { if (op) op->id = 0; return MqttErrLimit; }
    int id = op ? op->request : request_id(c);
    if (!send_packet(c, flags, p, 200)) {
        if (!op) event(c, kind, id, MqttErrNetwork);
        close_socket(c, MqttErrNetwork, true);
    } else if (!op) event(c, kind, id, 0);
    return id;
}
static int subscription(Client& c, int n, PMDATA_INF a, bool add) {
    if (c.state != MqttConnected) return MqttErrState;
    const char* filter = text_arg(a, n, 1);
    int qos = add ? optional_int(a, n, 2, 0) : 0;
    int retain = add ? optional_int(a, n, 5, 0) : 0;
    int sid = add ? optional_int(a, n, 6, 0) : 0;
    if (!valid_filter(filter) || qos < 0 || qos > 2 || retain < 0 || retain > 2 || sid < 0 || sid > 268435455)
        return MqttErrArg;
    Packet p = packet(65546);
    if (!p.valid) return MqttErrLimit;
    word(p, 0);
    unsigned property_size = 2 + (sid >= 128) + (sid >= 16384) + (sid >= 2097152);
    variable(p, sid ? property_size : 0);
    if (sid) { octet(p, 0x0b); variable(p, sid); }
    bool ok = utf8_field(p, filter, true, false);
    if (add) octet(p, qos | (optional_int(a, n, 3, 0) ? 4 : 0) |
        (optional_int(a, n, 4, 0) ? 8 : 0) | (retain << 4));
    int kind = add ? MqttEventSubscribe : MqttEventUnsubscribe;
    int result = MqttErrArg;
    if (ok && p.valid) {
        Pending* op = pending(c, kind, add ? 0x90 : 0xb0);
        result = MqttErrLimit;
        if (op) { p.data[0] = (BYTE)(op->id >> 8); p.data[1] = (BYTE)op->id; result = submit(c, add ? 0x82 : 0xa2, p, op, kind); }
    }
    release(p.data);
    return result;
}
CMD(Subscribe) { CLIENT_OR_RETURN(); DONE(subscription(*c, n, a, true)); }
CMD(Unsubscribe) { CLIENT_OR_RETURN(); DONE(subscription(*c, n, a, false)); }
static void publish(PMDATA_INF r, int n, PMDATA_INF a, bool binary) {
    CLIENT_OR_RETURN();
    if (c->state != MqttConnected) DONE(MqttErrState);
    int qos = optional_int(a, n, 3, 0);
    bool retain = optional_int(a, n, 4, 0) != 0;
    const BYTE* payload = 0; unsigned size = 0, expiry;
    const char* body = 0;
    if (qos < 0 || (unsigned)qos > c->broker_qos || (retain && !c->broker_retain) ||
        !uint_arg(a, n, 5, expiry)) DONE(MqttErrArg);
    if (binary) {
        if (!bin_arg(a, n, 2, payload, size)) DONE(MqttErrArg);
    } else {
        if (n < 3 || a[2].m_dtDataType != SDT_TEXT) DONE(MqttErrArg);
        body = text_arg(a, n, 2);
        size = body ? lstrlenA(body) : 0;
    }
    if (size > (unsigned)c->max_packet) DONE(MqttErrLimit);
    bool has_expiry = n > 5 && a[5].m_dtDataType != _SDT_NULL;
    unsigned space = binary ? size : size * 3;
    if (space > (unsigned)c->max_packet) space = (unsigned)c->max_packet;
    Packet p = packet(65546 + space);
    if (!p.valid) DONE(MqttErrLimit);
    bool ok = utf8_field(p, text_arg(a, n, 1), true, true);
    unsigned id_at = p.size;
    if (qos) word(p, 0);
    variable(p, has_expiry ? 5 : 0);
    if (has_expiry) { octet(p, 2); dword(p, expiry); }
    if (binary) bytes(p, payload, size);
    else if (ok) ok = utf8_field(p, body, false, false, false);
    int result = MqttErrArg;
    if (ok && p.valid) {
        Pending* op = qos ? pending(*c, MqttEventPublish, qos == 1 ? 0x40 : 0x50) : 0;
        result = qos && !op ? MqttErrLimit : 0;
        if (op) { p.data[id_at] = (BYTE)(op->id >> 8); p.data[id_at + 1] = (BYTE)op->id; }
        if (!result) result = submit(*c, (BYTE)(0x30 | (qos << 1) | (retain ? 1 : 0)), p, op, MqttEventPublish);
    }
    release(p.data);
    DONE(result);
}
CMD(Publish) { publish(r, n, a, false); }
CMD(PublishBytes) { publish(r, n, a, true); }
static void batch(PMDATA_INF r, int n, PMDATA_INF a, bool events) {
    if (!enter()) { empty_batch(r); return; }
    Client* c = n > 0 ? find_client(a[0].m_int) : 0;
    bool acquired = c && lock(*c);
    leave();
    if (!acquired) { empty_batch(r); return; }
    Queue& q = events ? c->events : c->messages;
    int limit = optional_int(a, n, 1, 32);
    if (!notify_sys || !q.count || limit < 1 || limit > 1024) { unlock(*c); empty_batch(r); return; }
    unsigned count = q.count < (unsigned)limit ? q.count : (unsigned)limit;
    DWORD* array = (DWORD*)notify_sys(NRS_MALLOC, (count + 2) * sizeof(DWORD), 0);
    if (!array) { unlock(*c); empty_batch(r); return; }
    array[0] = 1; array[1] = 0;
    for (unsigned i = 0; i < count; ++i) {
        Record* row = q.first;
        DWORD* value = (DWORD*)notify_sys(NRS_MALLOC, row->size + 8, 0);
        if (!value) break;
        value[0] = 1; value[1] = row->size;
        Packet result = {(BYTE*)(value + 2), 0, row->size, true};
        bytes(result, row->data, row->size);
        array[2 + array[1]++] = (DWORD)value;
        q.first = row->next; --q.count; q.size -= row->size;
        release(row);
    }
    if (!q.first) q.last = 0;
    unlock(*c);
    r->m_int64 = 0; r->m_pAryData = array; r->m_dtDataType = SDT_BIN;
}
CMD(Messages) { batch(r, n, a, false); }
CMD(Events) { batch(r, n, a, true); }
