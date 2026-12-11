#include <windows.h>
#include <oleauto.h>
#include "lib2.h"

static PFN_EXECUTE_CMD* commands;
static HANDLE timer;
static const char* address = "mqtt://127.0.0.1:18883";
static char tls_address[96];
static char password[49];
static const char* chinese = "\xc4\xe3\xba\xc3";
static const char* topic = "emqtt/regression/binary";
static const char* will_topic = "emqtt/regression/will";
static void note(const char* text) {
    DWORD written;
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), text, lstrlenA(text), &written, 0);
}
static INT WINAPI host(INT msg, DWORD value, DWORD) {
    if (msg == NRS_MALLOC) return (INT)HeapAlloc(GetProcessHeap(), 0, value);
    return 0;
}
static MDATA_INF arg(int v, DATA_TYPE type = SDT_INT) {
    MDATA_INF a; a.m_int64 = v; a.m_dtDataType = type; return a;
}
static MDATA_INF text(const char* s) {
    MDATA_INF a = arg(0, SDT_TEXT); a.m_pText = (char*)s; return a;
}
static void tick() {
    LARGE_INTEGER due; due.QuadPart = -200000;
    if (SetWaitableTimer(timer, &due, 0, 0, 0, FALSE)) WaitForSingleObject(timer, 25);
}
static int call(int cmd, int n = 0, MDATA_INF* a = 0) {
    MDATA_INF r;
    for (int i = 0; i < 20; ++i) {
        commands[cmd](&r, n, a);
        if (r.m_int != -5) break;
        tick();
    }
    return r.m_int;
}
static int connect_client(int h, const char* url = address, const char* id = 0) {
    if (url == tls_address) {
        MDATA_INF a[] = {arg(h), text(url), text(id), text("emqtt-test"), text(password)};
        return call(9, 5, a);
    }
    MDATA_INF a[] = {arg(h), text(url), text(id)};
    return call(9, 3, a);
}
static bool event(int h, int kind, int request, int reason) {
    MDATA_INF a = arg(h), r;
    for (int attempt = 0; attempt < 20; ++attempt) {
        commands[15](&r, 1, &a);
        DWORD* array = (DWORD*)r.m_pAryData;
        bool match = false;
        if (array) {
            for (unsigned i = 0; i < array[1]; ++i) {
                int* p = (int*)array[2 + i];
                if (p && p[0] == 1 && p[1] == 12 && p[2] == kind && p[3] == request && p[4] == reason) match = true;
                if (p) HeapFree(GetProcessHeap(), 0, p);
            }
            HeapFree(GetProcessHeap(), 0, array);
        }
        if (match) return true;
        tick();
    }
    return false;
}
static bool message(int h, const char* name, int qos, bool utf8 = false) {
    MDATA_INF a = arg(h), r;
    for (int attempt = 0; attempt < 20; ++attempt) {
        commands[14](&r, 1, &a);
        DWORD* array = (DWORD*)r.m_pAryData;
        bool found = false;
        if (array) {
            for (unsigned i = 0; i < array[1]; ++i) {
                DWORD* p = (DWORD*)array[2 + i];
                if (p && p[0] == 1 && p[1] >= 19 && p[2] == (DWORD)lstrlenA(name) && p[4] == (DWORD)qos && p[1] == p[2]+p[3]+16) {
                    const BYTE* data = (const BYTE*)(p + 6);
                    unsigned k = 0;
                    for (; k < p[2] && data[k] == (BYTE)name[k]; ++k) {}
                    const char* expected = utf8 ? "\xe4\xbd\xa0\xe5\xa5\xbd" : "\x00\xff\x00";
                    unsigned length = utf8 ? 6 : 3;
                    bool match = k == p[2] && p[3] == length;
                    for (unsigned j = 0; match && j < length; ++j) match = data[k+j] == (BYTE)expected[j];
                    found |= match;
                }
                if (p) HeapFree(GetProcessHeap(), 0, p);
            }
            HeapFree(GetProcessHeap(), 0, array);
        }
        if (found) return true;
        tick();
    }
    return false;
}
static int send_data(int command, int handle, const char* name, int qos, bool retain = false) {
    DWORD payload[] = {1, 3, 0x0000ff00};
    MDATA_INF body = arg(0, SDT_BIN);
    body.m_pBin = (BYTE*)payload;
    MDATA_INF a[] = {arg(handle), text(name), body, arg(qos), arg(retain, SDT_BOOL)};
    return call(command, 5, a);
}
#define VERIFY(test, label) if (!(test)) { note("FAIL " label "\n"); return __LINE__; } else note("PASS " label "\n")
static int stress() {
    int handles[4][16];
    for (int group = 0; group < 4; ++group) {
        for (int i = 0; i < 16; ++i) {
            int h = call(2);
            if (h <= 0 || connect_client(h) <= 0) return 151;
            handles[group][i] = h;
        }
    }
    VERIFY(call(2) == -3, "65th client rejected at the capacity limit");
    for (int group = 0; group < 4; ++group) {
        for (int i = 0; i < 16; ++i) {
            int h = handles[group][i];
            if (!event(h, 1, 1, 0) || send_data(20, h, topic, 1) != 2) return 152;
        }
    }
    for (int group = 0; group < 4; ++group) {
        for (int i = 0; i < 16; ++i) {
            int h = handles[group][i];
            if (!event(h, 5, 2, 16)) return 153;
        }
    }
    note("PASS 64 simultaneous MQTT connections, 64 QoS1 acknowledgments\n");
    for (int group = 0; group < 4; ++group) {
        for (int i = 0; i < 16; ++i) {
            MDATA_INF h = arg(handles[group][i]);
            if (call(3, 1, &h) != 0) return 154;
        }
    }
    return 0;
}
static int test() {
    const int a = call(2), b = call(2);
    VERIFY(a > 0 && b > 0, "create two clients");
    MDATA_INF session[] = {arg(a), arg(1, SDT_BOOL), arg(30, SDT_INT64), arg(2)};
    VERIFY(call(5, 4, session) == 0, "session expiry and keepalive");
    MDATA_INF ha = arg(a), hb = arg(b);
    VERIFY(call(6, 1, &ha) == 0 && call(7, 1, &hb) == 0, "reconnect and queue config");
    VERIFY(connect_client(a, "invalid") == -1 && connect_client(a, "mqtts://127.0.0.1") == -1, "invalid endpoint or missing TLS pin");
    MDATA_INF will[] = {arg(a), text(will_topic), text(chinese), arg(1)};
    VERIFY(call(8, 4, will) == 0 && call(19, 1, &ha) == 0 && call(8, 4, will) == 0, "text will set and clear");
    const int x = connect_client(a), y = connect_client(b);
    VERIFY(x > 0 && y > 0 && event(a, 1, x, 0) && event(b, 1, y, 0), "MQTT 5 CONNACK on both clients");
    VERIFY(call(4, 1, &ha) == 2 && call(4, 1, &hb) == 2, "connected states");
    MDATA_INF sub[] = {arg(b), text(topic), arg(2)};
    int id = call(11, 3, sub);
    VERIFY(id > 0 && event(b, 3, id, 2), "subscribe QoS2 and SUBACK");
    for (int qos = 0; qos < 3; ++qos) {
        id = send_data(20, a, topic, qos, qos == 1);
        VERIFY(id > 0 && event(a, 5, id, 0) && message(b, topic, qos), "QoS publish confirmation and 00 FF 00 payload");
    }
    id = call(12, 2, sub);
    VERIFY(id > 0 && event(b, 4, id, 0), "unsubscribe and UNSUBACK");
    id = call(11, 3, sub);
    VERIFY(id > 0 && event(b, 3, id, 2) && message(b, topic, 1), "broker retained message");
    MDATA_INF msg[] = {arg(a), text(topic), text(chinese), arg(1)};
    id = call(13, 4, msg);
    VERIFY(id > 0 && event(a, 5, id, 0) && message(b, topic, 1, true), "EPL GBK text published as exact UTF-8");
    sub[1] = text(will_topic);
    id = call(11, 3, sub);
    VERIFY(id > 0 && event(b, 3, id, 2), "subscribe to will");
    VERIFY(call(3, 1, &ha) == 0 && message(b, will_topic, 1, true), "broker sends exact UTF-8 text will");
    VERIFY(call(4, 1, &ha) == -2 && call(16, 1, &hb) == 0 && call(17, 1, &hb) == 0, "stale handle and drained queue");
    id = call(10, 1, &hb);
    VERIFY(id > 0 && event(b, 2, id, 0), "normal disconnect event");
    id = call(18, 1, &hb);
    VERIFY(id > 0 && event(b, 1, id, 0), "manual reconnect");
    VERIFY(call(3, 1, &hb) == 0, "destroy second client");
    return stress();
}
extern "C" void __cdecl check_entry() {
    DWORD size = GetEnvironmentVariableA("EMQTT_TLS_ADDRESS", tls_address, sizeof(tls_address));
    if (size) {
        DWORD length = GetEnvironmentVariableA("EMQTT_TLS_PASSWORD", password, sizeof(password));
        if (size >= sizeof(tls_address) || length != 48) ExitProcess(5);
        address = tls_address;
    }
    HMODULE module = LoadLibraryA(".\\emqtt.fne");
    if (!module) ExitProcess(2);
    PFN_GET_LIB_INFO api = (PFN_GET_LIB_INFO)GetProcAddress(module, "GetNewInf");
    if (!api) ExitProcess(3);
    PLIB_INFO lib = api();
    timer = CreateWaitableTimerA(0, FALSE, 0);
    if (!timer) ExitProcess(4);
    commands = lib->m_pCmdsFunc;
    lib->m_pfnNotify(NL_SYS_NOTIFY_FUNCTION, (DWORD)host, 0);
    int result = test();
    lib->m_pfnNotify(NL_FREE_LIB_DATA, 0, 0);
    CloseHandle(timer);
    FreeLibrary(module);
    ExitProcess(result);
}
