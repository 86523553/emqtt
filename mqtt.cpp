// UTF-8. The build converts only project files to GBK for the EPL IDE.
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <limits.h>
#include <oleauto.h>
#define SECURITY_WIN32
#include <security.h>
#include <schannel.h>
#include <wincrypt.h>
#include "lang.h"
#include "lib2.h"

typedef char mqtt_x86_abi[(sizeof(void*) == 4 && sizeof(MDATA_INF) == 12) ? 1 : -1];
#define COUNT(a) (sizeof(a) / sizeof((a)[0]))
enum MqttConstant {
#define MQCONST(id, name, value, doc) Mqtt##id = value,
#include "mqtt_constants.inc"
#undef MQCONST
};
#define ERR_ARG MqttErrArg
#define ERR_HANDLE MqttErrHandle
#define ERR_LIMIT MqttErrLimit
#define ERR_UNIMPLEMENTED MqttErrUnimplemented

enum { SlotCount = 64 };
#include "mqtt_wire.inc"
#include "mqtt_client.inc"
static Client slots[SlotCount];
static unsigned serial;
static volatile LONG guard;
static PFN_NOTIFY_SYS notify_sys;
static bool winsock;
typedef BOOL (WINAPI *CreateTimerFn)(PHANDLE, HANDLE, WAITORTIMERCALLBACK, PVOID, DWORD, DWORD, ULONG);
typedef BOOL (WINAPI *DeleteTimerFn)(HANDLE, HANDLE, HANDLE);
static CreateTimerFn create_timer;
static DeleteTimerFn delete_timer;

// Fail fast rather than block an EPL caller if another thread uses the registry.
static bool enter() { return InterlockedCompareExchange(&guard, 1, 0) == 0; }
static void leave() { InterlockedExchange(&guard, 0); }
static Client* find_client(int h) {
    unsigned u = (unsigned)h;
    if (h <= 0) return 0;
    Client* c = slots + (u & 63U);
    return c->handle == u ? c : 0;
}
static void integer(PMDATA_INF r, int v) {
    r->m_int64 = 0; r->m_int = v; r->m_dtDataType = SDT_INT;
}
static int optional_int(PMDATA_INF a, int n, int index, int def) {
    return index < n && a[index].m_dtDataType != _SDT_NULL ? a[index].m_int : def;
}
static void empty_batch(PMDATA_INF r) {
    // EPL owns returned buffers. Header = rank 1, count 0.
    DWORD* p = notify_sys ? (DWORD*)notify_sys(NRS_MALLOC, 8, 0) : 0;
    if (p) { p[0] = 1; p[1] = 0; }
    r->m_int64 = 0; r->m_pAryData = p; r->m_dtDataType = SDT_BIN;
}

#define CMD(name) extern "C" void __cdecl emqtt_##name(PMDATA_INF r, INT n, PMDATA_INF a)
CMD(Version) { integer(r, 10400); }
CMD(Protocol) { integer(r, MqttProtocol5); }
CMD(Create) {
    unsigned i;
    if (!enter()) { integer(r, MqttErrBusy); return; }
    if (!winsock) {
        HMODULE kernel = GetModuleHandleA("kernel32.dll");
        create_timer = (CreateTimerFn)GetProcAddress(kernel, "CreateTimerQueueTimer");
        delete_timer = (DeleteTimerFn)GetProcAddress(kernel, "DeleteTimerQueueTimer");
        if (!create_timer || !delete_timer) { leave(); integer(r, MqttErrNetwork); return; }
        WSADATA data;
        if (WSAStartup(MAKEWORD(2, 2), &data)) { leave(); integer(r, MqttErrNetwork); return; }
        winsock = true;
    }
    for (i = 0; i < SlotCount; ++i) {
        Client* c = slots + i;
        if (c->handle || !lock(*c)) continue;
        if (serial == 0x1ffffffU) { unlock(*c); break; }
        SecureZeroMemory((BYTE*)c + sizeof(c->lock), sizeof(*c) - sizeof(c->lock));
        c->socket = INVALID_SOCKET;
        c->handle = (++serial << 6) | i;
        c->clean = 1; c->expiry = 0; c->keepalive = 60;
        c->retry_min = 0; c->retry_max = 0;
        c->queue_items = 256; c->queue_bytes = 4194304; c->max_packet = 1048576;
        if (!create_timer(&c->timer, 0, on_timer, c, 20, 20, WT_EXECUTEDEFAULT)) {
            c->handle = 0; unlock(*c); leave(); integer(r, MqttErrLimit); return;
        }
        integer(r, (int)c->handle); unlock(*c); leave(); return;
    }
    leave(); integer(r, ERR_LIMIT);
}

#define CLIENT_OR_RETURN() \
    if (!enter()) { integer(r, MqttErrBusy); return; } \
    Client* c = n > 0 ? find_client(a[0].m_int) : 0; \
    if (!c) { leave(); integer(r, ERR_HANDLE); return; } \
    if (!lock(*c)) { leave(); integer(r, MqttErrBusy); return; } \
    leave();
#define DONE(v) do { integer(r, (v)); unlock(*c); return; } while (0)
static void dispose(Client& c) {
    if (c.timer) delete_timer(0, c.timer, INVALID_HANDLE_VALUE);
    close_socket(c, MqttErrNetwork, false);
    clear_queue(c.messages); clear_queue(c.events);
    if (c.identity.data) SecureZeroMemory(c.identity.data, c.identity.size);
    release(c.identity.data); release(c.will.data);
}
CMD(Destroy) {
    if (!enter()) { integer(r, MqttErrBusy); return; }
    Client* c = n > 0 ? find_client(a[0].m_int) : 0;
    if (!c) { leave(); integer(r, ERR_HANDLE); return; }
    if (!lock(*c)) { leave(); integer(r, MqttErrBusy); return; }
    dispose(*c); c->handle = 0; unlock(*c); leave(); integer(r, 0);
}
CMD(State) { CLIENT_OR_RETURN(); DONE(c->state); }
CMD(Queued) { CLIENT_OR_RETURN(); DONE(c->messages.count); }
CMD(Dropped) { CLIENT_OR_RETURN(); DONE(c->dropped); }
CMD(Session) {
    CLIENT_OR_RETURN();
    if (c->state != MqttDisconnected) DONE(MqttErrState);
    int clean = optional_int(a,n,1,-1);
    INT64 exp = n > 2 && a[2].m_dtDataType != _SDT_NULL ? a[2].m_int64 : 0;
    int keep = optional_int(a,n,3,60);
    if (exp < 0 || exp > 0xffffffffUL || keep < 0 || keep > 65535) DONE(ERR_ARG);
    c->clean = clean != 0; c->expiry = (unsigned)exp; c->keepalive = keep;
    DONE(0);
}
CMD(Reconnect) {
    CLIENT_OR_RETURN();
    int min = optional_int(a,n,1,1000), max = optional_int(a,n,2,30000);
    if (min < 0 || max < min || max > 3600000 || (!min && max)) DONE(ERR_ARG);
    c->retry_min = min; c->retry_max = max; DONE(0);
}
CMD(Limits) {
    CLIENT_OR_RETURN();
    int items = optional_int(a,n,1,256), bytes = optional_int(a,n,2,4194304);
    int packet = optional_int(a,n,3,1048576);
    if (items < 1 || items > 65536 || bytes < 2 || bytes > 134217728 || packet < 2 || packet > bytes) DONE(ERR_ARG);
    c->queue_items = items; c->queue_bytes = bytes; c->max_packet = packet; DONE(0);
}
#include "mqtt_commands.inc"

#ifndef __E_STATIC_LIB
#define ARG(n,d,t) {n,d,0,0,t,0,0}
#define DEF(n,d,t,b) {n,d,0,0,t,b,AS_HAS_DEFAULT_VALUE}
#define OPT(n,d,t) {n,d,0,0,t,0,AS_DEFAULT_VALUE_IS_EMPTY}
#define HANDLE_ARG ARG("客户端句柄", "由MQTT_创建返回的正整数。", SDT_INT)
#define QOS_ARG DEF("服务质量", "可省略，默认#MQTT_最多一次。也可选#MQTT_至少一次或#MQTT_恰好一次。订阅时指请求的最高等级。", SDT_INT, MqttQos0)
#define RETAIN_ARG DEF("保留消息", "真表示要求Broker保留该消息，默认假。", SDT_BOOL, 0)
static ARG_INFO a_handle[] = {HANDLE_ARG};
static ARG_INFO a_session[] = {HANDLE_ARG,
    DEF("清除旧会话", "MQTT 5.0 Clean Start，默认真。", SDT_BOOL, -1),
    OPT("会话过期秒数", "可空，默认#MQTT_断开即清除会话。单位秒，范围0至4294967295，上限可用#MQTT_会话永不过期。", SDT_INT64),
    DEF("心跳秒数", "默认60秒。范围0至65535，填#MQTT_关闭心跳表示不请求心跳。", SDT_INT, 60)};
static ARG_INFO a_retry[] = {HANDLE_ARG,
    DEF("最短间隔毫秒", "默认1000，启用时范围1至3600000。两个间隔都填#MQTT_关闭重连即可关闭。", SDT_INT, 1000),
    DEF("最长间隔毫秒", "不小于最短间隔，默认30000。", SDT_INT, 30000)};
static ARG_INFO a_limits[] = {HANDLE_ARG,
    DEF("接收条数上限", "范围1至65536，默认256。", SDT_INT, 256),
    DEF("接收字节上限", "范围2至134217728，默认4194304。", SDT_INT, 4194304),
    DEF("单包字节上限", "不少于2且不大于接收字节上限，默认1048576。", SDT_INT, 1048576)};
static ARG_INFO a_will[] = {HANDLE_ARG, ARG("遗嘱主题", "不得使用订阅通配符。", SDT_TEXT),
    ARG("消息正文", "直接传文本，库内转换为UTF-8。", SDT_TEXT), QOS_ARG, RETAIN_ARG,
    OPT("遗嘱延迟秒数", "0至4294967295，默认0。", SDT_INT64)};
static ARG_INFO a_connect[] = {HANDLE_ARG,
    ARG("服务器地址", "mqtt://IPv4:端口；TLS 用 mqtts://IPv4:端口#证书SHA256（64位十六进制）。", SDT_TEXT),
    OPT("客户端标识", "可空；仅在协议允许时由Broker分配。", SDT_TEXT),
    OPT("用户名", "可空；不要在日志里输出认证数据。", SDT_TEXT),
    OPT("密码", "可空；直接传文本，库内以UTF-8编码。请使用TLS保护认证数据。", SDT_TEXT),
    DEF("连接超时毫秒", "默认5000，含传输握手。", SDT_INT, 5000)};
static ARG_INFO a_sub[] = {HANDLE_ARG, ARG("主题过滤器", "允许合法的+和#通配符。", SDT_TEXT), QOS_ARG,
    DEF("不收自身消息", "MQTT 5.0 No Local，默认假。", SDT_BOOL, 0),
    DEF("保持保留标志", "MQTT 5.0 Retain As Published，默认假。", SDT_BOOL, 0),
    DEF("保留消息处理", "默认#MQTT_总发保留消息。也可选#MQTT_新订阅才发保留消息或#MQTT_不发已有保留消息。", SDT_INT, MqttRetainAlways),
    DEF("订阅标识", "默认#MQTT_不使用订阅标识。填1至268435455可以在收到的消息中识别匹配的订阅。", SDT_INT, MqttNoSubscriptionId)};
static ARG_INFO a_unsub[] = {HANDLE_ARG, ARG("主题过滤器", "和订阅时的过滤器一致。", SDT_TEXT)};
static ARG_INFO a_pub[] = {HANDLE_ARG, ARG("主题", "不得包含订阅通配符。", SDT_TEXT),
    ARG("消息正文", "直接传文本，库内转换为UTF-8。", SDT_TEXT), QOS_ARG, RETAIN_ARG,
    OPT("消息过期秒数", "留空不发送属性；0表示消息立即过期。", SDT_INT64)};
static ARG_INFO a_pub_bytes[] = {HANDLE_ARG, ARG("主题", "不得包含订阅通配符。", SDT_TEXT),
    ARG("二进制正文", "图片、文件或其他原始字节；不转码，可含零字节。", SDT_BIN), QOS_ARG, RETAIN_ARG,
    OPT("消息过期秒数", "留空不发送属性；0表示消息立即过期。", SDT_INT64)};
static ARG_INFO a_batch[] = {HANDLE_ARG, DEF("最多取几条", "范围1至1024，默认32。", SDT_INT, 32)};

#define MQCONST(id, name, value, doc) {name, "MQTT_" #id, doc, 0, CT_NUM, 0, (double)(value)},
static LIB_CONST_INFO constants[] = {
#include "mqtt_constants.inc"
};
#undef MQCONST

#define MQCMD(id,cn,doc,cat,ret,n,a) {cn,"emqtt_" #id,doc,cat,(WORD)(_CMD_OS(__OS_WIN) | ((ret)==SDT_BIN ? CT_RETRUN_ARY_TYPE_DATA : 0)),ret,0,LVL_SIMPLE,0,0,n,a},
static CMD_INFO commands[] = {
#include "mqtt_api.inc"
};
#undef MQCMD
#define MQCMD(id,cn,doc,cat,ret,n,a) emqtt_##id,
static PFN_EXECUTE_CMD functions[] = {
#include "mqtt_api.inc"
};
#undef MQCMD
#define MQCMD(id,cn,doc,cat,ret,n,a) "emqtt_" #id,
static const char* const names[] = {
#include "mqtt_api.inc"
};
#undef MQCMD
typedef char count_check[(COUNT(commands)==COUNT(functions) && COUNT(commands)==COUNT(names)) ? 1 : -1];
#endif

extern "C" INT WINAPI emqtt_ProcessNotifyLib(INT msg, DWORD p1, DWORD p2) {
    if (msg==NL_SYS_NOTIFY_FUNCTION) { notify_sys=(PFN_NOTIFY_SYS)p1; return NR_OK; }
    if (msg==NL_FREE_LIB_DATA) {
        if (enter()) {
            for (unsigned i=0;i<SlotCount;++i) {
                Client& c = slots[i];
                if (!c.handle) continue;
                delete_timer(0, c.timer, INVALID_HANDLE_VALUE);
                c.timer = 0;
                if (lock(c)) { dispose(c); c.handle = 0; unlock(c); }
            }
            if (winsock) { WSACleanup(); winsock = false; }
            leave();
        }
        return NR_OK;
    }
#ifndef __E_STATIC_LIB
    if (msg==NL_GET_CMD_FUNC_NAMES) return (INT)names;
    if (msg==NL_GET_NOTIFY_LIB_FUNC_NAME) return (INT)"emqtt_ProcessNotifyLib";
    if (msg==NL_GET_DEPENDENT_LIBS) return (INT)"ws2_32.lib\0";
#endif
    return NR_ERR;
}

#ifndef __E_STATIC_LIB
static LIB_INFO library = {
    LIB_FORMAT_VER,"24b8b8f28a274e0d8b37b04d8c28c207",1,4,0,3,6,3,0,
    "MQTT 5.0 客户端支持库",__GBK_LANG_VER,"MQTT 5.0 TCP 客户端测试版。",__OS_WIN,
    "", "", "", "", "", "", "", "",
    0,0,5,"0000客户端管理\0" "0000连接与会话\0" "0000订阅管理\0" "0000消息收发\0" "0000事件与队列\0",
    COUNT(commands),commands,functions,0,0,emqtt_ProcessNotifyLib,0,0,COUNT(constants),constants,0
};
extern "C" PLIB_INFO WINAPI GetNewInf() { return &library; }
#endif
