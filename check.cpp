#include <windows.h>
#include <oleauto.h>
#include "lib2.h"
#define COUNT(a) (sizeof(a)/sizeof((a)[0]))
#ifdef STATIC_CHECK
#define MQCMD(id,cn,doc,cat,ret,n,a) extern "C" void __cdecl emqtt_##id(PMDATA_INF,INT,PMDATA_INF);
#include "mqtt_api.inc"
#undef MQCMD
#define MQCMD(id,cn,doc,cat,ret,n,a) emqtt_##id,
static PFN_EXECUTE_CMD statics[] = {
#include "mqtt_api.inc"
};
#undef MQCMD
extern "C" INT WINAPI emqtt_ProcessNotifyLib(INT,DWORD,DWORD);
#endif

static INT WINAPI host(INT msg,DWORD bytes,DWORD x) {
    if (msg==NRS_MALLOC) return (INT)HeapAlloc(GetProcessHeap(),0,bytes);
    return 0;
}
static int code(PFN_EXECUTE_CMD f,int n,PMDATA_INF a) {
    MDATA_INF r;
    for (int i=0;i<20;++i) {
        f(&r,n,a);
        if (r.m_dtDataType!=SDT_INT || r.m_int!=-5) break;
        SwitchToThread();
    }
    return r.m_dtDataType==SDT_INT ? r.m_int : -100;
}
static int exercise(PFN_EXECUTE_CMD* f,PFN_NOTIFY_LIB notify) {
    MDATA_INF a[4],r;
    int h,j,handles[64];
    DWORD* p;
    DWORD written;
    #define MARK(s) WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), s "\r\n", sizeof(s)+1, &written, 0)
    MARK("init");
    notify(NL_SYS_NOTIFY_FUNCTION,(DWORD)host,0);
    if (code(f[0],0,0)!=10400 || code(f[1],0,0)!=5) return 11;
    MARK("create");
    h=code(f[2],0,0);
    if (h<=0) return 12;
    a[0].m_int=h; a[0].m_dtDataType=SDT_INT;
    if (code(f[4],1,a)!=0 || code(f[5],1,a) || code(f[6],1,a) || code(f[7],1,a)) return 13;
    a[1].m_dtDataType=SDT_INT; a[1].m_int=-1;
    if (code(f[7],2,a)!=-1) return 14;
    if (code(f[8],1,a)!=-1 || code(f[9],1,a)!=-1) return 15;
    for (j=10;j<=13;++j) if (code(f[j],1,a)!=-6) return 15;
    for (j=14;j<=15;++j) {
        f[j](&r,1,a); p=(DWORD*)r.m_pAryData;
        if (r.m_dtDataType!=SDT_BIN || !p || p[0]!=1 || p[1]!=0) return 16;
        HeapFree(GetProcessHeap(),0,p);
    }
    if (code(f[16],1,a) || code(f[17],1,a)) return 17;
    if (code(f[18],1,a)!=-6 || code(f[19],1,a)!=0) return 22;
    MARK("destroy");
    if (code(f[3],1,a) || code(f[3],1,a)!=-2 || code(f[4],1,a)!=-2) return 18;
    for (j=0;j<64;++j) { handles[j]=code(f[2],0,0); if (handles[j]<=0 || handles[j]==h) return 19; }
    if (code(f[2],0,0)!=-3) return 20;
    MARK("unload");
    notify(NL_FREE_LIB_DATA,0,0);
    a[0].m_int=handles[63];
    if (code(f[4],1,a)!=-2 || (h=code(f[2],0,0))<=0) return 21;
    a[0].m_int=h;
    return code(f[3],1,a) ? 23 : 0;
}
extern "C" void __cdecl check_entry() {
#ifdef STATIC_CHECK
    ExitProcess(exercise(statics,emqtt_ProcessNotifyLib));
#else
    HMODULE h=LoadLibraryA(".\\emqtt.fne");
    if (!h) ExitProcess(2);
    PFN_GET_LIB_INFO get=(PFN_GET_LIB_INFO)GetProcAddress(h,"GetNewInf");
    if (!get) ExitProcess(3);
    PLIB_INFO lib=get();
    if (!lib || lib->m_nCmdCount!=21 || !lib->m_pCmdsFunc || !lib->m_pfnNotify) ExitProcess(4);
    static const LIB_CONST_INFO expected[] = {
#define MQCONST(id, name, value, doc) {name, "MQTT_" #id, doc, 0, CT_NUM, 0, (double)(value)},
#include "mqtt_constants.inc"
#undef MQCONST
    };
    if (lib->m_nLibConstCount != COUNT(expected)) ExitProcess(7);
    for (unsigned group = 0; group < 2; ++group) {
        for (unsigned i = group * 16; i < (group + 1) * 16 && i < COUNT(expected); ++i) {
            const LIB_CONST_INFO& actual = lib->m_pLibConst[i];
            const volatile unsigned char* a = (const volatile unsigned char*)&actual.m_dbValue;
            const volatile unsigned char* b = (const volatile unsigned char*)&expected[i].m_dbValue;
            for (unsigned n = 0; n < sizeof(actual.m_dbValue); ++n) if (a[n] != b[n]) ExitProcess(8);
            if (lstrcmpA(actual.m_szName, expected[i].m_szName)) ExitProcess(8);
        }
    }
    const char* const* names=(const char* const*)lib->m_pfnNotify(NL_GET_CMD_FUNC_NAMES,0,0);
    if (!names || !lib->m_pfnNotify(NL_GET_NOTIFY_LIB_FUNC_NAME,0,0)) ExitProcess(5);
    for (int i=0;i<lib->m_nCmdCount;++i) if (lstrcmpA(names[i],lib->m_pBeginCmdInfo[i].m_szEgName)!=0) ExitProcess(6);
    int rc=exercise(lib->m_pCmdsFunc,lib->m_pfnNotify);
    FreeLibrary(h); ExitProcess(rc);
#endif
}
