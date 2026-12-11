"""Build x86 emqtt without CRT or third-party runtime DLLs. Run each phase separately."""
import ctypes as C
from ctypes import wintypes as W
import os
from pathlib import Path
import shutil
import subprocess as S
import sys
import tempfile

ROOT = Path(__file__).resolve().parent
OBJ = ROOT / 'obj-mqtt-preview-final'
VC = Path(os.environ['EMQTT_MSVC'])
BIN = VC / 'bin/Hostx64/x86'
WIN = Path(os.environ['EMQTT_WINSDK'])
VER = os.environ['EMQTT_WINSDK_VERSION']
E = Path(os.environ['EMQTT_E_DIR'])
SDK = E / 'sdk/cpp/elib'
KERNEL = WIN / 'Lib' / VER / 'um/x86/kernel32.lib'
SOCKETS = KERNEL.with_name('ws2_32.lib')
LINKERS = {
    '98': 'VC98linker/Bin/LINK.EXE',
    '2017': 'VC2017linker/bin/link.exe',
    '2019': 'VC2019linker/Bin/link.exe',
    '2022': 'Visual Studio 2022 14.36.33130/Bin/link.exe',
    '2022b': 'Visual Studio 2022 14.36.35721/Bin/link.exe',
    '2022p': 'VC2022linker 5.12 8034/bin/link.exe',
    '2026': 'Visual Studio 2026 14.50.35721/Bin/link.exe',
}
ENV = dict(os.environ)
ENV['INCLUDE'] = ';'.join(map(str, (VC/'include', *(WIN/'Include'/VER/x for x in ('ucrt','um','shared')), SDK)))
for key in ('CL', '_CL_', 'LINK', '_LINK_', 'LIB', 'LIBPATH'):
    ENV.pop(key, None)
USER = C.windll.user32
CALLBACK = C.WINFUNCTYPE(W.BOOL, W.HWND, W.LPARAM)


def dialogs(pid=0):
    items = {}
    def visit(hwnd, _):
        owner = W.DWORD()
        USER.GetWindowThreadProcessId(hwnd, C.byref(owner))
        kind = C.create_unicode_buffer(64)
        USER.GetClassNameW(hwnd, kind, len(kind))
        if USER.IsWindowVisible(hwnd) and kind.value == '#32770' and (not pid or owner.value == pid):
            title = C.create_unicode_buffer(512)
            USER.GetWindowTextW(hwnd, title, len(title))
            fields = []
            def child(ctl, _):
                buf = C.create_unicode_buffer(512)
                USER.GetWindowTextW(ctl, buf, len(buf))
                if buf.value:
                    fields.append(buf.value)
                return True
            USER.EnumChildWindows(hwnd, CALLBACK(child), 0)
            items[hwnd] = title.value, fields
        return True
    USER.EnumWindows(CALLBACK(visit), 0)
    return items


def command(label, *args, timeout=2, cwd=OBJ):
    print(label, flush=True)
    before = dialogs()
    with tempfile.TemporaryFile(dir=OBJ) as log:
        p = S.Popen([str(x) for x in args], cwd=cwd, env=ENV, stdin=S.DEVNULL, stdout=log, stderr=S.STDOUT)
        try:
            p.wait(timeout=timeout)
        except S.TimeoutExpired:
            own = dialogs(p.pid)
            print('timeout; child dialogs:', own, flush=True)
            for hwnd, (title, fields) in list(own.items())[:8]:
                if not any(token in title.lower() for token in ('windows security','windows error reporting','用户帐户控制','凭据')):
                    USER.PostMessageW(hwnd, 0x10, 0, 0)
            if p.poll() is None:
                p.kill()
                p.wait(timeout=0.5)
            raise
        finally:
            extra = {h: detail for h, detail in dialogs(p.pid).items() if h not in before}
            if extra:
                print('remaining dialogs:', extra, flush=True)
            log.seek(0)
            data = log.read(8000)
            if data:
                try:
                    text = data.decode('utf-8')
                except UnicodeDecodeError:
                    text = data.decode('gbk', errors='replace')
                print(text.rstrip(), flush=True)
    if p.returncode:
        raise SystemExit(f'{label}: exit {p.returncode}')


def cl(src, out, *flags):
    command(out, BIN/'cl.exe', '/nologo','/c','/O1','/W3','/GS-','/Zl','/GR-','/Zc:threadSafeInit-', '/D__GCC_', '/source-charset:.936', '/execution-charset:.936', '/wd4838', *flags, src, '/Fo'+out, timeout=3)


def link(tool, label, *args):
    command(label, tool, '/NOLOGO', '/MACHINE:X86', '/NODEFAULTLIB', '/INCREMENTAL:NO', '/SAFESEH:NO', *args, KERNEL)


def phase(name):
    ms = BIN / 'link.exe'
    if name=='compile':
        for src in ('mqtt.cpp','mqtt_api.inc','mqtt_constants.inc','mqtt_wire.inc','mqtt_tls.inc','mqtt_client.inc','mqtt_commands.inc','check.cpp'):
            (OBJ/src).write_bytes((ROOT/src).read_text(encoding='utf-8').encode('gbk'))
        header = (SDK/'lib2.h').read_bytes()
        legacy = b'PFN_ON_NOTIFY_UNIT) (INT nMsg, DWORD dwParam1 = 0, DWORD dwParam2 = 0);'
        if header.count(legacy) != 1:
            raise RuntimeError('Unexpected local EPL SDK header')
        header = header.replace(legacy, b'PFN_ON_NOTIFY_UNIT) (INT nMsg, DWORD dwParam1, DWORD dwParam2);')
        for edge in (b'push', b'pop'):
            marker = b'#ifndef __GCC_\r\n    #pragma pack (' + edge
            if marker not in header:
                marker = marker.replace(b'\r\n', b'\n')
            if header.count(marker) != 1:
                raise RuntimeError('SDK MDATA_INF packing block not found')
            header = header.replace(marker, marker.replace(b'#ifndef __GCC_', b'#if 1'))
        (OBJ/'lib2.h').write_bytes(header)
        (OBJ/'emqtt.def').write_text('EXPORTS\nGetNewInf=_GetNewInf@0\n',encoding='ascii')
        cl('mqtt.cpp','mqtt.obj')
        cl('mqtt.cpp','mqtt_static.obj','/D__E_STATIC_LIB')
    elif name=='artifacts':
        for old in ('emqtt.fne','emqtt.lib','emqtt.exp','emqtt_static.lib'):
            (OBJ/old).unlink(missing_ok=True)
        link(ms,'dynamic FNE','/DLL','/NOENTRY','/DEF:emqtt.def','/OUT:emqtt.fne','mqtt.obj', SOCKETS)
        command('static LIB', BIN/'lib.exe','/NOLOGO','/OUT:emqtt_static.lib','mqtt_static.obj')
    elif name=='checks':
        cl('check.cpp','check_dyn.obj')
        cl('check.cpp','check_static.obj','/DSTATIC_CHECK')
    elif name=='network':
        (OBJ/'network.cpp').write_bytes((ROOT/'network.cpp').read_bytes())
        cl('network.cpp','network.obj')
        link(ms,'network probe','/SUBSYSTEM:CONSOLE','/ENTRY:check_entry','/OUT:network.exe','network.obj')
    elif name=='dynamic':
        link(ms,'dynamic probe','/SUBSYSTEM:CONSOLE','/ENTRY:check_entry','/OUT:dynamic.exe','check_dyn.obj')
        command('FNE ABI and all commands',OBJ/'dynamic.exe')
        command('FNE dependencies', BIN/'dumpbin.exe','/DEPENDENTS','emqtt.fne')
    elif name=='interfaces':
        command('EPL interface export', E / 'tools/e-packager.exe', 'decrypt-fne','emqtt.fne','interfaces.txt',timeout=4)
        data=(OBJ/'interfaces.txt').read_text(encoding='utf-8-sig')
        from re import findall, sub
        commands=findall(r'^\.命令 (MQTT_[\u4e00-\u9fff]+)', data, flags=8)
        assert len(commands)==len(set(commands))==21, commands
        constants=findall(r'^\.常量\s+(MQTT_[\u4e00-\u9fff]+[0-9]*)', data, flags=8)
        assert len(constants)==len(set(constants))==31, constants
        assert len(findall(r'^\.命令 MQTT_批量取[^\n]*返回值=字节集\[\]', data, flags=8))==2
        data=sub(r'^文件路径：.*$', lambda _: '文件路径：'+'lib/emqtt.fne', data, flags=8)
        (OBJ/'interfaces.txt').write_text(data, encoding='utf-8-sig')
        print(f'{len(commands)} commands, {len(constants)} constants')
    elif name in LINKERS:
        tool=E / 'linker' / LINKERS[name]
        # VC98 does not recognize /SAFESEH. Do not expose any CRT or default library.
        if name=='98':
            command('VC98 link',tool,'/NOLOGO','/MACHINE:IX86','/NODEFAULTLIB','/INCREMENTAL:NO','/SUBSYSTEM:CONSOLE','/ENTRY:check_entry','/OUT:vc98.exe','check_static.obj','emqtt_static.lib',KERNEL, SOCKETS)
            command('VC98 self-test', OBJ/'vc98.exe')
        else:
            exe='vc'+name+'.exe'
            link(tool,'VC'+name+' link','/SUBSYSTEM:CONSOLE','/ENTRY:check_entry','/OUT:'+exe,'check_static.obj','emqtt_static.lib', SOCKETS)
            command('VC'+name+' self-test',OBJ/exe)
    elif name=='publish':
        files = (('emqtt.fne','emqtt.fne'), ('emqtt_static.lib','emqtt_static.lib'), ('interfaces.txt','接口预览.txt'))
        backup = ROOT / '备份-0.1.0'
        backup.mkdir(exist_ok=True)
        for name, dest in files:
            target=ROOT/dest
            if target.exists() and not (backup/dest).exists():
                with (backup/dest).open('xb') as saved:
                    saved.write(target.read_bytes())
            staged = OBJ / (name + '.publish')
            shutil.copyfile(OBJ/name, staged)
            staged.replace(target)
            if (OBJ/name).read_bytes()!=target.read_bytes():
                raise RuntimeError(f'copy mismatch: {name}')
            print(f'{target.name}: {target.stat().st_size} bytes')
    elif name=='clean':
        before = dialogs()
        for folder in (OBJ, ROOT/'obj-mqtt-preview'):
            if folder.is_symlink() or getattr(folder,'is_junction',lambda:False)():
                raise RuntimeError('Not a build directory')
            if folder.exists():
                shutil.rmtree(folder)
        print('build directories removed; new dialogs:', dialogs().keys()-before.keys())
    else:
        raise SystemExit('Usage: build.py compile|artifacts|checks|dynamic|interfaces|98|2017|2019|2022|2022b|2022p|2026|publish|clean')


if __name__=='__main__':
    OBJ.mkdir(exist_ok=True)
    phase(sys.argv[1] if len(sys.argv)==2 else '')
