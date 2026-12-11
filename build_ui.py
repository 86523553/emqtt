"""Pack the MQTT test window and compile it through EideCore, without starting the IDE."""
import json
import os
from pathlib import Path
import shutil
import sys
from xml.etree import ElementTree as ET

from build import ROOT, OBJ, LINKERS, SOCKETS, command

E = Path(os.environ['EMQTT_E_DIR'])
TOOLS = E / 'tools'
PACK = TOOLS / 'e-packager.exe'
CORE = TOOLS / 'EideCore.exe'
FIXTURE = OBJ / 'ui'
SANDBOX = OBJ / 'e-sdk'
PROJECT = ROOT / 'MQTT测试.e'


def stage():
    for name in ('lib', 'static_lib', 'ecom', 'tools', 'linker'):
        (SANDBOX / name).mkdir(parents=True, exist_ok=True)
    for name in ('krnln.fne',):
        shutil.copy2(E / 'lib' / name, SANDBOX / 'lib' / name)
    shutil.copy2(OBJ / 'emqtt.fne', SANDBOX / 'lib')
    shutil.copy2(OBJ / 'emqtt_static.lib', SANDBOX / 'static_lib')
    shutil.copy2(SOCKETS, SANDBOX / 'static_lib')
    for name in ('krnln_static.lib', 'krnln_static.res'):
        shutil.copy2(E / 'static_lib' / name, SANDBOX / 'static_lib')
    shutil.copy2(TOOLS / 'link.dll', SANDBOX / 'tools')


def make_window():
    src = FIXTURE / 'src'
    window = src / '_启动窗口.xml'
    source = window.read_text(encoding='utf-8-sig').split('\n', 1)[1]
    root = ET.fromstring(source)
    address_control = root.find("编辑框[@名称='编辑框_地址']")
    default_address = address_control.get('内容', 'mqtt://127.0.0.1:18883') if address_control is not None else 'mqtt://127.0.0.1:18883'
    tree = ET.ElementTree(root)
    root.attrib.update({'标题': 'MQTT 5.0 明文与 TLS 测试', '宽度': '960', '高度': '574'})
    for child in list(root):
        if child.tag in ('窗口.事件', '编辑框', '标签', '按钮', '时钟'):
            root.remove(child)
    ET.SubElement(root, '窗口.事件', {'索引': '0', '名称': '创建完毕',
                  '处理器': '窗口程序集_启动窗口::__启动窗口_创建完毕'})

    def control(kind, name, x, y, w, h, **properties):
        return ET.SubElement(root, kind, {'名称': name, '左边': str(x), '顶边': str(y),
                                         '宽度': str(w), '高度': str(h), **properties})

    control('标签', '标签_地址', 20, 20, 100, 24, 标题='MQTTS 地址')
    control('编辑框', '编辑框_地址', 124, 20, 796, 25,
            内容=os.environ.get('EMQTT_TLS_ADDRESS', default_address))
    control('标签', '标签_明文地址', 20, 54, 100, 24, 标题='MQTT 地址')
    control('编辑框', '编辑框_明文地址', 124, 54, 796, 25, 内容='mqtt://127.0.0.1:18883')
    control('标签', '标签_主题', 20, 88, 100, 24, 标题='主题')
    control('编辑框', '编辑框_主题', 124, 88, 796, 25, 内容='emqtt/ui/check')
    control('标签', '标签_正文', 20, 122, 100, 24, 标题='正文')
    control('编辑框', '编辑框_正文', 124, 122, 796, 25, 内容='你好 MQTT')
    for x, title in enumerate(('连接', '订阅', '发布', '退订', '断开', '测试16路并发')):
        button = control('按钮', '按钮_' + title, 20 + x * 110, 158, 103, 32, 标题=title)
        ET.SubElement(button, '按钮.事件', {'索引': '0', '名称': '被单击',
                      '处理器': f'窗口程序集_启动窗口::_按钮_{title}_被单击'})
    for x, name, title in ((20, '综合测试', '测试 MQTTS'), (164, '测试明文', '测试 MQTT 明文')):
        button = control('按钮', '按钮_' + name, x, 200, 134, 28, 标题=title)
        ET.SubElement(button, '按钮.事件', {'索引': '0', '名称': '被单击',
                      '处理器': f'窗口程序集_启动窗口::_按钮_{name}_被单击'})
    control('标签', '标签_状态', 316, 202, 600, 24, 标题='未连接')
    control('标签', '标签_并发', 20, 236, 900, 24, 标题='并发测试尚未开始')
    control('编辑框', '编辑框_日志', 20, 268, 900, 250, 是否允许多行='真', 输入方式='1', 滚动条='2')
    timer = control('时钟', '时钟_刷新', 0, 0, 24, 24, 时钟周期='100')
    ET.SubElement(timer, '时钟.事件', {'索引': '0', '名称': '周期事件',
                  '处理器': '窗口程序集_启动窗口::_时钟_刷新_周期事件'})
    control('标签', '标签_用户', 692, 164, 74, 24, 标题='TLS 用户')
    control('编辑框', '编辑框_用户', 766, 158, 154, 28, 内容='')
    tree.write(window, encoding='utf-8-sig', xml_declaration=True)
    code = (ROOT / 'ui_source.txt').read_text(encoding='utf-8-sig')

    (src / '窗口程序集_启动窗口.txt').write_text(code, encoding='utf-8-sig')


def pack():
    stage()
    if not FIXTURE.exists():
        command('Unpack existing MQTT project', PACK, 'unpack', PROJECT, FIXTURE, timeout=4)
    make_window()
    command('Register MQTT support library', PACK, 'update', FIXTURE, '--remove-elib', 'emqtt', '--add-elib', 'emqtt', '--e-dir', SANDBOX)
    candidate = OBJ / PROJECT.name
    command('Pack MQTT test window', PACK, 'pack', FIXTURE, candidate, '--e-dir', SANDBOX)
    os.replace(candidate, PROJECT)


def compile_ui(version):
    linker = E / 'linker' / LINKERS[version]
    compat = Path(os.environ['EMQTT_MSVC']) / 'lib/x86/legacy_stdio_definitions.lib'
    extra = f'extra_args="{compat}"\r\n' if version != '98' else ''
    ini = f'[linker]\r\nlinker="{linker}"\r\n{extra}stop_if_too_many_errors=no\r\n'
    (SANDBOX / 'tools' / 'Link.ini').write_text(ini.replace('/', '\\'), encoding='gbk', newline='')
    dest = OBJ / f'mqtt-ui-{version}.exe'
    result = OBJ / f'mqtt-ui-{version}.json'
    dest.unlink(missing_ok=True)
    result.unlink(missing_ok=True)
    source = OBJ / 'mqtt-ui.e'
    shutil.copy2(PROJECT, source)
    command(f'Static UI, VC{version}', CORE, 'compile', '--project', source, '--output', dest,
            '--target', 'win_exe', '--static', '--e-dir', E, '--lib-dir', SANDBOX / 'lib',
            '--static-lib-dir', SANDBOX / 'static_lib', '--tools-dir', SANDBOX / 'tools',
            '--result', result, timeout=4)
    details = json.loads(result.read_text(encoding='utf-8-sig'))
    if not details.get('artifact_verified') or not dest.is_file():
        raise RuntimeError(details)


if __name__ == '__main__':
    action = sys.argv[1]
    if action == 'pack':
        pack()
    else:
        compile_ui(action)
