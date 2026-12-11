# emqtt 1.4.0 · 易语言 MQTT 5.0 客户端支持库

MIT。适用于易语言 5.95、Windows x86。库不是 Broker。协议依据 [OASIS MQTT 5.0](https://docs.oasis-open.org/mqtt/mqtt/v5.0/mqtt-v5.0.html)。

## 安装和使用

将 `lib/emqtt.fne` 放入易语言 `lib` 目录；静态编译再将 `static_lib/emqtt_static.lib` 放入 `static_lib`。重开 IDE，打开 `MQTT测试.e` 按 F5。

- **明文**：运行自己的 Broker，填写对应 `mqtt://IPv4:端口`，点击「测试 MQTT 明文」。默认地址是本机 `127.0.0.1:18883`，需有 Broker 监听。
- **TLS**：输入 `mqtts://IPv4:端口#证书SHA256`（64 位十六进制指纹），填 `TLS 用户`，将测试账号密码保存为与工程同目录的 `mqtt-test-password.local`（GBK 或 ASCII，无 BOM、无换行），点击「测试 MQTTS」。测试账号须允许发布和订阅 `emqtt/#`。缺省不附带服务器或凭据。源码调用 `MQTT_连接` 时直接传入文本密码，不依赖这个文件。
- `MQTT_发布` 和 `MQTT_设置遗嘱` 直接传正文文本，库转 UTF-8；`MQTT_发布二进制` 传原始字节集。接收记录为 16 字节小端头（主题长度、正文长度、QoS、保留标志）加主题和正文。异步请求的正返回值是请求号，不代表 Broker 已接受。

已测：两种传输的中文文本、PNG 往返、Broker 断开后自动重连和 16 路并发；TLS 错误指纹和密码拒绝；VC98 静态链接自检。仅 IPv4、TLS 固定证书指纹；不支持自动续发未确认消息。参见 `接口预览.txt`（部分备注保留旧版文字，请以运行结果和本说明为准）。

## 从源码构建

需要 Python 3、MSVC x86 编译工具、Windows SDK、易语言 5.95 自带 C++ SDK 和链接器。它们不随包分发，不在本项目 MIT 授权范围内。PowerShell 在当前窗口设置：

```powershell
$env:EMQTT_E_DIR = 'C:\EasyLanguage'
$env:EMQTT_MSVC = 'C:\路径\到\VC\Tools\MSVC\版本号'
$env:EMQTT_WINSDK = 'C:\Program Files (x86)\Windows Kits\10'
$env:EMQTT_WINSDK_VERSION = '10.0.26100.0'  # 换成本机安装版本
python -B build.py compile
python -B build.py artifacts
python -B build.py checks
python -B build.py dynamic
python -B build.py 98
```

产物在 `obj-mqtt-preview-final/`，脚本不会安装到 IDE。`build.py interfaces` 可在装有 e-packager 的环境导出接口。`build_ui.py pack` 需先构建库、易语言工具目录有 e-packager，且会更新当前目录的测试工程。`build.py network` 生成本地回归探针。发行验收使用官方易语言 5.95 编译，不以 EideCore 单独判定测试工程有效。
