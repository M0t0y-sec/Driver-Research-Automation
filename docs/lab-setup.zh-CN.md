# 实验环境搭建与端到端验证

本指南把一次性 Windows 客户机 VM 接入 DRA，并用
[`DraTestDriver`](../lab/dra-test-driver/README.md) 验证完整链路：静态分析 →
生成 PoC 源码 → 客户机崩溃 → WinDbg 分析。开始研究任何真实驱动之前，先跑通这条链路。

> **安全提示：** 使用专为此目的创建的一次性 VM。不要把 `DraTestDriver`
> 装在任何你在意的机器上，也不要把它当作漏洞样本提交。

## 1. 需要准备

| 组件 | 位置 | 说明 |
|---|---|---|
| DRA 服务端 + Python 3.12+ | 宿主机 | 见 [README](../README.zh-CN.md#快速开始) 的快速开始 |
| VirtualBox 7.x 与 Windows 11 客户机 | 宿主机 | `VBoxManage` 在 `PATH` 中 |
| `kd.exe`（WinDbg / Windows SDK 调试工具） | 宿主机 | 例如 `winget install Microsoft.WinDbg`；健康检查也会在 Windows Kits 目录中查找 |
| Visual Studio 2022 + Windows 11 WDK | 宿主机或编译机 | 仅编译 `DraTestDriver` 时需要 |

分工：

- **宿主机**运行 DRA 服务端、`VBoxManage`、`kd.exe` 和 DRA Web 控制台。
- **客户机**是一次性 VM，负责加载测试签名驱动并执行生成的 PoC。

## 2. 准备客户机 VM

1. 在 VirtualBox 中创建 Windows 11 VM，然后关机。
2. 把 COM1 接到宿主机的命名管道，用于内核调试：

   ```bash
   VBoxManage modifyvm "<VM 名称或 UUID>" --uart1 0x3F8 4 --uartmode1 server "\\.\pipe\kd_dra"
   ```

3. 在客户机内打开管理员命令提示符，开启测试签名与内核调试：

   ```cmd
   bcdedit /set testsigning on
   bcdedit /set nointegritychecks on
   bcdedit /set debug on
   bcdedit /dbgsettings serial debugport:1 baudrate:115200
   ```

4. Windows 11 的默认保护会阻止测试签名驱动加载。在客户机内：

   - 关闭**内核隔离 → 内存完整性**（HVCI）
   - 关闭 **Secure Boot**（或对该 VM 禁用）
   - 关闭 Microsoft Defender 实时防护，否则编译出的 PoC 可能被隔离

5. 重启客户机并确认：

   ```cmd
   bcdedit /enum {current}
   ```

   `testsigning` 与 `debug` 都必须是 `Yes`。

6. 为配置好的客户机创建金标准快照，例如命名为 `DRA-Golden`。

## 3. 配置并检查实验环境

在运行 DRA 服务端的环境中设置以下变量：

```powershell
$env:DRA_LAB_PROVIDER = "virtualbox"
$env:DRA_LAB_VM = "<VM 名称或 UUID>"
$env:DRA_LAB_SNAPSHOT = "DRA-Golden"
# 如果 VBoxManage.exe 或 kd.exe 不在 PATH 中，可选设置：
# $env:DRA_VBOXMANAGE = "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"
# $env:DRA_KD_PATH = "C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\kd.exe"
```

在 `server/` 目录下运行健康检查：

```bash
python -c "
import json
from dra.config import SETTINGS
from dra.lab.factory import get_lab_provider
from dra.lab.health import HealthCheck

report = HealthCheck(get_lab_provider(), vm=SETTINGS.lab_vm, snapshot=SETTINGS.lab_snapshot).run()
print(json.dumps(report.to_dict(), indent=2, ensure_ascii=False))
"
```

服务端运行期间也可以通过 `GET /lab/health` 获取同一份报告。检查项：
`vboxmanage`、`vm_exists`、`vm_state`、`snapshot`、`kernel_debug_serial`、
`kd_exe`。每个失败项都附带修复指引。全部通过后再继续。

## 4. 编译并安装测试驱动

在编译机上以管理员 PowerShell 执行：

```powershell
cd lab\dra-test-driver
.\build.ps1
```

把 `bin\x64\Release\DraTestDriver.sys` 与 `DraTestDriver.cer` 拷进客户机，在客户机内以管理员 PowerShell 执行：

```powershell
.\install.ps1 -Action install -CertPath .\DraTestDriver.cer -SysPath .\DraTestDriver.sys
```

看到 `Driver loaded.` 后，`\\.\DraTest` 即可访问。IOCTL 一览与编译细节见
[`lab/dra-test-driver/README.md`](../lab/dra-test-driver/README.md)。

## 5. 验证链路

### 5.1 静态分析

```python
from dra.tools.tools.ioctl_extract import ioctl_extract

facts = ioctl_extract(r"C:\path\to\DraTestDriver.sys")
```

期望：`device_control_handler_rva` 非空，`ioctl_codes` 包含 `0x222000`、`0x222007`、`0x222008`。

### 5.2 生成 PoC 源码

栈溢出（`0x222000`，METHOD_BUFFERED）：

```python
from dra.tools.tools.poc_generate import poc_generate

poc_generate(device_name=r"\Device\DraTest", ioctl_code=0x222000, input_length=4096)
```

用户指针解引用（`0x222007`，METHOD_NEITHER，`UNICODE_STRING.Buffer = 0x1`）：

```python
template = bytes.fromhex("02000200000000000100000000000000")
poc_generate(device_name=r"\Device\DraTest", ioctl_code=0x222007, input_template=template)
```

生成的 `.c` 文件头部附带编译命令与运行前提。把它拷进客户机，在客户机内编译并运行。

### 5.3 抓取崩溃

在运行 PoC 之前，先在宿主机连上内核调试器：

```cmd
kd.exe -k com:pipe,port=\\.\pipe\kd_dra,resets=0,reconnect
```

客户机崩溃后执行 `!analyze -v`，把输出保存为文本文件。

### 5.4 崩溃分析

```python
from dra.triage import classify_defect, parse_windbg_analysis

text = open("analyze.txt", encoding="utf-8").read()
analysis = parse_windbg_analysis(text)
print(analysis.bugcheck_code, analysis.module_name, analysis.stack[:3])

result = classify_defect(analysis, target_module="DraTestDriver")
print(result.category, result.attribution)
```

期望：`module_name` 为 `DraTestDriver`，`category` 属于内存破坏类别（例如栈溢出或非法内存访问），`attribution` 归到本驱动，不归到第三方模块。

### 5.5 阴性对照

对 `0x222008`（安全的 ping IOCTL）走一遍同样的流程。DRA 不应对它产出任何 finding。

## 6. 可选：真实 LLM 冒烟测试

准备好 Anthropic API key 后：

```powershell
$env:DRA_LLM_PROVIDER = "anthropic"
$env:DRA_ANTHROPIC_API_KEY = "sk-ant-..."
cd server
python scripts/smoke_live_llm.py
```

脚本会对驱动文件发起真实模型调用，打印结构化输出；密钥或模型输出不可用时以非零退出码结束。密钥只从环境变量读取，不写入磁盘。

## 7. 清理

在客户机内以管理员 PowerShell 执行：

```powershell
.\install.ps1 -Action remove
```

随后关闭 VM 并恢复金标准快照，或直接删除 VM。
