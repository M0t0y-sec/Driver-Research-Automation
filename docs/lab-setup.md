# Lab Setup and End-to-End Validation

This guide wires a disposable Windows guest VM to DRA and validates the
full chain with
[`DraTestDriver`](../lab/dra-test-driver/README.md): static analysis →
generated PoC source → crash in the guest → WinDbg triage. Run this
before researching any real driver.

> **Safety:** use a disposable VM you created for this purpose. Never
> install `DraTestDriver` on a host you care about, and never submit it
> as a vulnerability sample.

## 1. What you need

| Component | Where | Notes |
|---|---|---|
| DRA server + Python 3.12+ | Host | See the quick start in the [README](../README.md#quick-start) |
| VirtualBox 7.x and a Windows 11 guest | Host | `VBoxManage` on `PATH` |
| `kd.exe` (WinDbg / Windows SDK Debugging Tools) | Host | For example `winget install Microsoft.WinDbg`; the health check also looks under the Windows Kits directories |
| Visual Studio 2022 + Windows 11 WDK | Host or build machine | Only needed to compile `DraTestDriver` |

Host and guest responsibilities:

- **Host** runs the DRA server, `VBoxManage`, `kd.exe` and the DRA Web
  console.
- **Guest** is the disposable VM. It loads the test-signed driver and
  executes the generated PoC.

## 2. Prepare the guest VM

1. Create a Windows 11 VM in VirtualBox and shut it down.
2. Wire COM1 to a host named pipe for kernel debugging:

   ```bash
   VBoxManage modifyvm "<VM name or UUID>" --uart1 0x3F8 4 --uartmode1 server "\\.\pipe\kd_dra"
   ```

3. In the guest, open an elevated Command Prompt and enable test signing
   and kernel debugging:

   ```cmd
   bcdedit /set testsigning on
   bcdedit /set nointegritychecks on
   bcdedit /set debug on
   bcdedit /dbgsettings serial debugport:1 baudrate:115200
   ```

4. Windows 11 blocks test-signed drivers with its default protections.
   In the guest:

   - turn off **Core Isolation → Memory integrity** (HVCI)
   - turn off **Secure Boot** (or disable it for the VM)
   - turn off Microsoft Defender real-time protection; compiled PoCs may
     otherwise be quarantined

5. Reboot the guest and confirm:

   ```cmd
   bcdedit /enum {current}
   ```

   `testsigning` and `debug` must both show `Yes`.

6. Take a golden snapshot of the configured guest, for example named
   `DRA-Golden`.

## 3. Configure and check the lab

Set these variables in the environment that runs the DRA server:

```powershell
$env:DRA_LAB_PROVIDER = "virtualbox"
$env:DRA_LAB_VM = "<VM name or UUID>"
$env:DRA_LAB_SNAPSHOT = "DRA-Golden"
# Optional if VBoxManage.exe or kd.exe are not on PATH:
# $env:DRA_VBOXMANAGE = "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"
# $env:DRA_KD_PATH = "C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\kd.exe"
```

Run the health check from `server/`:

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

The same report is available from a running server at `GET /lab/health`.
Checks: `vboxmanage`, `vm_exists`, `vm_state`, `snapshot`,
`kernel_debug_serial`, `kd_exe`. Every failure carries remediation
guidance. Continue when every check passes.

## 4. Build and install the test driver

On the build machine (elevated PowerShell):

```powershell
cd lab\dra-test-driver
.\build.ps1
```

Copy `bin\x64\Release\DraTestDriver.sys` and `DraTestDriver.cer` into the
guest, then run inside the guest (elevated PowerShell):

```powershell
.\install.ps1 -Action install -CertPath .\DraTestDriver.cer -SysPath .\DraTestDriver.sys
```

`Driver loaded.` means `\\.\DraTest` is ready. See
[`lab/dra-test-driver/README.md`](../lab/dra-test-driver/README.md) for the
IOCTL table and build details.

## 5. Validate the chain

### 5.1 Static analysis

```python
from dra.tools.tools.ioctl_extract import ioctl_extract

facts = ioctl_extract(r"C:\path\to\DraTestDriver.sys")
```

Expected: `device_control_handler_rva` is non-empty and `ioctl_codes`
contains `0x222000`, `0x222007` and `0x222008`.

### 5.2 Generate PoC source

Stack overflow (`0x222000`, METHOD_BUFFERED):

```python
from dra.tools.tools.poc_generate import poc_generate

poc_generate(device_name=r"\Device\DraTest", ioctl_code=0x222000, input_length=4096)
```

Untrusted pointer (`0x222007`, METHOD_NEITHER, `UNICODE_STRING.Buffer = 0x1`):

```python
template = bytes.fromhex("02000200000000000100000000000000")
poc_generate(device_name=r"\Device\DraTest", ioctl_code=0x222007, input_template=template)
```

The generated `.c` file includes compile commands and run prerequisites.
Copy it into the guest, compile it there and run it.

### 5.3 Capture the crash

On the host, attach the kernel debugger before running the PoC:

```cmd
kd.exe -k com:pipe,port=\\.\pipe\kd_dra,resets=0,reconnect
```

After the guest crashes, run `!analyze -v` and save the output as a text
file.

### 5.4 Triage

```python
from dra.triage import classify_defect, parse_windbg_analysis

text = open("analyze.txt", encoding="utf-8").read()
analysis = parse_windbg_analysis(text)
print(analysis.bugcheck_code, analysis.module_name, analysis.stack[:3])

result = classify_defect(analysis, target_module="DraTestDriver")
print(result.category, result.attribution)
```

Expected: `module_name` is `DraTestDriver`, `category` is a memory
corruption category (for example stack overflow or invalid memory
access), and `attribution` names this driver rather than a third-party
module.

### 5.5 Negative control

Run the same flow against `0x222008` (the safe ping IOCTL). DRA must not
produce a finding for it.

## 6. Optional: live LLM smoke test

With an Anthropic API key:

```powershell
$env:DRA_LLM_PROVIDER = "anthropic"
$env:DRA_ANTHROPIC_API_KEY = "sk-ant-..."
cd server
python scripts/smoke_live_llm.py
```

The script makes real model calls against a driver file, prints the
structured output and exits non-zero when the key or model output is
unusable. It does not write the key to disk.

## 7. Cleanup

Inside the guest (elevated PowerShell):

```powershell
.\install.ps1 -Action remove
```

Then power off the VM and restore the golden snapshot, or delete the VM.
