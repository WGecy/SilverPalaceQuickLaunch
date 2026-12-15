# 逆向分析全过程

本文记录从"启动即闪退"到"免启动器直启"的完整分析路径，包括失败的尝试，供后来者参考。

---

## 0. 初始现象

```
> "D:\Games\SilverPalaceGames\Silver Palace\SilverPalaceClient.exe"
（窗口一闪，约 8 秒后进程消失）
> echo %ERRORLEVEL%
0
```

特点：

* 退出码 **0**，不是崩溃
* `Saved\Crashes\` 下**没有** dump
* `Saved\Logs\` 里日志正常写到引擎初始化完成，然后戛然而止
* 无任何弹窗 / 错误提示

**结论**：这是**主动退出**，不是异常终止。排除方向：反作弊拦截、缺文件、权限、显卡驱动。

---

## 1. 排除反作弊

`SilverPalace\Binaries\Win64\AntiCheatExpert\` 下有完整 ACE 组件
（`ACE-BASE.sys`、`ACE-Core64.dll` 42 MB、`ACE-Service64.exe` …）。

检查：

```powershell
Get-Service | Where-Object Name -like '*ACE*'      # 无
Get-Process | Where-Object Name -like '*ACE*'      # 无
```

直启时 ACE 服务/驱动根本没有被加载。而且 ACE 拦截通常是
`ACE-BASE` 报错弹窗或直接 `TerminateProcess` 带非 0 退出码，与现象不符。

**排除 ACE。**

---

## 2. 找到真正的日志

`Saved\Logs\com.happyelemets.sdk.logs\*.log` 是加密/二进制，读不出内容。

但 `Saved\HeSDKCrashDir\CrashReportLogs` 是**明文**（HeSDK 崩溃上报缓存）。
里面能看到完整运行期配置：

```
UNetForCommon_SetDirCfg sDomain=https://pd-release-cn-dir.happyelement.com.cn/1.0/Release/server_info
sAppid=silver  sChannelName=mobile  version=1.0.0.17  auth_ver=V3  skip_auth=0
HESDK_META_INFO<com.happyelements.silverpalace.pc||1.0.0.0>
```

以及画质转储、UnLua 加载 `Content/ScriptBytecode/PC/*.luac` 的记录。

**这是关键线索：游戏有 Lua 层。**

---

## 3. 反汇编 Lua 字节码

`SilverPalace\Content\ScriptBytecode\PC\LuaApp.luac` 是 Lua 5.4 变体字节码
（自定义 opcode 顺序 + 自定义字符串表编码）。

写了个针对性的反汇编器，还原出：

```lua
function LuaApp.DetectWindowsLauncher()
    if not _SP.CPPUtil.IsWindowsLauncher() then return end

    print("LuaApp:DetectWindowsLauncher")
    local cmd = UE.USPFunctionLibrary.GetCommandLine()   -- USPFunctionLibrary.GetCommandLine()
    print("LuaApp:DetectWindowsLauncher command line: " .. cmd)

    if UE.UWindowsLauncherExt.Get():VerifyLaunchToken(cmd) then
        print("LuaApp:DetectWindowsLauncher the game is started by launcher, continue...")
    else
        print("LuaApp:DetectWindowsLauncher the game is not started by launcher, continue without jumping back to launcher...")
        UE.UWindowsLauncherExt.Get():ExitGame()
    end
end
```

### 这就是闪退的全部原因

```
VerifyLaunchToken() == false
    → ExitGame()
    → FPlatformMisc::RequestExit(1)
    → TerminateProcess(GetCurrentProcess(), 0)
```

`TerminateProcess` 退出码 0、不产生 dump —— 完美匹配观察到的现象。

---

## 4. 定位 C++ 侧实现

`SilverPalaceClient-Win64-Shipping.exe`（222 MB）里搜字符串：

```
Ticket is null (CmdLine=%s)
Ticket GetCmdLineValue=%s)
release not support cmd ticket,only game input
VerifyLanchToken: launch crypto configuration is empty
UWindowsLauncherExt
```

`UWindowsLauncherExt` 三个导出符号：`StartWindowsLauncher` / `Ticket` / `VerifyLaunchToken`。

### 4.1 定位 VerifyLaunchToken

RVA `0x48ec0af`。逻辑：

```c
bool UWindowsLauncherExt::VerifyLaunchToken(const FString& CmdLine)
{
    // 1. 从命令行取 -Ticket= 参数
    FString ticketB64;
    if (!GetCmdLineValue(CmdLine, TEXT("Ticket"), ticketB64))
        return false;

    // 2. base64 解码 + AES-CBC 解密
    FString ticket;
    if (!Decrypt(ticketB64, ticket))
        return false;

    // 3. 交给最终校验
    return FinalCheck(ticket);      // RVA 0x48832e0
}
```

### 4.2 最终校验（★ 全部关键所在）

RVA `0x48832e0`：

```c
static bool FinalCheck(const FString& Token)
{
    TArray<FString> Parts;
    Token.ParseIntoArray(Parts, TEXT("|"), false);

    if (Parts.Num() != 5)
        return false;                       // 必须正好 5 段

    if (Parts[4].Len() == KeyText.Len())
        return Parts[4].Equals(KeyText);    // 第 5 段 == KEY 文本

    return (Parts[4].Len() + KeyText.Len() == 1);
}
```

`KeyText` 就是那个硬编码的 32 字符串 `dnMwVTlKbzFJejNUcEVmblRPUkhtN0Vo`。

**所以只要 Ticket 是 `x|x|x|x|dnMwVTlKbzFJejNUcEVmblRPUkhtN0Vo` 就能过。**

> 这里踩了最大的坑：一开始以为 Ticket 是服务端签发的随机串，
> 用 `uuid4()` 当 Ticket，结果它是**单段**，`Parts.Num() == 1 != 5`，
> 直接返回 false —— 所有早期实验都因此失败。

---

## 5. Ticket 到底从哪来

注意 `VerifyLaunchToken(CmdLine)` 里取的是 `-Ticket=`，但**实测传垃圾也能过**。
说明真正被读的不是命令行，而是别处。

追 `HeSDKTools::GetCmdLineValue` 的调用点，发现两条路径：

1. 命令行 `-Ticket=`（release 版本被 `release not support cmd ticket,only game input` 挡住）
2. **共享内存里的 JSON `Ticket` 字段**（release 走这条）

所以必须复现启动器的共享内存。

---

## 6. 启动器侧：executeStartGame

`SilverPalaceLauncherCN.exe`（Qt6，23.5 MB）关键字符串：

```
Failed to create shared memory
shared memory payload does not fit
plaintext-----
stdMemoryKey
[Ticket][InstallDir][Timestamp][SubPlatform][TrackId][DeviceUDID][IpcPipeName]
oneTimeLaunchParamFlag
HESDK_LAUNCHER_DIR
```

定位到 `GameControllerWidget::executeStartGame(const QString&, const QString&)`，
RVA `0xd7f40`。反汇编还原：

```cpp
void GameControllerWidget::executeStartGame(QString ticket, QString clickId)
{
    // 1. 生成映射名
    QString sectionName = "SilverPalace_" + randomHex(16);   // 共 32 位 hex

    // 2. 组装 JSON
    QJsonObject o;
    o["InstallDir"]  = gameDir;
    o["Ticket"]      = ticket;
    o["env"]         = "official_cn_release";
    o["account"]     = account;
    o["SubPlatform"] = "windows_release";
    o["TrackId"]     = trackId;
    o["DeviceUDID"]  = deviceUdid;
    o["IpcPipeName"] = pipeName;
    o["ClickId"]     = clickId;
    o["heEpicEnv"]   = heEpicEnv;
    QByteArray js = QJsonDocument(o).toJson(QJsonDocument::Compact);

    // 3. AES-CBC + PKCS7 + base64
    QByteArray payload = base64(aesCbcEncrypt(KEY, IV, pkcs7Pad(js)));

    // 4. 建共享内存 0x800 字节，写入
    HANDLE h = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL,
                                  PAGE_READWRITE, 0, 0x800, sectionName);
    void* v = MapViewOfFile(h, FILE_MAP_ALL_ACCESS, 0, 0, 0x800);
    memcpy(v, payload.constData(), payload.size());

    // 5. -Key = base64(AES(映射名))
    QString keyArg = base64(aesCbcEncrypt(KEY, IV, pkcs7Pad(sectionName.toUtf8())));

    // 6. 启动游戏
    QString cmd = QString("\"%1\" SilverPalace -Key=%2 -Ticket=%3 -InstallDir=%4 -ClickId=%5")
                    .arg(shippingExe, keyArg, ...);
    CreateProcessA(NULL, cmd.toLocal8Bit().data(), ..., win64Dir, ...);

    // 7. hmap / view 保持不释放，直到游戏退出
}
```

### 硬编码密钥

从 `SilverPalaceLauncherCN.exe` 的 `.rdata` 段直接 dump：

```
偏移 0x1f2a40 附近：
"dnMwVTlKbzFJejNUcEVmblRPUkhtN0Vo"    ← KEY 的 base64
"MWFPUkZnNXRDMkFUNU1CTQ=="              ← IV  的 base64
```

解码：

```
KEY = vs0U9Jo1Iz3TpEfnTORHm7Eh   (24 字节 → AES-192)
IV  = 1aORFg5tC2AT5MBM           (16 字节)
```

游戏侧 `Shipping.exe` 里是同一对常量（`UWindowsLauncherExt` 初始化时用）。

---

## 7. 游戏侧读取流程

```
HeSDKSharedMemoryReader::Attach
    ├─ GetCmdLineValue("Key") → base64 解码 → AES 解密 → 得到映射名
    ├─ OpenFileMapping(FILE_MAP_READ, FALSE, 映射名)
    │      失败 → 日志 "Attach OpenFileMapping failed for key [%s], error: %d"
    ├─ MapViewOfFile
    │      失败 → 日志 "Attach MapViewOfFile failed, error: %d"
    ├─ base64 解码 → AES 解密 → JSON 解析
    │      成功 → 日志 "Attach attached: %s, size: %d"
    └─ 取出 Ticket 字段
```

对应日志前缀 `[HeSDK] SharedMemory`。

---

## 8. 命名管道 IPC（可选，已证实可省）

`Shipping.exe` 里有完整 IPC 协议（`HeSDKLauncherIpc.cpp`）：

```
\.pipe<name>
launcher ipc connect failed, win32=%lu
launcher ipc connected, process=%s, pipeNameLen=%d
launcher ipc handshake ok
launcher ipc nonce failed
launcher ipc handshake rejected, result=%u
launcher ipc bad header, bytes=%u, magic=%08x, version=%u, flags=%u, payload=%u, type=%u
launcher ipc read frame ok
launcher ipc restart accepted/rejected, reason=%u
launcher ipc skipped            ← 我们看到的
```

作用是「游戏内点重启 → 通知启动器重新拉起」。JSON 里 `IpcPipeName` 留空时，
游戏直接打印 `launcher ipc skipped` 并继续 —— **不影响进游戏**。

---

## 9. 崩溃监控（可选，已证实可省）

`Shipping.exe` 的 `HeSDKPcLauncher.cpp`：

```cpp
// HESDK_LAUNCHER_DIR 指向启动器安装目录
// 拼出 <dir>\SilverPalaceMonitorCN.exe 后拉起，用于崩溃上报
"[Launcher] File not found: %s"
"[Launcher] Failed to start: %s"
"HESDK_LAUNCHER_DIR ignored (missing dir or monitor exe): %s"
"Skip monitor meta JSON (no valid HESDK_LAUNCHER_DIR); use SDK crash upload fallback"
"Meta JSON written: %s (shutdown=%d, pid=%u)"
```

不设这个环境变量只是少一条崩溃上报路径，游戏正常运行。

---

## 10. 逐项验证

用二分法逐个去掉启动器的行为，每次启动后检查
`Saved\HeSDKCrashDir\CrashReportLogs` 里是否出现
`the game is started by launcher, continue...`：

| 去掉的东西 | 结果 | 日志 |
|---|---|---|
| 启动器进程本身（自制 launcher 当父进程） | ✅ 正常 | `continue...` |
| 命令行 `-Ticket=` | ✅ 正常 | `continue...` |
| 命令行 `-InstallDir=` / `-ClickId=` | ✅ 正常 | `continue...` |
| 命名管道 IPC 握手 | ✅ 正常 | `launcher ipc skipped` |
| `HESDK_LAUNCHER_DIR` | ✅ 正常 | 无 monitor meta |
| **共享内存** | ❌ 闪退 | `not started by launcher` |
| **`-Key=` 参数** | ❌ 闪退 | `SharedMemory skipped` |
| **Ticket 只有 1 段** | ❌ 闪退 | `not started by launcher` |
| **Ticket 5 段但第 5 段不对** | ❌ 闪退 | `not started by launcher` |

---

## 11. 静态修改的坑（记录一下）

尝试过直接 patch `Shipping.exe` 里 `VerifyLaunchToken` 返回 true。
发现 `.text` 段在进程启动后约 **1000–1200 ms 内是加密的**，之后才由自身解密成真实代码
（`HeSDK` 的代码保护）。所以：

* 静态改字节必须在运行时、解密完成之后再写
* 或者用调试器下断点

这也是为什么最终选择了「复现握手」而不是「打补丁」——
不需要改任何游戏文件，更干净，也不会被完整性校验发现。

---

## 12. 最终方案

```
SilverPalaceQuickLaunch.exe
   ├─ BCrypt AES-192-CBC + PKCS7 加密
   ├─ CreateFileMapping("SilverPalace_<32 hex>", 0x800) + 写入 base64(密文)
   └─ CreateProcess("<Shipping.exe>" SilverPalace -Key=<base64(AES(映射名))>)
         cwd = <game>\SilverPalace\Binaries\Win64
         （hmap/view 保持不释放）
```

游戏侧：

```
SharedMemoryReader.Attach → 解密 → JSON → Ticket
    → VerifyLaunchToken → FinalCheck: 5 段，第 5 段 == KEY 文本
    → true → Lua 不调用 ExitGame → 正常进登录界面
```

启动后约 25–30 秒播完 `Login_Loop.usm` 进入登录界面。

### 游戏路径从哪来

游戏位置不写死在程序里，而是存在 exe 同目录的 `SilverPalaceQuickLaunch.ini`：

```ini
game=D:\Games\SilverPalaceGames\Silver Palace\SilverPalace\Binaries\Win64\SilverPalaceClient-Win64-Shipping.exe
device_udid=0123456789abcdef0123456789abcdef
```

* 没有这个文件 → 弹命令行窗口问一次，校验通过后写回，然后启动。
* 有 → 不创建任何窗口，直接启动。
* 文件里的路径失效 → 回退到询问窗口，不静默失败。
* `device_udid` 首次自动生成并持久化复用，作为稳定的 `DeviceUDID`（官方启动器发送设备指纹，不再每次随机）。
* 只有在路径变化、首次生成 `device_udid` 或 `-set` 时才会重写配置，采用临时文件 + 原子替换，不会覆盖用户手工编辑。

输入的路径会先经过 `resolve_shipping_exe()` 归一化（`GetFullPathNameW` + 分隔符归一化），接受四种写法：
Shipping.exe 本身、游戏根目录、`SilverPalaceClient.exe` 外壳、`Binaries\Win64` 目录。
只接受精确文件名 `SilverPalaceClient-Win64-Shipping.exe`，不会再误认其它 `*-Shipping.exe`。
引号、尾部反斜杠、首尾空白都会被 `trim_w()` 去掉，所以从资源管理器拖进窗口的路径也能直接用。

---

## 附：关键常量速查

| 项目 | 值 |
|---|---|
| KEY (base64) | `dnMwVTlKbzFJejNUcEVmblRPUkhtN0Vo` |
| KEY (raw) | `vs0U9Jo1Iz3TpEfnTORHm7Eh` (24 B) |
| IV (base64) | `MWFPUkZnNXRDMkFUNU1CTQ==` |
| IV (raw) | `1aORFg5tC2AT5MBM` (16 B) |
| 映射名 | `SilverPalace_<32 hex>` |
| 映射大小 | `0x800` |
| Ticket 格式 | `<a>\|<b>\|<c>\|<d>\|dnMwVTlKbzFJejNUcEVmblRPUkhtN0Vo` |
| 启动器 RVA (executeStartGame) | `0xd7f40` |
| 游戏 RVA (VerifyLaunchToken) | `0x48ec0af` |
| 游戏 RVA (FinalCheck) | `0x48832e0` |
