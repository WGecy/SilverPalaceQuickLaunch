# SilverPalaceQuickLaunch

**白银之城 / Silver Palace —— 免启动器直启工具**

跳过 `SilverPalaceLauncherCN`，直接启动游戏本体。启动后可直接进入登录界面并正常游玩。

> English summary at the bottom.

---

## 问题

直接运行下面任意一个文件，游戏会在约 8 秒后**无声退出**（退出码 0，无崩溃转储、无报错弹窗）：

```
D:\Games\SilverPalaceGames\Silver Palace\SilverPalaceClient.exe
D:\Games\SilverPalaceGames\Silver Palace\SilverPalace\Binaries\Win64\SilverPalaceClient-Win64-Shipping.exe
```

只有通过 `C:\Program Files\SilverPalaceLauncherCN\Launcher.exe` 才能正常进游戏。

## 根因

**不是反作弊，不是崩溃，也不是缺文件。** 是游戏自己的 Lua 脚本主动退出的。

游戏内 `SilverPalace/Content/ScriptBytecode/PC/LuaApp.luac`（源码 `LuaBoot/LuaApp.lua`）反汇编后：

```lua
function LuaApp.DetectWindowsLauncher()
    if not _SP.CPPUtil.IsWindowsLauncher() then return end

    print("LuaApp:DetectWindowsLauncher")
    local cmd = UE.USPFunctionLibrary.GetCommandLine()
    print("LuaApp:DetectWindowsLauncher command line: " .. cmd)

    if UE.UWindowsLauncherExt.Get():VerifyLaunchToken(cmd) then
        print("LuaApp:DetectWindowsLauncher the game is started by launcher, continue...")
    else
        print("LuaApp:DetectWindowsLauncher the game is not started by launcher, continue without jumping back to launcher...")
        UE.UWindowsLauncherExt.Get():ExitGame()      -- <<< 这里退出，表现为"闪退"
    end
end
```

`ExitGame()` 走 `FPlatformMisc::RequestExit(1)` → `TerminateProcess(GetCurrentProcess(), 0)`，
所以外部看到的是"启动即闪退"、退出码 0、没有任何崩溃记录。

**唯一开关就是让 `UWindowsLauncherExt:VerifyLaunchToken()` 返回 true。**

## 启动器做了什么

`SilverPalaceLauncherCN.exe` 的 `GameControllerWidget::executeStartGame()`（RVA `0xd7f40`）：

| 步骤 | 动作 |
|---|---|
| 1 | `CreateFileMapping` 建立共享内存 `SilverPalace_<32位hex>`，大小 `0x800` |
| 2 | 把 `base64( AES-CBC(KEY, IV) + PKCS7( JSON ) )` 写进去 |
| 3 | `CreateProcess` 启动 `SilverPalaceClient-Win64-Shipping.exe`，命令行带 `-Key=` 等参数 |

### 加密参数（硬编码）

```
KEY (base64) = dnMwVTlKbzFJejNUcEVmblRPUkhtN0Vo   -> 24 字节  vs0U9Jo1Iz3TpEfnTORHm7Eh
IV  (base64) = MWFPUkZnNXRDMkFUNU1CTQ==             -> 16 字节  1aORFg5tC2AT5MBM
算法         = AES-CBC + PKCS7，密文再 base64
```

### 共享内存里的 JSON

```json
{
  "InstallDir": "<游戏目录>",
  "Ticket": "<5 段，见下>",
  "env": "official_cn_release",
  "account": "",
  "SubPlatform": "windows_release",
  "TrackId": "",
  "DeviceUDID": "<设备指纹>",
  "IpcPipeName": "",
  "ClickId": "<随机 hex>",
  "heEpicEnv": ""
}
```

### 命令行参数

| 参数 | 含义 | 是否必需 |
|---|---|---|
| `-Key=` | `base64(AES(共享内存名字))`，告诉游戏去打开哪个映射 | **必需** |
| `-Ticket=` | `base64(AES(令牌))` | 不必需 |
| `-InstallDir=` | `<游戏目录>\SDKGamedata\Paks` | 不必需 |
| `-ClickId=` | 渠道点击 id | 不必需 |

## 关键：Ticket 的格式

游戏侧 `UWindowsLauncherExt::VerifyLaunchToken`（RVA `0x48ec0af`）解密 Ticket 后，
交给最终校验函数（RVA `0x48832e0`），其逻辑还原为：

```c
if (Parts.Num() != 5)              return false;   // 必须正好 5 段
if (Parts[4].Len() == KeyText.Len())
    return Parts[4].Equals(KeyText);               // 第 5 段 == KEY 文本
return (Parts[4].Len() + KeyText.Len() == 1);      // 或两者都为空
```

所以 Ticket 明文必须是：

```
<任意>|<任意>|<任意>|<任意>|dnMwVTlKbzFJejNUcEVmblRPUkhtN0Vo
```

> **注意**：真正被校验的是**共享内存 JSON 里的 `Ticket` 字段**。
> 命令行 `-Ticket` 传什么都可以（传垃圾也能通过）。

这一条是整个免启动器方案的关键——早期所有尝试都因为 Ticket 是单段随机串而失败。

## 实测可省略项

| 项目 | 必需 | 说明 |
|---|---|---|
| 共享内存 + `-Key` | ✅ | 缺了会 `[HeSDK] SharedMemory skipped` → 校验失败 → 退出 |
| JSON 里的 5 段 Ticket | ✅ | 校验的唯一依据 |
| `-Ticket` 命令行参数 | ❌ | 传垃圾也能启动 |
| 命名管道 IPC 握手 | ❌ | 日志 `launcher ipc skipped`，不影响进游戏 |
| `HESDK_LAUNCHER_DIR` 环境变量 | ❌ | 只影响崩溃上报 |
| `-InstallDir` / `-ClickId` | ❌ | 可省 |
| 启动器进程本身 | ❌ | 父进程是任何自制程序都行 |

## 用法

### 方式一：直接运行 exe

```bat
SilverPalaceQuickLaunch.exe "D:\Games\SilverPalaceGames\Silver Palace"
```

不带参数时依次尝试环境变量 `SILVERPALACE_DIR`、默认路径 `D:\Games\SilverPalaceGames\Silver Palace`。

### 方式二：批处理

双击 `launch.bat`（可自行修改里面的 `GAME` 变量）。

### 方式三：Python 参考实现

```bash
pip install pycryptodome
python python/silverpalace_quick_launch.py "D:\Games\SilverPalaceGames\Silver Palace"
```

## 从源码构建

需要 MinGW-w64（或任何支持 `bcrypt` 的 Windows C 工具链）：

```bash
gcc -O2 -o SilverPalaceQuickLaunch.exe src/dlauncher.c -lbcrypt
```

或双击 `build.bat`。

无第三方运行时依赖，只用系统自带的 `bcrypt.dll`（Windows CNG）。

## 工作原理

```
SilverPalaceQuickLaunch.exe
   ├─ BCrypt 做 AES-192-CBC + PKCS7 加密
   ├─ CreateFileMapping("SilverPalace_<hex>", 0x800) + MapViewOfFile
   │     └─ 写入 base64(AES(JSON))   ← 句柄必须保持不释放
   └─ CreateProcess("...Shipping.exe" SilverPalace -Key=<base64(AES(映射名))>)
         cwd = ...\SilverPalace\Binaries\Win64
```

游戏侧随后：
1. `HeSDKSharedMemoryReader::Attach` 用 `-Key` 解密出映射名，打开映射
2. 读出内容 → AES 解密 → JSON 解析 → 取 `Ticket`
3. Lua 的 `DetectWindowsLauncher` 调用 `VerifyLaunchToken` → 通过 → 不退出

## 验证成功

启动后约 25–30 秒进入登录界面（播放 `Login_Loop.usm`）。

也可查看日志 `<游戏目录>\SilverPalace\Saved\HeSDKCrashDir\CrashReportLogs`：

```
LuaApp:DetectWindowsLauncher the game is started by launcher, continue...   <- 成功
LuaApp:DetectWindowsLauncher the game is not started by launcher ...        <- 失败
    [C]: in method 'ExitGame'                                              <- 失败时的退出栈
```

## 项目结构

```
SilverPalaceQuickLaunch/
├── src/dlauncher.c                     # 主实现（C，仅依赖系统 bcrypt.dll）
├── SilverPalaceQuickLaunch.exe         # 预编译好的 64 位 Windows 可执行文件
├── python/silverpalace_quick_launch.py # Python 参考实现（pycryptodome）
├── tools/strings.py                    # 字符串提取（ASCII + UTF-16LE，带文件偏移）
├── tools/luad.py                       # 游戏自定义 Lua 5.4 字节码反汇编器
├── docs/ANALYSIS.md                    # 完整逆向过程，含所有失败尝试
├── build.bat                           # 用 MinGW 重新编译
├── launch.bat                          # 双击即启动
├── LICENSE                             # MIT
└── README.md
```

**建议先读 [docs/ANALYSIS.md](docs/ANALYSIS.md)** —— 那里有从"闪退"到"跑通"的完整推理链，
包括 `UWindowsLauncherExt::VerifyLaunchToken` 的两层校验、共享内存格式、
以及为什么静态 patch `Shipping.exe` 行不通（`.text` 段启动后 1 秒内是加密的）。

## 逆向过程中确认的其他事实

* `SilverPalaceClient.exe`（外壳）只是 UE 通用启动壳，原样透传 argv，不校验任何东西。
* 直启时游戏在引擎初始化完成后（约 8.2 秒）由 Lua 主动 `RequestExit`，退出码 0。
* `Shipping.exe` 的 `.text` 在进程启动后约 1000–1200 ms 内是加密的，之后才解密成真实代码；
  任何静态改字节必须等解密完成再写。
* ACE 反作弊在直启 / 自建启动时**不加载内核驱动、不启动服务**，与闪退无关。
* 启动器日志 `Logs\MainApp\*.log` 是逐行 base64 密文，格式未破解，但不影响本方案。

## 免责声明

本项目仅供**学习与逆向研究**使用。它不修改游戏文件、不绕过任何在线服务、不提供任何游戏内优势，
只是复现官方启动器与游戏之间的本地启动握手。

请自行确认这符合你所同意的服务条款；使用本工具造成的一切后果由使用者承担。
请支持正版。

---

## English

**SilverPalaceQuickLaunch** starts *Silver Palace* without `SilverPalaceLauncherCN`.

Launching the game directly makes it quit silently after ~8 seconds with exit code 0.
The reason is not anti-cheat and not a crash: the game's own Lua script
`LuaBoot/LuaApp.lua` calls `UWindowsLauncherExt:ExitGame()` when
`UWindowsLauncherExt:VerifyLaunchToken()` returns false.

The official launcher satisfies that check by

1. creating a shared memory section named `SilverPalace_<32 hex>` of `0x800` bytes,
   holding `base64(AES-CBC(KEY, IV) + PKCS7(JSON))`;
2. passing `-Key=<base64(AES(section name))>` on the command line.

The JSON `Ticket` field must be five `|`-separated parts whose **last part is the literal
key text** `dnMwVTlKbzFJejNUcEVmblRPUkhtN0Vo`. That single fact is what makes a launcher-free
start possible.

### Build & run

```bash
gcc -O2 -o SilverPalaceQuickLaunch.exe src/dlauncher.c -lbcrypt
SilverPalaceQuickLaunch.exe "D:\Games\SilverPalaceGames\Silver Palace"
```

No third-party runtime dependencies — only the system `bcrypt.dll`.

### Disclaimer

For learning and reverse-engineering research only. It does not modify game files, does not
bypass any online service and grants no in-game advantage; it only reproduces the local
handshake between the official launcher and the game. Use at your own risk and please buy
the game.
