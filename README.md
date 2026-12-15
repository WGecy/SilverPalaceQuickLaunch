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

### 第一次运行：只需粘贴一次路径

双击 `SilverPalaceQuickLaunch.exe`，会弹出一个命令行窗口：

```
  ============================================================
   白银之城 / Silver Palace  免启动器直启
   SilverPalaceQuickLaunch
  ============================================================

  首次运行，需要记录游戏位置。

  请粘贴 SilverPalaceClient-Win64-Shipping.exe 的完整路径，例如：

    D:\Games\SilverPalaceGames\Silver Palace\SilverPalace\
      Binaries\Win64\SilverPalaceClient-Win64-Shipping.exe

  也可以直接粘贴游戏根目录（含 SilverPalaceClient.exe 的那一层），
  或者把文件/文件夹直接拖进本窗口。

  游戏路径:
```

把路径粘进去回车即可。以下三种写法都能识别：

| 你粘贴的内容 | 说明 |
|---|---|
| `...\Win64\SilverPalaceClient-Win64-Shipping.exe` | 直接给出游戏本体（推荐） |
| `...\Silver Palace` | 游戏根目录，自动补 `\SilverPalace\Binaries\Win64\...` |
| `...\Silver Palace\SilverPalaceClient.exe` | 外层启动壳，自动换成 Shipping |

> 从资源管理器把文件或文件夹**拖进这个窗口**也可以，路径会自动带上引号并被正确处理。

路径正确时会在 exe 同目录写入 `SilverPalaceQuickLaunch.ini`：

```ini
# SilverPalaceQuickLaunch
# 白银之城 / Silver Palace 免启动器直启配置文件
#
# game 指向 SilverPalaceClient-Win64-Shipping.exe 的完整路径。
# 换机器/搬目录后直接改这一行即可；删除本文件则会重新询问。
game=D:\Games\SilverPalaceGames\Silver Palace\SilverPalace\Binaries\Win64\SilverPalaceClient-Win64-Shipping.exe
# 首次运行自动生成并复用，用于 DeviceUDID；一般无需修改。
device_udid=0123456789abcdef0123456789abcdef
```

只有路径变化、首次生成 `device_udid` 或执行 `-set`/带路径启动时才会重写配置文件，手工编辑的内容不会在每次启动时被覆盖。

然后游戏立即启动。

### 之后每次运行：完全静默

再双击 `SilverPalaceQuickLaunch.exe`，**不弹任何窗口**，直接进游戏。
配置文件在 exe 同目录，和 exe 一起移动/备份即可。

### 其他启动方式

```bat
SilverPalaceQuickLaunch.exe                  :: 读配置直接启动（静默）
SilverPalaceQuickLaunch.exe -c               :: 重新配置游戏路径
SilverPalaceQuickLaunch.exe -set "<路径>"    :: 只写配置，不启动
SilverPalaceQuickLaunch.exe "<路径>"         :: 用指定路径启动并记住
SilverPalaceQuickLaunch.exe -h               :: 帮助
```

也可以双击 `launch.bat`，效果等同直接双击 exe。

> 通过管道/脚本调用时输出会正常写到 stdout；启动器会等待游戏退出并返回游戏的退出码。

### 换机器 / 搬目录

* 游戏换位置：删掉 `SilverPalaceQuickLaunch.ini` 重新双击，或直接编辑里面的 `game=` 那一行。
* 配置里的路径失效时，程序会自动重新弹出询问窗口（提示「配置文件里的游戏路径已失效」），不会默默失败。

### Python 参考实现（不需要 exe 时）

```bash
pip install pycryptodome
python python/silverpalace_quick_launch.py "D:\Games\SilverPalaceGames\Silver Palace"
python python/silverpalace_quick_launch.py -c            # 重新配置
python python/silverpalace_quick_launch.py -set "<路径>" # 只写配置
python python/silverpalace_quick_launch.py -h            # 帮助
```

与 C 版本共用 `SilverPalaceQuickLaunch.ini`（含 `device_udid`），CLI 语义一致；`pycryptodome` 只在真正启动时导入。

## 从源码构建

需要 MinGW-w64（或任何支持 `bcrypt` 的 Windows C 工具链）：

```bash
gcc -O2 -s -Wall -Wextra -municode -mwindows -o SilverPalaceQuickLaunch.exe src/dlauncher.c -lbcrypt
```

或双击 `build.bat`（脚本化构建可传 `/nopause`）。

构建产物 `SilverPalaceQuickLaunch.exe` 已被 `.gitignore` 忽略，不纳入版本控制；发布版作为 GitHub Release 附件提供。

`-mwindows` 让程序以 GUI 子系统链接，双击时不会先闪一个黑框；
`-municode` 启用 `wmain`，以便原生处理中文路径；
`-s` 去掉符号表以减小体积。

无第三方运行时依赖，只用系统自带的 `bcrypt.dll`（Windows CNG）。

### 测试

```bash
python -m unittest discover -s . -p "test_*.py" -v
```

覆盖配置解析/读写（含 UTF-16 与原子写入）、四种路径输入与正斜杠、JSON 载荷大小上限、Python 加密往返（需要 pycryptodome），以及 `tools/` 下的 Lua 反汇编器与字符串提取工具。若仓库内有预编译的 `SilverPalaceQuickLaunch.exe`，还会运行 CLI 冒烟/集成测试（管道输出、`-set` 缺参、配置与 `device_udid` 持久化）。

## 工作原理

```
SilverPalaceQuickLaunch.exe
   ├─ 读同目录 SilverPalaceQuickLaunch.ini
   │     没有 → 弹命令行窗口问一次路径，校验后写回
   │     有   → 不创建任何窗口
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
├── SilverPalaceQuickLaunch.exe         # 由 build.bat 生成（不提交；发布版见 GitHub Releases）
├── SilverPalaceQuickLaunch.ini         # 首次运行生成，记录游戏路径（不提交）
├── python/silverpalace_quick_launch.py # Python 参考实现（pycryptodome）
├── tools/strings.py                    # 字符串提取（ASCII + UTF-16LE，含中文，带文件偏移）
├── tools/luad.py                       # 游戏自定义 Lua 5.4 字节码反汇编器
├── test_quick_launch.py                # Python 参考实现单元测试
├── test_tools.py                       # luad/strings 工具测试
├── test_cli.py                         # 预编译 exe 的 CLI 冒烟/集成测试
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

### Usage

Double-click `SilverPalaceQuickLaunch.exe` the first time: a console window asks for
the full path of `SilverPalaceClient-Win64-Shipping.exe` (pasting the game root folder
or `SilverPalaceClient.exe` works too). The path is saved to
`SilverPalaceQuickLaunch.ini` next to the exe and the game starts.

Every later run reads that file and starts the game **without showing any window**.

```bat
SilverPalaceQuickLaunch.exe                  :: silent start from config
SilverPalaceQuickLaunch.exe -c               :: reconfigure
SilverPalaceQuickLaunch.exe -set "<path>"    :: write config only
```

### Build

```bash
gcc -O2 -s -Wall -Wextra -municode -mwindows -o SilverPalaceQuickLaunch.exe src/dlauncher.c -lbcrypt
```

`-mwindows` links as a GUI subsystem binary so a double-click never flashes a console,
`-municode` enables `wmain` for native Unicode paths, and `-s` strips symbols.
No third-party runtime dependencies — only the system `bcrypt.dll`.

### Tests

```bash
python -m unittest discover -s . -p "test_*.py" -v
```

Covers config parsing/round-trips (including UTF-16 and atomic writes), path resolution, payload size
limits, Python crypto round-trip, the `tools/` helpers, and CLI smoke/integration tests when the
prebuilt `SilverPalaceQuickLaunch.exe` is present.

### Disclaimer

For learning and reverse-engineering research only. It does not modify game files, does not
bypass any online service and grants no in-game advantage; it only reproduces the local
handshake between the official launcher and the game. Use at your own risk and please buy
the game.
