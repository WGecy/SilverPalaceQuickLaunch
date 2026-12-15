## v1.2.0

- 修复 Python 参考实现共享内存越界写：按 `MAX_JSON=1535` 和最终 base64 长度双重校验，写入前检查视图大小。
- 修复 C 启动器 `-set` 缺参数时输出未初始化内存的问题；参数解析改为显式状态机，未知参数/无效路径会明确报错。
- 去掉 `wsprintfA` 的 1024 字符限制：JSON/Ticket/命令行统一用 `snprintf` 并检查长度；`json_escape` 溢出时返回错误而不是静默截断。
- 自动化可用性：管道/文件 stdio 下不再吞掉输出；`-h`/`-set` 等输出可被脚本读取。
- 配置持久化：只在必要时写 ini，改用临时文件 + `MoveFileExW` 原子替换并检查写入错误；新增持久化 `device_udid`。
- 随机数改用 `BCryptGenRandom`；`CreateFileMappingA` 检测 `ERROR_ALREADY_EXISTS` 并重试，避免映射名被抢占。
- 不再修改父终端：仅对 `AllocConsole()` 自己创建的窗口调用 `tune_console()`。
- 路径处理：支持正斜杠/引号/空白并归一化；精确匹配 Shipping.exe；`derive_game_dir` 支持盘符根目录，推导失败时明确报错。
- 退出码透传：检查 `WaitForSingleObject` / `GetExitCodeProcess`，启动器返回游戏退出码。
- 对齐 C/Python 行为：`-c`/`-set`/`--path`/`-h` 语义一致，配置解析精确匹配键名，Python 支持 UTF-16 ini 与原子写入，`device_udid` 共用。
- 工具：`luad.py` 增加边界检查、版本校验、深度限制、字符串转义与清晰报错；`strings.py` 支持 CJK UTF-16LE 提取、`mmap` 与参数检查。
- 构建：`build.bat` 支持 `/nopause`，增加 `-s` 精简体积；`src/dlauncher.c` 头部编译命令补上 `-municode`。
- 新增单元测试与 CLI 集成测试（`test_quick_launch.py`、`test_tools.py`、`test_cli.py`），并重新编译 `SilverPalaceQuickLaunch.exe`。

免启动器直启 白银之城 / Silver Palace。

## 用法 / Usage

**第一次运行**：双击 `SilverPalaceQuickLaunch.exe`，弹出的命令行窗口会询问
`SilverPalaceClient-Win64-Shipping.exe` 的完整路径（粘贴游戏根目录或
`SilverPalaceClient.exe` 也可以）。路径会存到 exe 同目录的
`SilverPalaceQuickLaunch.ini`，随后游戏立即启动。

**之后每次**：再双击 exe，不弹任何窗口，直接进游戏。

```bat
SilverPalaceQuickLaunch.exe                  :: 读配置直接启动（静默）
SilverPalaceQuickLaunch.exe -c               :: 重新配置游戏路径
SilverPalaceQuickLaunch.exe -set "<路径>"    :: 只写配置，不启动
SilverPalaceQuickLaunch.exe "<路径>"         :: 用指定路径启动并记住
SilverPalaceQuickLaunch.exe -h               :: 帮助
```

## 内容 / What it does

复现官方启动器与游戏之间的本地握手（共享内存 + `-Key` 参数 + 5 段 Ticket），
使游戏内 `LuaBoot/LuaApp.lua` 的 `DetectWindowsLauncher()` 校验通过，不再调用 `ExitGame()`。

- 不修改任何游戏文件
- 不绕过任何在线服务
- 无第三方运行时依赖（只用系统 `bcrypt.dll`）

详见 [README](https://github.com/WGecy/SilverPalaceQuickLaunch#readme) 与 [逆向分析全过程](https://github.com/WGecy/SilverPalaceQuickLaunch/blob/main/docs/ANALYSIS.md)。

仅供学习与逆向研究使用。
