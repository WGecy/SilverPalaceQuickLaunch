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
