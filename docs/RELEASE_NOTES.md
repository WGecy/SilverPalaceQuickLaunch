免启动器直启 白银之城 / Silver Palace。

## 用法 / Usage

```bat
SilverPalaceQuickLaunch.exe "D:\Games\SilverPalaceGames\Silver Palace"
```

不带参数时依次尝试环境变量 `SILVERPALACE_DIR`、默认路径。

## 内容 / What it does

复现官方启动器与游戏之间的本地握手（共享内存 + `-Key` 参数 + 5 段 Ticket），
使游戏内 `LuaBoot/LuaApp.lua` 的 `DetectWindowsLauncher()` 校验通过，不再调用 `ExitGame()`。

- 不修改任何游戏文件
- 不绕过任何在线服务
- 无第三方运行时依赖（只用系统 `bcrypt.dll`）

详见 [README](https://github.com/WGecy/SilverPalaceQuickLaunch#readme) 与 [逆向分析全过程](https://github.com/WGecy/SilverPalaceQuickLaunch/blob/main/docs/ANALYSIS.md)。

仅供学习与逆向研究使用。