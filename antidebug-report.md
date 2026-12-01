# game1.exe 调试保护错误排查结果

## 结论

关闭 ScyllaHide 活跃配置中的 `PreventThreadCreation` 后，已连续两次从 x32dbg 启动游戏并进入正常游戏窗口，进程响应正常，没有出现 Internal Protection Error。原始 EXE 未修改，最终调试会话保持运行，断点清单为空。

有效变更仅为 `VMProtect x86/x64` 配置下 `PreventThreadCreation=1` → `PreventThreadCreation=0`，随后停止目标、卸载并重新加载 ScyllaHide 插件，再重新启动游戏。当前配置名称沿用原值；该名称不代表游戏使用 VMProtect，实际观察到 Enigma 保护运行时与其错误窗口。

## 范围与样本

授权和范围：[game1-antidebug-scope.md](game1-antidebug-scope.md)。目标为当前目录 `game1.exe`，x86 PE，磁盘大小 7113168 字节。本次加载基址 `00D90000`，壳入口 `01BD1634`（RVA `E41634`）。工具为当前 x32dbg、x32dbg MCP 和已安装 ScyllaHide。

## 证据与发现

| 证据 | 来源 / 复现 | 结果 | hash |
|---|---|---|---|
| E-01 | x32dbg MCP module_get_main / context_get_basic | 目标 game1.exe，停在壳入口；初始断点为空 | n/a，动态状态 |
| E-02 | module_get_imports；[初始记录](analysis-game1.md) | 17 项稀疏导入，包括动态解析、文件、注册表、GUI、COM 等；未见静态加密或注入 API | n/a，动态视图 |
| E-03 | 在 NtSetInformationThread 设硬件执行断点，读取 `[esp+8]` | 壳调用信息类 `11h`，即 ThreadHideFromDebugger；单独跳过该调用仍出现保护错误 | n/a，动态状态 |
| E-04 | user32.MessageBoxA 硬件断点和栈回溯 | 消息为 `Internal Protection Error, please contact to author!`；字符串 VA `01370CA4`，错误路径经 `0199CD62 → 01370EB8` 进入虚拟化代码 | n/a，动态状态 |
| E-05 | 原配置备份 scylla_hide.before-game1.ini | 活跃配置 VMProtect x86/x64，PreventThreadCreation=1 | n/a，本地配置备份 |
| E-06 | 将该选项改为 0，重载插件，启动游戏 | PID 47904：正常游戏标题，Responding=true，运行约半分钟后仍正常 | n/a，动态状态 |
| E-07 | 同一配置再执行 debug_restart，从入口继续运行 | PID 34104：正常游戏标题，Responding=true；后续再次读取仍正常，断点为空 | n/a，动态状态 |

| 发现 | 严重性 | 证据 | 置信度 | 位置 | 状态 |
|---|---|---|---|---|---|
| F-01：禁用线程创建拦截的配置可避免本次启动保护错误 | n/a_re | E-05～E-07 | 高，连续两次启动验证 | ScyllaHide 活跃配置 PreventThreadCreation | 已验证 |
| F-02：单独处理线程隐藏不足以解决本次错误 | n/a_re | E-03～E-04 | 高 | 壳初始化 | 已验证 |
| F-03：具体哪一次线程创建受拦截、以及哪个内部条件转入错误路径，尚未逐指令证明 | n/a_re | E-04～E-07 | 待分析 | Enigma 虚拟化初始化 | 未深入 |

PEB32 和 PEB64 的 BeingDebugged、NtGlobalFlag 抽样均已为零。TitanHide 日志提示无法打开驱动句柄，最终成功方案没有依赖 TitanHide 驱动。

## 可复现操作（P-01，solve）

1. 停止当前游戏调试会话。
2. 在 ScyllaHide 当前配置中关闭 `PreventThreadCreation`。本机活跃配置名称为 `VMProtect x86/x64`，配置位于 `E:\x64dbg_2026-05-27_12-11\release\x32\plugins\scylla_hide.ini`。
3. 让插件重新读取配置。本次在停止调试后执行以下 x32dbg 命令：

```text
plugunload ScyllaHideX64DBGPlugin
plugload ScyllaHideX64DBGPlugin
```

4. 重新打开原始 game1.exe，在壳入口继续运行。成功标准：显示正常游戏窗口、持续响应，不出现保护错误。

初始配置已备份到 `scylla_hide.before-game1.ini`。该选项属于共享的当前配置，会影响使用同一配置的其他调试目标；可按需改回并重载插件。

## 排查中排除的干扰

在会被壳改写的 NtQueryInformationProcess 入口设置软件断点，曾导致恢复旧操作码时破坏壳的新跳转。其表象为 `B8` 后跟本应属于 `E9` 跳转的位移，触发 WOW64 异常。这是本次分析引入的断点干扰，已通过清除断点和重新启动消除。

关闭所有断点、仅跳过 ThreadHideFromDebugger 仍会报错。正常启动后再附加的尝试超时，不能作为有效方案。临时测试进程已请求结束；最终有效会话是 PID 34104。

## 时间线（2026-11-19，本机时间）

- 初始：从壳入口观察解密存根和反调试 API。
- 中段：复现错误弹窗，区分软件断点干扰与原始保护错误；用户确认直接运行正常。
- 23:24：正常启动后附加测试超时，未采用。
- 后段：备份配置，只关闭 PreventThreadCreation，重载插件。
- 最终：PID 47904、34104 两次调试启动成功，保留后一次运行会话。

## 指标与验证边界

| 类型 | 值 | 上下文 | 置信度 |
|---|---|---|---|
| n/a | 无恶意指标结论 | 本任务是本地游戏调试兼容性排查 | n/a |

已验证启动和持续响应；未验证完整游戏流程、所有未来反调试检查或脱壳重建。结果不依赖修改游戏 EXE、删除报错弹窗调用或安装内核驱动。
