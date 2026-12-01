# `game1_org_cra.exe` 与 `game1_org.exe` 在 `Mai@KF.dll` 作用下的执行过程差异及补丁生效原因分析报告

- **分析日期**：2026-12-01
- **目标目录**：`(18禁ゲーム) 母性カノジョ -子宮 帰還編-  (PlayDRM)\BOSEI\data`
- **分析对象**：原版 `game1_org.exe`、补丁版 `game1_org_cra.exe`、补丁模块 `Mai@KF.dll`（对照参考 `bosei.exe`、`bosei_Packed2.exe.org`）
- **验证方式**：PE 静态结构解析 + Capstone 反汇编 + x32dbg MCP（`127.0.0.1:3000`）动态硬件断点跟踪 + 内存态无损对照验证（磁盘原始样本未作任何改写）

---

## 一、核心结论（为什么补丁生效）

`game1_org_cra.exe` 相对原版 `game1_org.exe` **仅修改了导入表中的 8 个字节**（将 `user32.dll!MessageBoxA` 改写为 `Mai@KF.dll!M0`），用于在进程启动的最早阶段（Windows 加载器解析 IAT 阶段）强制载入 `Mai@KF.dll`。

`Mai@KF.dll` 之所以能成功绕过 PlayDRM / Enigma Protector 保护并让 Kirikiri2 游戏本体正常解密启动，并非依赖单一“改跳转”或“改返回值”，而是由**五重环环相扣的运行时机制**共同构成完整因果闭环：

1. **导入表透明代理（维持原语义）**：`DllMain` 期间 `sub_1000BBF0` 读取导出槽 `M0` 的 `"MaiHook:user32.dll\0MessageBoxA"`，动态解析真实 `user32!MessageBoxA` 并在 `M0` 入口覆写 `E9 rel32` 跳转，保证原程序对 `MessageBoxA` 的调用不受影响。
2. **磁盘完整性自校验绕过（`ntdll!NtCreateFile` 重定向）**：由于 `game1_org_cra.exe` 的磁盘文件已改动 8 字节，Enigma 自校验读自身会失败。`Mai@KF.dll` 通过 `sub_10010E70` 钩住 `ntdll!NtCreateFile`，当目标打开 `<当前exe名>` 时**强制重定向为 `<当前exe名>.org`**，让 Enigma 读到未经修改的原版磁盘镜像并通过完整性检查。
   > **关键环境发现**：本目录内 `game1_org_cra.exe` 缺少配对的 `game1_org_cra.exe.org`（原版文件名为 `game1_org.exe` / `bosei_Packed2.exe.org`），导致直接运行 `game1_org_cra.exe` 时 `NtCreateFile` 返回 `STATUS_OBJECT_NAME_NOT_FOUND` → Enigma 完整性校验失败 → 尝试创建 Delphi 对话框窗类 `"TPUtilWindow"` 弹出 `Program integrity check failed.` → 被 `Mai@KF.dll` 的 `MyCreateWindowExA` 捕获并主动报 **`0x90053001`** 退出。仅在内存中将 `NtCreateFile` 重定向目标修正为同目录原版 `game1_org.exe`（**完全不修改 `0x111CD` 守卫**）后，`0x90053001` 从未触发，游戏完整解密并正常运行。
3. **VM 许可校验短路（Stage 2：`sub_1000FF50` / `sub_1000FE10`）**：`MyLoadStringA` 捕获 Enigma 解包在节 8（`base + 0x4E3000`）的内置 Delphi `MZP\0` 运行时模块后，挂钩 Enigma 两处 VM 入口（`RVA 0x5DE088` / `RVA 0x62CA54`），并**主动调用其导出函数 `EP_RegLoadAndCheckKey`**（置探测标志 `0x1010A278=1`）自动捕获许可校验 VM 令牌 **`0x8ED66033`**。随后 Enigma 正式校验授权进入令牌 `0x8ED66033` 时，回调将栈上返回续接地址替换为 10 字节堆桩 `mov eax, 1; jmp orig_cont`，使 Enigma 判定“已授权”，跳过 PlayDRM 激活窗口。
4. **32 字节 RC4 节解密密钥注入（Stage 1：`sub_100103C0` / `sub_1000EFA0` + `MyRegOpenKeyExA` / `sub_1000D4E0`）**：**这是补丁能够成功启动游戏的决定性密码学环节。** Enigma 仅通过 Stage 2 返回 `1` 并不足以运行游戏——因为游戏的 5 个核心 PE 节（`RVA 0x001000`、 `0x2B7000`、`0x2B8000`、`0x364000`、`0x40F000`）均使用 32 字节密钥的 RC4 加密，密钥格式为 `16B 每节盐值 || MD5(4B 票据 T)`。无合法注册表许可时，Enigma 默认以 `T = 0x00000000` 生成后 16 字节 **`f1d3ff8443297732862df21dc4e57262`**（精确等于 `MD5(00 00 00 00)`），解密结果全为乱码。`MyRegOpenKeyExA` 拦截 `HKCU\Software\PlayDRM\akabeesoft3\boseikanojo` 后调用 `sub_1000D4E0`，将 `M_S1` 槽 4 个 DWORD 异或还原出离线提取的真实游戏票据 **`T = 0x8F7BD02F`**；随后 `sub_1000EFA0` 在全部 5 次 `key_len == 0x20` 的 `RC4_KSA` 调用中，将密钥后 16 字节覆写为 **`MD5(2F D0 7B 8F) = 3afc8867f48a04063d8c6c947deb1d2c`**，5 个加密节全部精确还原为与未加壳 `bosei.exe` 一致的 Kirikiri2 代码与数据。
5. **Enigma API 仿真/字节窃取器短路（Stage 3：`sub_10010530` → `sub_1000FE00` + `ret`）**：在 5 个游戏节解密完成、即将移交游戏本体 OEP 之前，Enigma 调用 `RVA 0x5C58D8` 准备对 Kirikiri2 导入的 293 项 API（其中 279 项置仿真标志位）实施头部字节拷贝/仿真。实测其中第 133 项（`KERNEL32!CreateProcessW`）与第 239 项（`GDI32!EnumFontFamiliesExW`）入口已被 `Mai@KF.dll` 写入 `E9 rel32` 内联钩子。Stage 3 将 `RVA 0x5C58D8` 入口直接短路为空操作后 `ret`，既防止拷贝未重定位的 `E9` 跳转导致崩溃，也保持 `Mai@KF.dll` 的运行时钩子在游戏本体中持续生效。

---

## 二、样本静态基线与二进制差异

### 2.1 关键文件校验表

| 文件名 | 大小（字节） | SHA256（前 16 位 / 完整核验） | MD5 | 角色说明 |
|---|---:|---|---|---|
| `game1_org.exe` | 7,113,168 | `53e1fcc42e759f1d...` | `70df1040a1201f36e8bd141daea24312` | 原版 PlayDRM/Enigma 加壳程序（与 `bosei_Packed2.exe.org` 完全一致） |
| `bosei_Packed2.exe.org` | 7,113,168 | `53e1fcc42e759f1d...` | `70df1040a1201f36e8bd141daea24312` | 早期 MaiDrmBuster 自动生成的原始备份 |
| `game1_org_cra.exe` | 7,113,168 | `2ea266d3d3d2fd66...` | `fa86266e2a1f23491809428dc1dfc77c` | 补丁版加壳程序（与 `game1.exe` 完全一致） |
| `game1.exe` | 7,113,168 | `2ea266d3d3d2fd66...` | `fa86266e2a1f23491809428dc1dfc77c` | 同 `game1_org_cra.exe` |
| `Mai@KF.dll` | 719,872 | `51442eead6b464c5...` | `b632efe859c6c4f3946c43bc85bd25ef` | 补丁 DLL（独立补丁模式 `MaiPatch`） |
| `bosei.exe` | 3,875,840 | 未加壳 Kirikiri2 本体（EP RVA `0x2332E3`） | — | 用于对照验证解密后 `.text` 正确性 |

### 2.2 `game1_org.exe` vs `game1_org_cra.exe` 精确字节差异

两份 7,113,168 字节的可执行文件仅存在 **2 处、共 8 字节** 差异，均位于 `.data` 节的导入表字符串区：

| 文件偏移 | RVA | 长度 | 原版 `game1_org.exe` | 补丁版 `game1_org_cra.exe` | 语义变化 |
|---|---|---:|---|---|---|
| `0x4A88BD..0x4A88C2` | `0xC290BD` | 6B | `75 73 65 72 33 32` (`user32`) | `4D 61 69 40 4B 46` (`Mai@KF`) | 导入 DLL 名 `user32.dll` → `Mai@KF.dll` |
| `0x4A8993..0x4A8994` | `0xC29193` | 2B | `65 73` (`es`，来自 `MessageBoxA`) | `30 00` (`0\x00`，变为 `M0\x00`) | 导入函数名 `MessageBoxA` → `M0` |

两个 EXE 其余 7,113,160 字节（包括全部 PE 头、9 个节表、壳入口 `EP RVA = 0xE41634`、加密游戏节及 Enigma 运行时密文）**100% 相同**。

### 2.3 `Mai@KF.dll` 关键导出槽与配置数据

基于 `Mai@KF.dll`（默认 `ImageBase = 0x10000000`）：

| 符号 / 位置 | RVA | 文件偏移 | 静态内容与作用 |
|---|---:|---:|---|
| `M0` | `0x0025A0` | `0x0019A0` | `MaiHook:user32.dll\0MessageBoxA\0`，启动时由 `sub_1000BBF0` 覆写前 5 字节为 `E9 rel32` 跳转至真实 `user32!MessageBoxA` |
| `M_S0` | `0x006AA0` | `0x005EA0` | 328 字节（`0x148`）配置块：起始为 UTF-16 `L"MaiPatch"`（标识独立补丁模式）；偏移 `+0x100` (`[0x1010A230]`) = `0`；偏移 `+0x104` (`[0x1010A234]`) = `0`（选择 PlayDRM/Enigma 补丁分支）；偏移 `+0x127..+0x128`（文件 `0x5FC7..0x5FC8`）= `01 01`（开启 `EnumFontFamiliesExW` 字体钩子） |
| `M_S1` | `0x00A1D0` | `0x0095D0` | 16 字节掩码特征码：`07 0D E1 F1 03 39 77 B6 B3 08 32 A0 98 EC DF 68`（小端 4 DWORD：`F1E10D07`, `B6773903`, `A03208B3`, `68DFEC98`），全异或得 **`0x8F7BD02F`** |

---

## 三、`Mai@KF.dll` 初始化与钩子体系全景

`game1_org_cra.exe` 启动后，Windows 加载器在到达 EXE 入口点（`RVA 0xE41634`）之前即加载 `Mai@KF.dll` 并执行 `DllMain` → `sub_10011C20`。实测在 EXE 入口暂停时，以下初始化均已全部完成：

1. **提取当前进程文件名**（`0x10011CC0..0x10011D39`）：调用 `GetModuleFileNameW(NULL, ...)` 截取最后一个 `\`/`/` 后的文件名存入全局变量 `0x100AEF10`（本次动态实测为 `L"game1_org_cra.exe"`）。
2. **检测独立补丁模式**（`0x10011D44`）：调用 `sub_1000BD30` 检查 `M_S0` 是否为 `L"MaiPatch"`，命中后置 `dword [0x100AEF08] = 1`。
3. **修复 `M0..M15` 转发桩**（`0x10011D60` → `sub_1000BBF0`）：遍历 16 个导出槽指针表 `0x10058008`，命中 `"MaiHook:"` 前缀后 `LoadLibraryA("user32.dll")` + `GetProcAddress("MessageBoxA")`，调用 `VirtualProtect(..., PAGE_EXECUTE_READWRITE)` 将 `M0` 前 5 字节覆写为 `E9 rel32`。动态实测 `mai+0x25A0` 已变为 `E9 0B 2B EC 1A`（直接跳向 `user32!MessageBoxA`）。
4. **反调试快速退出守卫**（`0x10011DA6`）：调用 `KERNEL32!IsDebuggerPresent()`；若返回非 0 则直接 `return 0` **不安装任何钩子**（因此在未隐藏 PEB `BeingDebugged` 的调试器下，`Mai@KF.dll` 不会生效；本实验环境下 ScyllaHide 已隐藏 `BeingDebugged`，故正常进入钩子安装）。
5. **版本资源读取与配置复制**（`0x10011DC4..0x1001231C`）：解析主程序 `RT_VERSION (0x10)` 资源后，从 `M_S0` 复制 `0x148` 字节至 `0x1010A130`。
6. **安装 7 个 WinAPI 内联钩子**（`0x100123D4..0x100124F6`，由内联钩子引擎 `sub_10044060` 生成跳板）：

| 序号 | 被 Hook API | 回调地址（`Mai@KF.dll` RVA） | 跳板全局变量 | 作用与触发条件 |
|---:|---|---:|---:|---|
| 1 | `USER32!LoadStringA` | `0x112E0` (`MyLoadStringA`) | `0xB60AC` | **总触发器**：识别 Enigma 解包出的内置 `MZP\0` 模块并依次安装 Stage 1/2/3 三套运行时内联补丁 |
| 2 | `ADVAPI32!RegOpenKeyExA` | `0x11540` (`MyRegOpenKeyExA`) | `0xB60B4` | 拦截含 `"PlayDRM"` 的注册表路径（`Software\PlayDRM\akabeesoft3\boseikanojo`），触发 `sub_1000D4E0` 解掩码缓存 `T` |
| 3 | `KERNEL32!GetPrivateProfileStringW` | `0x11800` (`MyGetPrivateProfileStringW`) | `0xCA0E8` | 同上，拦截 INI 路径形式的 `"PlayDRM"` 读取 |
| 4 | `KERNEL32!CreateProcessW` | `0x11AC0` (`MyCreateProcessW`) | `0xCA114` | 若在 `0x100AEF04==0`（未触发 RC4 密钥注入）前试图重启自身，弹出配置错误提示 |
| 5 | `USER32!CreateWindowExA` | `0x11190` (`MyCreateWindowExA`) | `0xB2098` | **一次性故障哨兵**（标志 `0xB2094`）：若首个 ANSI 窗口类名为 `"TPUtilWindow"`，主动报 **`0x90053001`** 并 `ExitProcess(0)` |
| 6 | `GDI32!EnumFontFamiliesExW` | `0x02280` (`MyEnumFontFamiliesExW`) | `0xACCD4` | 受 `M_S0[0x128]==1` 启用，包装字体枚举回调 `0x100021E0`（非日区字体兼容） |
| 7 | `ntdll!NtCreateFile` | `0x10E70` (`MyNtCreateFile`) | `0xB1F8C` | 独立模式（`0xAEF08!=0`）必装：匹配末尾为 `0x100AEF10`（当前 EXE 名）的打开请求，强制重定向为 `<EXE名>.org` |

---

## 四、执行过程逐阶段差异对比（动态实证）

### 4.1 整体控制流分叉图

```mermaid
flowchart TD
    A["PE 启动加载"] --> B1["game1_org.exe: 仅加载系统 DLL"]
    A --> B2["game1_org_cra.exe: IAT 加载 Mai@KF.dll<br/>DllMain 修复 M0 并装 7 个 API Hook"]

    B1 --> C1["Enigma 壳解包节 8 (RVA 0x4E3000, MZP\\0)"]
    B2 --> C2["Enigma 壳解包节 8 (RVA 0x4E3000, MZP\\0)"]

    C1 --> D1["LoadStringA(hInst=节8) 正常放行"]
    C2 --> D2["MyLoadStringA 识别 MZ + in32 + EP_RegLoadAndCheckKey<br/>安装 Stage 1 (RC4) + Stage 2 (VM 探测 0x8ED66033) + Stage 3 (API 仿真短路)"]

    D1 --> E1["磁盘完整性自校验: NtCreateFile 打开原版 game1_org.exe -> 通过"]
    D2 --> E2["磁盘完整性自校验: NtCreateFile 打开 game1_org_cra.exe<br/>MyNtCreateFile 重定向至 .org 原版镜像"]

    E2 -->|".org 缺失 (本目录现状)"| F_ERR["NtCreateFile 返回 STATUS_OBJECT_NAME_NOT_FOUND<br/>Enigma 校验失败 -> CreateWindowExA('TPUtilWindow')<br/>-> MyCreateWindowExA 报 0x90053001 退出<br/>(若仅跳过 0x111CD 则弹出 Program integrity check failed.)"]
    E2 -->|".org 指向原版镜像"| F2["完整性校验通过"]

    E1 --> G1["RegOpenKeyExA(HKCU\\Software\\PlayDRM\\akabeesoft3\\boseikanojo)<br/>无合法许可 -> 授权校验失败"]
    F2 --> G2["Enigma 进入 VM 校验 (token 0x8ED66033)<br/>Stage 2 写入续接桩 mov eax,1; jmp orig_cont -> 授权通过"]

    G1 --> H1["CreateWindowExA('TPUtilWindow') 创建激活对话框<br/>16B RC4 生成 HWID 49A8E-EC310-FDFEA-B4527<br/>阻塞于 RVA 0x57723C 消息循环 (5 个游戏节保持高熵密文)"]

    G2 --> H2["MyRegOpenKeyExA 命中 PlayDRM -> sub_1000D4E0<br/>M_S1 四字异或得 T=0x8F7BD02F 并缓存"]
    H2 --> I2["Enigma VM (0x8ED6609C) 连续 5 次调用 32B RC4_KSA<br/>Stage 1 将每节密钥后 16B 从 MD5(0) 覆写为 MD5(0x8F7BD02F)<br/>5 个游戏 PE 节全部精确解密"]
    I2 --> J2["Enigma 调用 API 仿真器 (RVA 0x5C58D8, 293 项 API)<br/>Stage 3 短路为 noop + ret, 保护 CreateProcessW/EnumFontFamiliesExW 钩子"]
    J2 --> K2["跳转 Kirikiri2 游戏本体 OEP<br/>加载 KAGParser/layerEx*/d3d9.dll, 正常运行 (0xB2094==0)"]
```

### 4.2 原版 `game1_org.exe` 动态跟踪实证（基址 `0x00160000`）

在无断点干扰及 API 边界硬件断点两种模式下，原版 `game1_org.exe` 呈现以下完整路径：

1. **Delphi RTL 与节 8 初始化**：
   - `RegOpenKeyExA` 查询 `Software\Borland\Locales` / `Software\Borland\Delphi\Locales`（`ret RVA 0x6226BF..0x4E8BBF`）。
   - `LoadStringA(hInstance = 0x00643000 = base + 0x4E3000, uID = 0xFFD6...)` 连续调用数十次；读取 `0x00643000` 头部魔数为 **`4D 5A 50 00` (`MZP\0`)** 且前 `0x180` 字节含 `in32`（`0x32336E69`）。
2. **首次内部 RC4 与系统信息采集**：
   - `RC4_KSA (RVA 0x52F378)` 首次调用（`ret RVA 0x5D6BFF`），`key_len_byte = 16`（`key = 235ec968074ea7af52cb1fce4f16b23c`）。
   - `RegOpenKeyExA(HKLM, "Software\\Microsoft\\Windows NT\\CurrentVersion")`（`ret RVA 0x50AD67`）。
3. **PlayDRM 注册表查询失败 → 转入激活 UI 阻断**：
   - `RegOpenKeyExA(HKCU, "Software\\PlayDRM\\akabeesoft3\\boseikanojo")`（`ret RVA 0x50AD67`）：本机无有效授权记录。
   - 紧接着调用 **`CreateWindowExA(dwExStyle=0x80, lpClassName="TPUtilWindow", lpWindowName="")`**（`ret RVA 0x4EA980`），用于初始化 Delphi PlayDRM 激活窗口。
   - 随后连续 6 次调用 `RC4_KSA`（`ret RVA 0xB3E214`，`edx = 0x10`，`key = ecd4fd732ef853f9e34ea710d0cea4cb`，即产品 HWID 加密密钥），计算机器码 **`49A8E-EC310-FDFEA-B4527`** 并写入镜像内 `base + 0x600B44`（`0x00760B44`）。
4. **最终停滞状态**：
   - 主线程永久阻塞于 `win32u.dll+0x123C` ← `game1_org.exe+0x57723C`（Delphi `TApplication.HandleMessage`）← `game1_org.exe+0xB4275E` ← `game1_org.exe+0xC0CD67`。
   - **全程从未调用 32 字节 `RC4_KSA`（`edx == 0x20`），从未调用 `API_EMU (RVA 0x5C58D8)`**。
   - 游戏代码节 `sec0 (RVA 0x1000)` 内存前 4096 字节与磁盘偏移 `0x400` **逐字节相等**（`7fec2aeacf8d1392...`，香农熵 **7.956**），游戏本体从未解密。

### 4.3 补丁版 `game1_org_cra.exe` 对照实证（基址 `0x00470000`，`Mai@KF.dll` 基址 `0x5AE30000`）

#### 对照组 A：直接运行（无 `game1_org_cra.exe.org`，未改动 `0x111CD`）

| 顺序 | 命中事件 | 关键上下文 | 结果与因果 |
|---:|---|---|---|
| 0–2 | `MyNtCreateFile` 命中匹配 (`mai+0x10F34`) ×3 | 匹配路径 `\??\f:\...\bosei\data\game1_org_cra.exe`，准备改写为 `...game1_org_cra.exe.org` | 磁盘不存在 `.org`，底层 `NtCreateFile` 失败返回 `STATUS_OBJECT_NAME_NOT_FOUND` |
| 3 | `MyCreateWindowExA` (`mai+0x11190`) | `flag_B2094=0`, `lpClassName="TPUtilWindow"`, `ret RVA=0x4EA980`, `patched_modules_cnt=1`, `probe_token=0x8ED66033`, **`cached_T=0x0`** | `MyLoadStringA` 已完成三阶段补丁，但因自校验先于注册表查询失败，Enigma 尝试弹出 `Program integrity check failed.`，触发 `0x90053001` |

> **与历史日志的衔接说明**：此前若仅将 `mai+0x111CD` 的 `75 2F`（`jne`）改为 `EB 2F`（`jmp`），只是屏蔽了 `Mai@KF.dll` 对 `"TPUtilWindow"` 的主动告警 `0x90053001`，并没有修复缺失 `.org` 导致的 `NtCreateFile` 失败，因此 Enigma 随后便直接把底层错误窗口 `PlayDRM: Program integrity check failed.`（见 `patch-analysis/integrity-dialog.png`）弹了出来。

#### 对照组 B：提供等价 `.org` 原版映射（内存中将 `sub_10010E70` 目标指向同目录 `game1_org.exe`，**`0x111CD` 保持原版 `75 2F` 不变**）

| 顺序 | 命中断点 / 阶段 | 实测地址与寄存器 / 内存证据 | 因果作用 |
|---:|---|---|---|
| 启动前 | `DllMain` (`sub_10011C20`) | `0xAEF10 = L"game1_org_cra.exe"`, `0xAEF08 = 1`, `M0 = E9 0B 2B EC 1A` | 透明代理 `MessageBoxA` 并安装 7 个 API 钩子 |
| 阶段 0 | `MyLoadStringA` (`mai+0x112E0`) | 识别 `base+0x4E3000` (`0x00953000`, `MZP\0` + `in32` + `EP_RegLoadAndCheckKey`)，安装 Stage 1/2/3 并主动探测记录 `0x10A27C = 0x8ED66033` | 完成对 Enigma 运行时全部 4 处内联挂钩 |
| 阶段 1 | `MyNtCreateFile` (`mai+0x10E70`) | `game1_org_cra.exe` → `game1_org.exe`（原版未改 8B 镜像） | Enigma 磁盘完整性校验通过 |
| 阶段 2 | Stage 2 非探测命中 (`mai+0xFE66` / `0xFEDF`) | `token = 0x8ED66033`, `orig_cont = 0x7EF327D0` → 分配堆桩 `0x047D0000`: `B8 01 00 00 00 E9 C6 27 76 7A` (`mov eax, 1; jmp 0x7EF327D0`) | 劫持 Enigma 正式授权校验返回 `EAX=1`，彻底跳过 `"TPUtilWindow"` 注册弹窗 |
| 阶段 3 | `MyRegOpenKeyExA` → `sub_1000D4E0` (`mai+0xD4E0`) | 拦截 `Software\PlayDRM\akabeesoft3\boseikanojo`，提取 `record_name = "akabeesoft3/boseikanojo"`，`M_S1` 四字异或得 `0xAEEFC = 0x8F7BD02F`, `0xAEF00 = 1` | 还原并缓存离线游戏票据 `T` |
| 阶段 4 | Stage 1 回调 (`mai+0xEFA0`, `0xF054`/`0xF066`) ×**5 次** | Enigma VM (`RVA 0xB3CAFF`, token `0x8ED6609C`) 对 5 个加密节依次调用 32B `RC4_KSA`，回调将每次密钥后 16B 由 `MD5(0)` 覆写为 `MD5(0x8F7BD02F)` | 全部 5 个游戏 PE 节精确解密还原 |
| 阶段 5 | Stage 3 回调 (`mai+0xFE00`) ×**1 次** | 命中 `RVA 0x5C58D8`，参数为 `0x048EF00C`（293 项 API 表，279 项置仿真位），直接 `ret` 跳过 | 阻止 API 字节窃取，保护 `CreateProcessW`/`EnumFontFamiliesExW` 钩子 |
| 阶段 6 | 进入 Kirikiri2 本体正常运行 | 主线程进入 `game1_org_cra.exe+0x3A1A0` ← `0x39711`；进程加载 86 个模块（含 `KAGParser.dll`、13 个 `plugin\*.dll`、`d3d9.dll`、`nvd3dum.dll`）、46 个线程；`0xB2094 == 0`（`0x90053001` 从未触发） | 补丁完整生效，游戏成功启动 |

---

## 五、补丁生效机制的深度技术解析

### 5.1 机制一：`NtCreateFile` 影子文件重定向（为什么改了 EXE 却过得了自校验）

`Mai@KF.dll` 的 `sub_10010E70` 钩住 `ntdll!NtCreateFile`，逻辑如下：
1. 检查 `ObjectAttributes->ObjectName` 的字节长度是否不小于 `wcslen(0x100AEF10) * 2`；
2. 将 `ObjectName` 拷贝至堆缓冲 `[ebp-4]`，用 `wcsicmp` (`0x10043920`) 比较尾部是否与当前 EXE 文件名 `0x100AEF10` 一致；
3. 若匹配，则截去尾部并拼接 `<当前EXE名>` + `L".org"`（`0x1004B9A0`），构造临时 `UNICODE_STRING` 替换 `ObjectAttributes->ObjectName` 后调用原 `NtCreateFile`，返回前恢复原指针并**直接返回该次调用的 NTSTATUS（无回退逻辑）**。

因此，Enigma 的文件校验在读取当前可执行文件计算哈希/签名时，实际读到的是同目录下的原版备份 `<EXE>.org`，从而对 `game1_org_cra.exe` 磁盘上的 8 字节导入表修改“完全失明”。同时这也解释了为何直接重命名补丁版 EXE 而未同步配对 `<新名字>.org` 会必然导致 `0x90053001` / `Program integrity check failed.`。

### 5.2 机制二：`MyLoadStringA` 模块识别与三处运行时内联 Hook

Enigma 外壳先将受保护的 Delphi 保护运行时完整解包到节 8（`base + 0x4E3000`，大小 `0x742000`），该内存区本身是一个有效的 `MZP\0` PE 镜像，包含明文导出表（98 个 `EP_*` 导出函数，包括 `EP_RegLoadAndCheckKey`）。当 Delphi RTL 初始化首次调用 `LoadStringA(hInstance = base + 0x4E3000, ...)` 时，`MyLoadStringA` (`0x100112E0`) 满足全部 4 个条件：
1. `*(uint16_t*)hInstance == 0x5A4D` (`"MZ"`)；
2. `hInstance[0..0x17F]` 存在 `0x32336E69` (`"in32"`)；
3. 手写导出表遍历器 `sub_1000E940` 命中 Base64 动态解码出的 `"EP_RegLoadAndCheckKey"`（密串 `0x1004BAA0 = "RVBfUmVnTG9hZEFuZENoZWNrS2V5"`）；
4. `hInstance` 未登记于去重数组 `0x100B20A8`（计数 `0x100B60A8`）。

随后读取该模块 PE 头的 `SizeOfImage`（`0x742000`），在 `[base+0x4E3000, base+0xC25000)` 范围内依次执行三个扫描补丁器：

| 补丁器 | 扫描特征码 | 命中位置（节 8 偏移 / 主模块 RVA） | 写入的钩子桩结构 |
|---|---|---|---|
| **Stage 1** (`sub_100103C0`) | `53 56 57 55 81 C4 00 FF FF FF`（RC4 KSA 序言） | `0x4C378` / `RVA 0x52F378` | 15B 桩：`pushad; push eax; push ecx; push edx; call sub_1000EFA0; popad; jmp trampoline` |
| **Stage 2** (`sub_1000FF50`) | `60 9C B2 01 BE 00 00 00 00 8D BE ?? ?? ?? ?? 8D 3F`（VM 入口，2 处） | `0xFB088` / `RVA 0x5DE088`<br/>`0x149A54` / `RVA 0x62CA54` | 28B 桩：`pushad; pushfd; push esp; call sub_1000FE10; test eax,eax; jz orig; popfd; popad; pop eax; mov eax,1; ret` |
| **Stage 3** (`sub_10010530`) | `E8 ?? ?? ?? ?? 84 C0 0F 85 ?? ?? ?? ?? 8B 45 FC 8B 74 98 04` 后向回溯 `55 8B EC 83` | `0xE28D8` / `RVA 0x5C58D8` | 15B 桩：`pushad; push eax; push ecx; push edx; call sub_1000FE00; popad; ret`（直接短路返回） |

### 5.3 机制三：Stage 2 主动探测与 VM 续接劫持

`sub_1000FF50` 安装完两处 VM 钩子后，立即在尾部执行**自适应探测**：
1. 解码 `"EP_RegLoadAndCheckKey"` 并通过 `sub_1000E940` 取得其入口地址；
2. 置探测标志 `dword [0x1010A278] = 1` 并直接调用 `EP_RegLoadAndCheckKey()`；
3. 该函数进入 `VM_B` (`RVA 0x62CA54`)，触发 28B 桩回调 `sub_1000FE10(saved_esp)`；
4. `sub_1000FE10` 定位 `saved_esp + 0x24`（跨过 `pushad` 32B + `pushfd` 4B），读出栈顶 VM 令牌 **`0x8ED66033`** 记入 `dword [0x1010A27C]`，返回 `1` 使 28B 桩短路返回 `EAX=1`；
5. 探测返回后清零 `dword [0x1010A278] = 0`。

当 Enigma 主流程真正执行授权校验进入 `0x8ED66033` 时（非探测态 `0x1010A278 == 0` 且 `[saved_esp + 0x24] == 0x8ED66033`）：
- `sub_1000FE10` 从 `[saved_esp + 0x28]` 读出原续接地址（实测 `0x7EF327D0`）；
- `VirtualAlloc(PAGE_EXECUTE_READWRITE)` 分配 10 字节续接桩（实测 `0x047D0000`），写入：
  ```asm
  047D0000: B8 01 00 00 00   mov eax, 1
  047D0005: E9 C6 27 76 7A   jmp 0x7EF327D0
  ```
- 将栈槽 `[saved_esp + 0x28]` 覆写为 `0x047D0000` 并返回 `0`（放行 VM 正常执行完毕，保证 VM 内部状态与寄存器清理完整，仅在离开 VM 回到续接点前一刻强行将返回值置为 `EAX = 1`）。

### 5.4 机制四：Stage 1 32 字节 RC4 节解密密钥注入（实测全 5 节密码学闭环）

Enigma 原生 `RC4_KSA` (`RVA 0x52F378`) 使用 Delphi `register` 调用约定：`EAX = key_ptr`、`EDX = key_len`、`ECX = sbox_ptr`。Stage 1 的 15B 桩依次执行 `push eax; push ecx; push edx; call sub_1000EFA0`，因此在 `sub_1000EFA0` 中：
- `[ebp + 0x08]` = `key_len`（检查 `cmp [ebp+8], 0x20`）
- `[ebp + 0x0C]` = `sbox_ptr`
- `[ebp + 0x10]` = `key_ptr`

在 `game1_org_cra.exe` 的实际解密阶段，Enigma 的 VM 解密循环（`RVA 0xB3CAFF`，令牌 `0x8ED6609C`，栈上每节描述符步长 `0x50`）共触发 **5 次** `key_len == 0x20` 调用，与 EXE 节表中 `.rsrc` 之前的 **5 个非空加密节** 严格一一对应：

| 序号 | 目标节与 RVA（实测 VA @ base `0x470000`） | 32 字节密钥前 16B（每节固定盐值） | 注入前后 16B（未授权默认 `MD5(0x00000000)`） | 注入后后 16B（`MD5(0x8F7BD02F)`） | 解密前后香农熵（磁盘 → 内存） |
|---:|---|---|---|---|---|
| 1 | 节 0 `.text` (`RVA 0x001000`, `0x471000`) | `cf7807500c18e8a83da84e1932bd3037` | `f1d3ff8443297732862df21dc4e57262` | `3afc8867f48a04063d8c6c947deb1d2c` | `7.57 → 5.20` |
| 2 | 节 1 (`RVA 0x2B7000`, `0x727000`) | `fb7911afe8cd141689a5d3d7aedfc4cc` | `f1d3ff8443297732862df21dc4e57262` | `3afc8867f48a04063d8c6c947deb1d2c` | `6.71 → 4.22` |
| 3 | 节 2 `.rdata` (`RVA 0x2B8000`, `0x728000`) | `67169ef0048cdb2115cc9b5d6ad0ed31` | `f1d3ff8443297732862df21dc4e57262` | `3afc8867f48a04063d8c6c947deb1d2c` | `7.65 → 5.39` |
| 4 | 节 3 `.data` (`RVA 0x364000`, `0x7D4000`) | `13ba6b6c606ea412e1a71f99664b3697` | `f1d3ff8443297732862df21dc4e57262` | `3afc8867f48a04063d8c6c947deb1d2c` | `7.66 → 3.58` |
| 5 | 节 4 (`RVA 0x40F000`, `0x87F000`) | `ff10207efcd05b7fed046d3ca24c13f4` | `f1d3ff8443297732862df21dc4e57262` | `3afc8867f48a04063d8c6c947deb1d2c` | `7.60 → 0.00` |

**独立密码学与明文核验**：
- `MD5(00 00 00 00)` = `f1d3ff8443297732862df21dc4e57262`（证实无授权时 Enigma 以 0 作为票据派生密钥）。
- `M_S1` 4-DWORD 异或：`0xF1E10D07 ^ 0xB6773903 ^ 0xA03208B3 ^ 0x68DFEC98 = 0x8F7BD02F`（与 `mdb.mai` 记录 `akabeesoft3/boseikanojo` 完全一致）。
- `MD5(2F D0 7B 8F)` = `3afc8867f48a04063d8c6c947deb1d2c`。
- 解密后的节 0（`RVA 0x1000`）前 64 字节为：
  `c3 cc cc ... c7 01 5c 01 74 00 c3 cc ... 55 8b ec f6 45 08 01 56 8b f1 c7 06 5c 01 74 00 74 09 56 e8 50 cf 22 00 83 c4 04 8b c6 5e 5d c2`
  与未加壳的 `bosei.exe`（`ImageBase=0x400000`）节 0 `.always` 前 64 字节：
  `c3 cc cc ... c7 01 5c 01 6d 00 c3 cc ... 55 8b ec f6 45 08 01 56 8b f1 c7 06 5c 01 6d 00 74 09 56 e8 50 cf 22 00 83 c4 04 8b c6 5e 5d c2`
  **除基址重定位差值 `0x0074015C - 0x006D015C = +0x70000`（恰好等于 `0x470000 - 0x400000`）外，逐字节完全一致**。

这也直接证明了 **Stage 1 与 Stage 2 缺一不可**：
- 若只有 Stage 2（强制授权返回 `1`）而无 Stage 1，Enigma 将使用 `MD5(0)` 对 5 个节错误解密，跳转 OEP 后立即崩溃；
- 若只有 Stage 1（注入正确 `MD5(T)`）而无 Stage 2，Enigma 会像原版 `game1_org.exe` 一样卡在 PlayDRM 注册弹窗（`RVA 0x57723C`），根本无法进入 `0x8ED6609C` 的 5 节解密循环。

### 5.5 机制五：Stage 3 短路 Enigma API 仿真器（`RVA 0x5C58D8`）

反汇编 `RVA 0x5C58D8..0x5C5EDB` 确认，该函数接收一个 Delphi 动态数组（每项 12 字节 `{flags, api_va, extra}`），对所有满足 `flags & 2 != 0` 的系统 API 入口执行指令解码、头部字节拷贝至新分配的 `0x10000` RWX 块并追加混淆跳回桩（`push target; ret` 或 `push target^rnd; xor [esp], rnd; ret`），然后用新桩地址覆盖原表项。

在 `game1_org_cra.exe` 第 5 节解密完成后的瞬间，Stage 3 回调 `mai+0xFE00` 被命中，实测传入的动态数组（`0x048EF00C`）共有 **293** 项（长度在 `0x048EF008 = 0x125`），其中 **279** 项带有仿真标志位（`flags = 0x86`），且实测发现其中两项的入口首字节已是 `Mai@KF.dll` 的 `E9 rel32` 内联钩子：
- 索引 133：`0x761CD530`（`KERNEL32!CreateProcessW`），首 5 字节 `E9 8B 45 C7 E4` → `0x5AE41AC0` (`Mai@KF.dll!MyCreateProcessW`)
- 索引 239：`0x74CB5AE0`（`GDI32!EnumFontFamiliesExW`），首 5 字节 `E9 9B C7 17 E6` → `0x5AE32280` (`Mai@KF.dll!MyEnumFontFamiliesExW`)

`sub_10010530` 在 `RVA 0x5C58D8` 安装的桩尾部指令是 `0xC3`（`ret`，而非 `0xE9 jmp`），调用空函数 `sub_1000FE00` (`ret 0xC`) 后直接返回，彻底跳过这 279 项 API 字节窃取，避免了 `E9` 相对偏移拷贝错乱引发的崩溃，并保留了游戏运行期的全部 `Mai@KF.dll` API 钩子。

---

## 六、关键差异总对照表

| 维度 | 原版 `game1_org.exe` | 补丁版 `game1_org_cra.exe` + `Mai@KF.dll`（无配对 `.org`） | 补丁版 `game1_org_cra.exe` + `Mai@KF.dll`（含等价 `.org` 原版镜像） |
|---|---|---|---|
| 磁盘差异 | 基线（7,113,168B） | 导入表 8B 修改：`user32!MessageBoxA` → `Mai@KF!M0` | 同左（磁盘无额外改动，`.org` 为原版镜像） |
| `DllMain` 钩子安装 | 无 | 安装 7 个 API Hook，修复 `M0 → MessageBoxA` | 同左 |
| `LoadStringA` 触发 | 正常返回，Enigma 运行时无修改 | 识别节 8 (`MZP\0`)，装 Stage 1/2/3 并探测 `0x8ED66033` | 同左 |
| 磁盘自校验 (`NtCreateFile`) | 读自身原版 → 通过 | 重定向至不存在的 `game1_org_cra.exe.org` → **失败** | 重定向至原版镜像 → **通过** |
| 授权校验 (`EP_RegLoadAndCheckKey`) | 无注册表许可 → 失败 | 未到达（自校验已提前中断） | Stage 2 拦截 `0x8ED66033` 注入 `mov eax,1` → **通过** |
| 注册表查询 (`PlayDRM\...`) | 查询失败，进入激活弹窗 | 未到达（`cached_T = 0`） | `MyRegOpenKeyExA` 触发 `sub_1000D4E0` 解出 `T = 0x8F7BD02F` |
| `CreateWindowExA("TPUtilWindow")` | **被调用**（创建激活对话框） | **被调用**（准备弹完整性错误框 → 触发 **`0x90053001`**） | **从未调用**（`0xB2094 = 0`，不触发 `0x90053001`） |
| 32B `RC4_KSA`（5 节解密） | **0 次调用** | **0 次调用** | **5 次调用**，`MD5(0)` 全部替换为 `MD5(0x8F7BD02F)` |
| 5 个游戏 PE 节状态 | 保持高熵密文（`sec0` 熵 7.956） | 保持高熵密文 | 全部精确解密，与未加壳 `bosei.exe` 一致 |
| API 仿真器 (`RVA 0x5C58D8`) | 未到达 | 未到达 | 命中 1 次（293 项表），被 Stage 3 短路跳过 |
| 最终运行结果 | 卡死在 PlayDRM 注册窗口（`RVA 0x57723C`） | 报 `0x90053001` 退出（单补 `0x111CD` 则弹 `Program integrity check failed.`） | **成功进入 Kirikiri2 本体运行**（加载 `KAGParser.dll`/`d3d9.dll` 等 86 模块） |

---

## 七、调试与复现注意事项

1. **避免在 Enigma `VM_B` (`RVA 0x62CA54`) 内部长期挂硬件断点**：原版实测在 `VM_B` 挂条件硬件断点累计命中 3,163 次后，会触发 Enigma 内部保护告警弹窗 `The Enigma Protector: Internal Protection Error, please contact to author!`；改在 `Mai@KF.dll` 侧回调（`mai+0xFE66`/`0xFEDF`/`0xD4E0`/`0xEFA0`/`0xFE00`）设硬件断点可稳定、零干扰地完整复现全链路。
2. **关于本地运行 `game1_org_cra.exe`**：若需直接在当前目录脱离调试器正常启动 `game1_org_cra.exe`，仅需确保同目录存在与当前补丁版 EXE 同名加 `.org` 后缀的原版备份文件（即 `game1_org_cra.exe.org`，内容等同 `game1_org.exe`），无需修改 `Mai@KF.dll` 的 `0x111CD` 守卫字节。


## 八、实操指南：在 x32dbg 中手工下断观察 `0x8ED66033` 与 `EP_RegLoadAndCheckKey`

### 8.1 先理清关键关系（避免踩坑）

在 `game1_org.exe` / `game1_org_cra.exe` 的解码后 Enigma 运行时（节 8，`main + 0x4E3000`，大小 `0x742000`）中，**共有两处代码会把令牌 `0x8ED66033` 压入栈顶并进入 `VM_B` (`main + 0x62CA54`)**：

| 站点 | 相对节 8 偏移 | 相对主模块 RVA | 指令实测 | 何时执行 |
|---|---:|---:|---|---|
| **站点 1：导出函数 `EP_RegLoadAndCheckKey`** | `0x63D196` → `0x6481BC` | **`main + 0xB20196`** → `main + 0xB2B1BC` | `lea esp, [esp-4]; mov ah, ah; jmp main+0xB2B1BC` → `mov dword ptr [esp], 0x8ED66033` → 进入 `VM_B` | **原版不会自然调用**；仅在补丁版中由 `Mai@KF.dll!sub_1000FF50` 主动调用，用来动态探测令牌值 `0x8ED66033` |
| **站点 2：Enigma 内部许可校验直调点** | `0x6599AC` | **`main + 0xB3C9AC`** | `68 33 60 D6 8E` (`push 0x8ED66033`)<br/>`E9 9E 00 AF FF` (`jmp main+0x62CA54`) | **原版与补丁版在正式启动校验时都会命中此站点**（正是该调用决定是否放行解密 5 个游戏节） |

> **三个必须遵守的下断原则**：
> 1. **一律使用硬件执行断点（`bphws <addr>, x`），不要用 `F2` 软件断点（`INT3`）**：节 8 在 EXE 入口点（`main + 0xE41634`）尚未解压，软件断点会被解压覆盖，且可能触发 Enigma 代码完整性校验；硬件执行断点不受自解压覆盖影响。
> 2. **不要在 `VM_B` (`main + 0x62CA54`) 上挂条件硬件断点 `[esp]==8ED66033`**：`VM_B` 会先被其他 VM 块命中 3,163+ 次，会导致 Enigma 触发 `Internal Protection Error`；直接断在精确调用点 `main + 0xB3C9AC` 或 `Mai@KF.dll` 回调即可 **1 次精准命中、零反调试干扰**。
> 3. **确保 ScyllaHide 已隐藏 `IsDebuggerPresent`**：否则 `Mai@KF.dll` 会在 `DllMain` (`mai+0x11DA6`) 检测到调试器并直接返回，不会安装任何钩子。

---

### 8.2 场景一：在原版 `game1_org.exe` 中手工观察 `0x8ED66033`（验证原版真实返回 `EAX = 0`）

1. 用 x32dbg 打开 `game1_org.exe`，运行并停在**入口点**（`main + 0xE41634`，可通过 `Symbols` 面板或表达式 `mod.main()` 确认本轮主模块基址，例如 `0x00D60000`）。
2. 在 x32dbg 底部命令栏输入，对**内部校验直调点**下硬件执行断点：
   ```text
   bphws mod.main()+0xB3C9AC, x
   ```
   *(若想同时查看 `EP_RegLoadAndCheckKey` 导出体，可另加 `bphws mod.main()+0xB20196, x`，但原版正常流程不会命中该导出封装。)*
3. 按 **`F9`** 运行，几乎瞬间即会精准停在 **`mod.main()+0xB3C9AC`**（无任何中间误断）：
   - 反汇编窗口可见清晰的两条指令：
     ```asm
     push 0x8ED66033
     jmp  mod.main()+0x62CA54   ; VM_B 入口
     ```
   - 此时查看栈顶 **`[esp]`**（例如实测为 `0x7F8127D0`，低 16 位恒为 `0x27D0`），它就是本次 `0x8ED66033` 校验完成后的**返回续接地址**。
   - *(此时节 8 已完全解压，在反汇编窗口 `Ctrl+G` 输入 `mod.main()+0xB20196` 也可静态浏览 `EP_RegLoadAndCheckKey` 的变异入口及 `mod.main()+0xB2B1BC` 处的 `mov dword ptr [esp], 0x8ED66033`。)*
4. 观察原版校验返回值：在命令栏给当前栈顶续接地址下硬件执行断点：
   ```text
   bphws [esp], x
   ```
   *(实测中也可先删掉 `bphwc mod.main()+0xB3C9AC` 再按 `F9`)*
5. 按 **`F9`** 放行，调试器会停在续接地址（如 `0x7F8127D0`）：
   - 查看寄存器窗口，实测 **`EAX = 0x00000000`**（未授权失败），随后 Enigma 转入 `"TPUtilWindow"` 激活窗口流程。

---

### 8.3 场景二：在补丁版 `game1_org_cra.exe` + `Mai@KF.dll` 中完整观察探测与续接短路

> **前置准备**：请确保同目录存在与 `game1_org_cra.exe` 配对的 `game1_org_cra.exe.org`（直接复制一份 `game1_org.exe` 改名为 `game1_org_cra.exe.org` 即可），否则程序会在磁盘自校验阶段报 `0x90053001` 提前退出，无法到达“阶段 B”的正式校验。

用 x32dbg 打开 `game1_org_cra.exe` 并停在入口点（此时 `Mai@KF.dll` 已加载完 `DllMain`，可用 `mod.base("mai@kf.dll")` 取得本轮 DLL 基址，下文简写为 `mai`）。

#### 阶段 A：观察 `Mai@KF.dll` 主动探测 `EP_RegLoadAndCheckKey` 捕获 `0x8ED66033`

1. 在命令栏下两个硬件执行断点：
   ```text
   bphws mod.base("mai@kf.dll")+0x10386, x
   bphws mod.base("mai@kf.dll")+0xFE38, x
   ```
2. 按 **`F9`**，首先停在 **`mai+0x10386`**（位于 `sub_1000FF50` 尾部，紧接在 Stage 2 给 `VM_A`/`VM_B` 装完 28B 钩子之后）：
   - 反汇编可见：
     ```asm
     mai+0x10386: mov dword ptr [mai+0x10A278], 1   ; 置探测标志 = 1
     mai+0x10390: call dword ptr [ebp-0x130]        ; 主动调用 EP_RegLoadAndCheckKey()
     mai+0x10396: mov dword ptr [ebp-0x138], eax
     mai+0x1039C: mov dword ptr [mai+0x10A278], 0   ; 清探测标志 = 0
     ```
   - 查看数据窗口 `[ebp-0x130]`，其值精确等于 **`mod.main()+0xB20196`**（`EP_RegLoadAndCheckKey`）。在 `call dword ptr [ebp-0x130]` 处按 **`F7`** 即可单步跟入 `EP_RegLoadAndCheckKey`，亲眼看到它经 `main+0xB2B1BC` 将 `0x8ED66033` 压栈并跳入已被 Stage 2 挂钩的 `VM_B` (`main+0x62CA54`)。
3. 继续按 **`F9`**，停在 **`mai+0xFE38`**（`sub_1000FE10` 的探测分支，此时 `[mai+0x10A278] == 1`）：
   - 反汇编可见：
     ```asm
     mai+0xFE38: mov edx, dword ptr [ebp-0x14]      ; edx = saved_esp + 0x24
     mai+0xFE3B: mov eax, dword ptr [edx]           ; 读出 VM 令牌 -> EAX = 0x8ED66033
     mai+0xFE3D: mov dword ptr [mai+0x10A27C], eax  ; 记录捕获的许可令牌
     mai+0xFE42: mov eax, 1                         ; 返回 1 告知 28B 桩直接短路
     ```
   - 按两次 **`F8`** 后，即可看到 `EAX = 0x8ED66033` 被写入全局变量 `[mai+0x10A27C]`；继续单步回到 28B 桩，可见 `test eax, eax` 非零后直接执行 `popfd; popad; pop eax; mov eax, 1; ret`，在不执行原校验体的情况下直接把 `EAX=1` 返回给 `mai+0x10396`。

#### 阶段 B：观察正式校验时拦截 `0x8ED66033` 并改写续接点（真正生效点）

4. 清除阶段 A 的两个硬件断点，改下正式拦截断点（**全过程只命中 1 次，零干扰**）：
   ```text
   bphwc
   bphws mod.base("mai@kf.dll")+0xFE66, x
   bphws mod.base("mai@kf.dll")+0xFEDF, x
   ```
   *(可选：同时加上 `bphws mod.main()+0xB3C9AC, x`，就能先停在 Enigma 内部直调点 `push 0x8ED66033; jmp VM_B`，再按 `F9` 立即进入 `mai+0xFE66`，完整串起“Enigma 发起 → Mai@KF 截获”的因果顺序！)*
5. 按 **`F9`**，停在 **`mai+0xFE66`**（此时 `[mai+0x10A278] == 0` 且当前令牌匹配 `[mai+0x10A27C] == 0x8ED66033`）：
   - 查看 `[ebp-0x14]` 指向的两个 DWORD（数据窗口 `d [ebp-0x14]`）：
     - `+0x00`：**`0x8ED66033`**（当前 VM 令牌）
     - `+0x04`：**原始续接地址**（例如 `0x7EF327D0`，即 Enigma 内部校验完成后的返回点）
6. 按 **`F9`** 停在 **`mai+0xFEDF`**（`mov dword ptr [edx], eax` 执行前）：
   - 此时 **`EAX`** 是刚刚 `VirtualAlloc` 分配出来的 **10 字节续接桩地址**（如 `0x047D0000`）；
   - 在反汇编窗口 `Ctrl+G` 转到 `eax`，可直接看到刚写好的 10 字节代码：
     ```asm
     mov eax, 1           ; B8 01 00 00 00
     jmp <原始续接地址>   ; E9 rel32 -> 0x7EF327D0
     ```
   - `EDX` 指向保存原始续接地址的栈槽；按一次 **`F8`** 执行 `mov dword ptr [edx], eax` 后，栈槽已被替换为该 10 字节堆桩，随后 `sub_1000FE10` 返回 `0` 放行 VM 继续完整运行。

#### 阶段 C：终极现场对照——亲眼目睹原版 `EAX = 0` 被改写为 `EAX = 1`

7. 趁现在正停在 **`mai+0xFEDF`**，对当前 `EAX`（10 字节堆桩首地址）下硬件执行断点并清理旧断点：
   ```text
   bphwc
   bphws eax, x
   ```
8. 按 **`F9`** 放行，让 Enigma 的 `0x8ED66033` VM 完整跑完并从内部退出跳入 10 字节续接桩：
   - 调试器停在堆桩第一条指令 **`mov eax, 1`** **执行之前**！
   - 此时查看寄存器窗口，即可亲眼看到 **`EAX = 0x00000000`**（证明在无注册表许可下，VM 内部原版校验算出的真实结果依然是 `0` 失败）；
   - 按一次 **`F7`** 执行 `mov eax, 1`，寄存器变为 **`EAX = 0x00000001`**；
   - 再按一次 **`F7`** 执行 `jmp <原始续接地址>`，控制流带着伪造的 `EAX = 1` 返回 Enigma，顺利跳过激活弹窗进入后续 5 次 32B `RC4_KSA` 节解密！

---

### 8.4 常用 x32dbg 断点速查表

| 观察目标 | 适用样本 | x32dbg 命令栏一键指令 | 命中后重点查看 |
|---|---|---|---|
| Enigma 内部直调 `0x8ED66033` | 原版 / 补丁版 | `bphws mod.main()+0xB3C9AC, x` | `push 0x8ED66033; jmp VM_B`；`[esp]` 为续接地址 |
| 导出函数 `EP_RegLoadAndCheckKey` | 补丁版探测期 | `bphws mod.main()+0xB20196, x` | 经 `main+0xB2B1BC` 压入 `0x8ED66033` 进 `VM_B` |
| `Mai@KF` 发起主动探测 | 补丁版 | `bphws mod.base("mai@kf.dll")+0x10386, x` | `[ebp-0x130]` = `EP_RegLoadAndCheckKey` 地址 |
| 探测期捕获并写入 `0x8ED66033` | 补丁版 | `bphws mod.base("mai@kf.dll")+0xFE38, x` | `[edx] == 0x8ED66033` 写入 `[mai+0x10A27C]` |
| 正式校验匹配 `0x8ED66033` | 补丁版（需 `.org`） | `bphws mod.base("mai@kf.dll")+0xFE66, x` | `[[ebp-0x14]] == 0x8ED66033`，`+4` 为原始续接点 |
| 续接桩写入栈槽瞬间 | 补丁版（需 `.org`） | `bphws mod.base("mai@kf.dll")+0xFEDF, x` | `eax` = 10B 堆桩（`mov eax,1; jmp orig_cont`），在此 `bphws eax, x` 可抓 `EAX=0→1` |
