# `game1_org_cra.exe` 与 `game1_org.exe` 在 `Mai@KF.dll` 作用下的执行过程差异及补丁生效原因分析报告

- **分析日期**：2026-12-01（第十节于 2026-12-01 深夜追加）
- **目标目录**：`(18禁ゲーム) 母性カノジョ -子宮 帰還編-  (PlayDRM)\BOSEI\data`
- **分析对象**：原版 `game1_org.exe`、补丁版 `game1_org_cra.exe`、补丁模块 `Mai@KF.dll`（对照参考 `bosei.exe`、`bosei_Packed2.exe.org`）
- **验证方式**：PE 静态结构解析 + Capstone 反汇编 + x32dbg MCP（`127.0.0.1:3000`）动态硬件断点跟踪 + 内存态无损对照验证（磁盘原始样本未作任何改写）
- **当前目录文件对应关系**（2026-12-01 老师在 `question.txt` 中说明）：`game1_org1.exe` = 本报告中的原版 `game1_org.exe`；当前目录下的 `game1_org.exe` = 本报告中的补丁版 `game1_org_cra.exe`。阅读下文时请按此映射换算文件名。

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

> **补充（对应 `question.txt`）**：上述第 3 条只说明了"许可校验被短路"，没有回答"注册表真的读到数据时它怎么判断有效"。该问题已在**第十节**专项解答：许可数据不是明文票据，而是 `Key` 值里的**私有 Base32 文本记录**，需经"解码 → 前缀 CRC32 → RC4(内嵌产品密钥) → 载荷字段校验 → 取出 4 字节 `T`"整条链，`T` 才被用于派生 5 个节的 RC4 密钥；任何一步不成立 `T` 即为 `0`（`MD5(0) = f1d3ff84…`），加载器直接转入激活窗体，从不进入 5 节解密。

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

> **文件版本漂移记录（2026-12-01 23:30 复核）**：上表 `Mai@KF.dll` 的校验值对应 `patch-analysis/current-mai-baseline.dll`（SHA256 `51442eea…`）。当前目录下的 `Mai@KF.dll` 已被换成另一份构建：SHA256 `cc9db8a85f06d5be…`、MD5 `a0e5c93b650036b6be5c1ca2347fb64d`（修改时间 21:46），而 `F:\Gal\MaiDrmBuster_V0.66\Mai@KF.dll` 原始版为 SHA256 `73c3ea0cad91f29b…`、MD5 `0f3ec897d9a4357ea0423d290a954b97`。三份互不相同，引用本报告的地址/掩码结论时必须先确认用的是哪一份。第十节的全部实验都在**原版 EXE** 上完成，不依赖该 DLL 的具体构建。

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

---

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

---

## 九、深度问答：`0x8ED66033` 的本质与 32 字节 RC4 节解密密钥完整生成链

### 9.1 `0x8ED66033` 是常量吗？它是用来干什么的？

需要从**同一样本内**与**跨样本/跨游戏**两个维度精确区分：

1. **在当前样本（`game1_org.exe` / `game1_org_cra.exe`）内部：是写死在指令里的编译期静态常量**
   - 它直接硬编码在节 8 解码后的两处指令中：`main+0xB3C9AC`（`push 0x8ED66033; jmp VM_B`）与 `main+0xB2B1BC`（`EP_RegLoadAndCheckKey` 内部 `mov dword ptr [esp], 0x8ED66033`）。无论重启多少次、ASLR 基址如何变化，在本样本中它恒为 `0x8ED66033`。
2. **跨不同游戏或重新用 Enigma 加壳的构建：不是全局固定常量**
   - Enigma Protector 的 Token VM（`VM_B`，入口 `main+0x62CA54`）在每次加壳构建时，都会生成一个**每样本随机的 32 位异或掩码 `token_key`**，存放在 Loader 头结构 `loader+0x729D22`（`main+0xC0CD22`）处：
     - `+0x00`：`token_key = 0x8ED62B36`
     - `+0x04`：`table_rva = 0x70D22E`（`main+0xBF022E`，共 **29,373** 个 4 字节偏移表项，每项指向一条 72 字节的 VM 指令记录）
     - `+0x08`：`serialized_rva = 0x4C1000`（另一套模板 Switch VM 数据区）
3. **它具体用来干什么？（用途：VM 虚拟函数入口索引 / 初始 VPC）**
   - 当原生代码想要调用某个被 Enigma Token VM 保护的函数时，会先 `push <混淆令牌>` 再 `jmp VM_B`（`main+0x62CA54`）。
   - `VM_B` 保存完 CPU 寄存器上下文后，在 `main+0x62CAE9..0x62CAEC` 将栈上的令牌传入 VM 解释器 `main+0x628AD8`，解释器用 `token_key` 对其异或，还原出 **VM 指令表的真实起始索引（虚拟程序计数器 VPC）**：
     $$\text{VPC} = \text{0x8ED66033} \oplus \text{0x8ED62B36} = \text{0x4B05} \ (= 19205)$$
   - 随后解释器查表 `table[19205]`，定位到 `loader+0x661C4A`（首条 VM 指令 `op = 0x5A`），从这里开始逐条解释执行 **`EP_RegLoadAndCheckKey`（注册/许可校验逻辑）的虚拟化函数体**。
   - **对照示例**：后文触发 5 次 RC4 节解密的循环同样通过 `VM_B` 进入，其硬编码令牌为 `0x8ED6609C`，异或解码为 `0x8ED6609C ^ 0x8ED62B36 = 0x4BAA`（第 `19370` 条，位于 `loader+0x6D9592`）。
4. **这也解释了 `Mai@KF.dll` 为何必须做“主动探测”**
   - 因为换一个游戏或重新加壳后，`token_key` 与 Token 表中的索引都会变化，`0x8ED66033` 也会随之改变，无法写死在 `Mai@KF.dll` 里。
   - 但导出表中的符号名 `"EP_RegLoadAndCheckKey"` 在不同 PlayDRM 游戏中是固定的，因此 `Mai@KF.dll` 在 `sub_1000FF50` 里先按名称找到 `EP_RegLoadAndCheckKey` 并主动调用一次，让它自己把当前样本专属的令牌 `0x8ED66033` 送到 `VM_B` 钩子里并记录下来，从而做到**跨游戏通用**。

---

### 9.2 32 字节 RC4 节解密密钥的完整生成方式（含前 16B 盐值来源）

Enigma 解密 5 个加密游戏节（`sec[0]..sec[4]`）时，传给 `RC4_KSA` (`main+0x52F378`) 的 32 字节密钥并非整体随机，也非由单一哈希算得，而是由**两个独立来源的 16 字节拼接而成**（结构上还预留了可选的第三段 16 字节机器绑定后缀，但本样本未启用）：

$$\text{RC4\_Key}_{32\text{B}} = \underbrace{\text{Seed}_{16\text{B}}(\text{每节独立盐值})}_{\text{key}[0..15]} \ \Big\|\ \underbrace{\text{MD5}(\text{Ticket}_{4\text{B, LE}})}_{\text{key}[16..31]}$$

下面按完整数据流拆解前后两段 16 字节的精确来历：

#### 第一部分：前 16 字节盐值（如 `cf7807500c18e8a83da84e1932bd3037`）是怎么来的？

**结论**：它**不是**运行时靠某种特征或算法临时算出来的，而是 **Enigma Protector 在离线加壳打包阶段，为每个受保护 PE 节各自随机生成的 16 字节独立盐值（seed）**，被打包在 PE 末尾的加密元数据块 `metadata` 中；运行时由 Enigma Loader 先靠 **PE 前 6 节原始密文的 MD5 异或**自举解开 `metadata`，再从 80 字节节描述符数组中直接读取出来。

完整还原链路（已用 `game1_org.exe` 离线逐字节复算通过）：

1. **定位元数据块 `metadata`**：
   - 入口壳 Layer 3（`RVA 0xE41AE9`）将固定偏移 `RVA 0xE41C01`（文件偏移 `0x6C1401`）压栈传给 Loader。
   - 读取其 28 字节头部：
     - `+0x00`：`count = 6`（参与密钥派生的前 6 个 PE 节）
     - `+0x04`：`packed_size = 0x5870`（22,640 字节密文）
     - `+0x08`：`expected = 0xF980`（63,872 字节明文）
     - `+0x0C..+0x1B`：密文 MD5 = `44d6e6a7134db3dc625409c9ddabde5a`（先校验密文完整性）
2. **用前 6 个 PE 节原始字节的 MD5 异或派生 `metadata` 解密密钥**：
   - Loader 遍历节表前 6 个非共享节（`sec[0]..sec[5]`），对每个节在磁盘上的原始加密数据分别求 MD5，再将 6 个 16 字节 MD5 逐字节 XOR：

| 节索引 | RVA | 文件偏移 | 原始大小 | 该节原始密文 MD5 |
|---:|---:|---:|---:|---|
| `sec[0]` | `0x001000` | `0x000400` | `0x10A400` | `26e36270884b23816cae60d8bda33826` |
| `sec[1]` | `0x2B7000` | `0x10A800` | `0x000200` | `ed5731b5d475ad07a209a1194111d414` |
| `sec[2]` | `0x2B8000` | `0x10AA00` | `0x03C800` | `f9f406723b8dabbc8b1e3a4ac936b487` |
| `sec[3]` | `0x364000` | `0x147200` | `0x004600` | `fc95915f0dc87169c73b9f3be4e40579` |
| `sec[4]` | `0x40F000` | `0x14B800` | `0x005400` | `39968159e23541f839c972e6728ead8e` |
| `sec[5]` | `0x46D000` | `0x150C00` | `0x000000` | `d41d8cd98f00b204e9800998ecf8427e` *(空串 MD5)* |
| **全部 XOR** | — | — | — | **`235ec968074ea7af52cb1fce4f16b23c`** |

   - *(对照印证：该值与第四节 4.2 在 `game1_org.exe` 动态跟踪 `step 6` 于 `RC4_KSA` 抓到的首个 16 字节密钥 `235ec968074ea7af52cb1fce4f16b23c` 逐字节一致！)*
3. **解密解压 `metadata`，直接取出 80 字节节描述符中的 16 字节盐值**：
   - 以 `235ec968074ea7af52cb1fce4f16b23c` 对 `metadata+28`（`0x5870`B）做 RC4 解密，再做 Enigma LZ 解压得到 `0xF980` 字节明文 `plain`（`plain[0x00..0x0F]` = `03d6c6e26ce982272b7dc7f7d6ceef7c` == `MD5(plain[0x10..])`）。
   - `plain+0x18` 为节描述符数量 `6`，紧接着 `plain+0x1C` 起存放 **6 条连续的 80 字节（`0x50`B）节描述符数组**（运行时即拷贝至堆上，这也是我们在 5.4 节动态观察到栈上描述符指针每次步进 `+0x50` 的原因）。
   - 每条 80 字节描述符的精确布局如下（以 `Descriptor[0]` 即 `plain+0x1C..0x6B` 为例）：

| 描述符内偏移 | 长度 | `Descriptor[0]` 实测值 | 含义 |
|---|---:|---|---|
| `+0x00` | 1B | `0x01` | `enabled`（是否启用解密/解压） |
| `+0x04` | 4B | `0x0000000F` | `flags`：`bit0(1)=LZ 压缩`, `bit2(4)=E8/E9/FF25 分支滤波`, `bit3(8)=RC4 加密` |
| `+0x08` | 4B | `0x0010A25A` | `packed_size`（节内密文长度） |
| `+0x0C` | 4B | `0x002B5C00` | `expanded_size`（解压还原后的明文长度） |
| `+0x10` | 4B | `0x00001000` | 目标节 `RVA`（`.text`） |
| **`+0x14..+0x23`** | **16B** | **`cf7807500c18e8a83da84e1932bd3037`** | **该节专属 16 字节盐值 `seed`（即 `plain+0x30..0x3F`）** |
| `+0x24` | 4B | `0x60000020` | 原始节属性 `Characteristics` |
| `+0x3C` | 4B | `0x7965C7FE` | RC4 解密后、LZ 解压前字节流的 **CRC32 校验和** |

   - 同理，`Descriptor[1..4]` 在 `plain + 0x1C + i*0x50 + 0x14` 处分别直接存放着 `fb7911af...`、`67169ef0...`、`13ba6b6c...`、`ff10207e...`。

#### 第二部分：后 16 字节密钥（`MD5(T)`）是如何拼接进去的？

在解密循环（Token `0x8ED6609C`）中，对每一个 `flags & 8 != 0` 的加密节，Enigma 按以下固定步骤在栈上拼出最终密钥缓冲：

1. **写入前 16 字节**：从当前节的 80 字节描述符 `+0x14` 复制 16 字节 `seed` 到栈缓冲 `key[0..15]`，置 `key_len = 16`。
2. **追加注册/PlayDRM 票据摘要（后 16 字节）**：检查配置标志 `ctx[0x686]` / `ctx[0x687]`（本样本均为 `1`），对内存中的 4 字节小端票据 `T` 计算 MD5 并复制到 `key[16..31]`，令 `key_len += 16`（变为 `0x20` = 32 字节）：
   - **正版已激活状态**：Enigma 从 `HKCU\Software\PlayDRM\akabeesoft3\boseikanojo` 验证并解出 4 字节票据 **`T = 0x8F7BD02F`**（小端字节 `2F D0 7B 8F`），算得 `MD5(2F D0 7B 8F) = 3afc8867f48a04063d8c6c947deb1d2c` 拼入 `key[16..31]`；
   - **无授权原版状态**（或仅有 Stage 2 跳过校验、未注入票据时）：4 字节票据保持默认初值 **`T = 0x00000000`**（小端字节 `00 00 00 00`），算得 `MD5(00 00 00 00) = f1d3ff8443297732862df21dc4e57262` 拼入 `key[16..31]`；
   - **`Mai@KF.dll` 补丁状态**：先由 `MyRegOpenKeyExA` → `sub_1000D4E0` 将 `M_S1` 槽 4 个 DWORD 异或还原出离线保存的 **`T = 0x8F7BD02F`** 缓存于 `dword [mai+0xAEEFC]`；随后当 Enigma 以 `key_len == 0x20` 调用 `RC4_KSA` 时，Stage 1 回调 `sub_1000EFA0` 在 `RC4_KSA` 真正初始化 S-box 前，将 `key[16..31]` 里的 `MD5(0)` 原地覆写为 `MD5(0x8F7BD02F)`。
3. **可选机器绑定后缀（第 33..48 字节，本样本未启用）**：Enigma 接着检查 `ctx[0x6F0]`（机器绑定节密钥标志）；若为 `1`，还会追加 16 字节本机硬件摘要使密钥变为 48 字节。本样本实测 **`ctx[0x6F0] == 0`**，直接跳过此步，最终以 32 字节密钥完成 RC4 解密、CRC32 校验、Enigma LZ 解压及 `E8/E9/FF25` 分支逆滤波，精确还原出原始 Kirikiri2 节数据。

#### 完整密钥派生全景图

```mermaid
flowchart LR
    S["磁盘前 6 节原始密文<br/>sec[0]..sec[5]"] -->|"各节求 MD5 后逐字节 XOR"| MK["metadata 16B RC4 密钥<br/>235ec968074ea7af52cb1fce4f16b23c"]
    MK -->|"RC4 解密 + Enigma LZ 解压<br/>RVA 0xE41C01 (0x5870B → 0xF980B)"| PL["明文配置 plain<br/>+0x1C 起为 6×80B 节描述符"]
    PL -->|"Descriptor[i] + 0x14 (16B)"| K1["RC4 密钥前 16 字节 (seed)<br/>例 sec[0]: cf7807500c18e8a83da84e1932bd3037"]

    T0["无授权默认 T = 0x00000000"] -->|"MD5(00 00 00 00)"| K2A["Enigma 默认后 16B<br/>f1d3ff8443297732862df21dc4e57262"]
    M1["Mai@KF.dll M_S1 槽 (16B)<br/>F1E10D07^B6773903^A03208B3^68DFEC98"] -->|"4-DWORD XOR 还原<br/>T = 0x8F7BD02F"| T1["真实票据 T = 0x8F7BD02F"]
    T1 -->|"MD5(2F D0 7B 8F)"| K2B["Stage 1 注入后 16B<br/>3afc8867f48a04063d8c6c947deb1d2c"]

    K1 --> K32["最终 32 字节 RC4 密钥<br/>key[0..15] || key[16..31]"]
    K2A -.->|"在 RC4_KSA 入口被 sub_1000EFA0 覆写"| K2B
    K2B --> K32
    K32 -->|"RC4 解密 → CRC32 校验 → LZ 解压 → 分支逆滤波"| OUT["5 个游戏节完全还原<br/>(与未加壳 bosei.exe 一致)"]
```

---

## 十、注册表数据"读到了"之后：授权有效性的判定链

> **本节回答 ：假如 `RegOpenKeyExA(HKCU, "Software\PlayDRM\akabeesoft3\boseikanojo")` 确实读到了某些数据，它如何检验授权是否有效？
>
> **样本对应关系**：以下`game1_org1.exe` = 本报告中的原版 `game1_org.exe`；当前目录下的 `game1_org.exe` = 本报告中的补丁版 `game1_org_cra.exe`。本节全部动态实验都在**原版** `game1_org1.exe` 上进行，加载基址 `0x008D0000`，未对磁盘样本做任何改写。

### 10.1 

**它不是"把读到的字节和某个常量比一比"，而是"能不能从这份数据里解出一张有效的票据 `T`"。**

注册表里存的是一段 **Base32 文本形式的许可记录**（值名为 `Key`）。Enigma 先用本项目私有的 Base32 解码（RVA `0x52ECE4`）把它还原成二进制记录，再走"**前缀 CRC32 校验 → 内嵌产品密钥 RC4 解密 → 载荷字段校验（产品/硬件绑定）→ 取出 4 字节 `T`**"这条链。任何一步不成立，`T` 就保持默认值 `0`，加载器按"未授权"处理：不进入 5 个加密节的解密循环，转去弹 `EnigmaProtectorLoaderRegistrationForm`（Caption = `PlayDRM`）。

`T` 本身不是"通行证"，它只是**密钥材料**：`MD5(T)` 会拼成 5 个游戏节 32 字节 RC4 密钥的后 16 字节。所以"授权有效"的最终检验点其实落在**节解密后的 CRC32** 上——`T` 错了，5 个节的明文过不了描述符 `+0x3C` 的 CRC32，壳自己就会判定数据被篡改（这也是"改 8 字节导入表但不同步提供 `.org`"时那句 `Program integrity check failed.` 的同源判据）。

### 10.2 已实证：读取点、访问方式与读取的值

在 `game1_org1.exe(未补丁版)` 上对 `kernelbase!RegOpenKeyExA` 下断，逐次记录 `(hKey, lpSubKey, samDesired)`，命中序列如下（序号从 0 起，序号 10 的这一次即目标键）：

| 序 | 返回地址 | RVA | hKey | 子键 | samDesired |
|---:|---|---|---|---|---|
| 0–5 | `0x00EF26BF` / `0x00DB8B83` 等 | `0x6226BF` / `0x4E8B83` | HKCU/HKLM | `Software\Borland\Locales`、`Software\Borland\Delphi\Locales` | `0x000F0019` |
| 6–7 | `0x75E645A3` / `0x75B5EB33` | 系统 DLL | — | `Software`、`Software\Microsoft\Rpc`（系统侧，与本判定无关） | — |
| 8 | `0x00DDAD67` | `0x50AD67` | HKLM | `Software\Microsoft\Windows NT\CurrentVersion` | `0x00020119` |
| 9 | `0x75E645A3` | `0x755945A3`（系统 DLL） | HKLM | `SYSTEM\CurrentControlSet\Services\NTice\`（SoftICE 反调试探测） | `0x02000000` |
| **10** | **`0x00DDAD67`** | **`0x50AD67`** | **HKCU** | **`Software\PlayDRM\akabeesoft3\boseikanojo`** | **`0x00020019`（KEY_READ）** |

- 该调用位于 Enigma 自解包出的 Delphi 运行时模块（节 8，`main + 0x4E3000`）内部，`0x50AD67` 是 `TRegistry.OpenKey` 的返回点；调用它的上层栈帧落在 `main + 0xB3C100 / 0xB3C9BC`，即**被虚拟化的许可校验函数 `EP_RegLoadAndCheckKey`（VM 令牌 `0x8ED66033`）内部**。这与第五节"Stage 2 拦截 `0x8ED66033`"完全对得上：Stage 2 之所以只要把该 VM 的返回值改成 `1` 就能跳过激活，正是因为它跳过的是这整条许可判定链。
- 键打开后会读两个值（均先做"取长度"探测，`lpData = NULL`）：

| 值名 | 观测 | 说明 |
|---|---|---|
| `Key` | `ret = +0x50AFFB`，`RegQueryValueExA` 返回 `EAX = 0` | Enigma 注册信息的标准槽位，存放**许可文本**（本报告推论其为 Base32 记录） |
| `CN1rtzKacUSbChspK1mZFk`<br>`CQxzTrnSvo=C70xfWdg7ZN` | `ret = +0xB3CCB1`（VM 侧），两次运行**值名不同** | 每次运行重新派生的临时令牌名（含 `=`，base64 字符集），不是磁盘上可预置的固定槽位 |

> 注：两次运行分别得到 `CN1rtzKacUSbChspK1mZFk`（22 字符）与 `CQxzTrnSvo=C70xfWdg7ZN`（22 字符），说明这个名字由运行时数据派生，**不能靠预先创建同名值来"喂"许可**。真正需要填充的是 `Key`。

### 10.3 已实证：许可文本用的是**项目私有 Base32**，不是普通十六进制

在节 8 转储中定位到一对编解码器，并已用 Python 完整复现：

| 位置 | 作用 | 字符表 |
|---|---|---|
| RVA `0x52ECE4` | **解码器**（许可文本 → 二进制） | `ABCDEFGHJKLMNPQRSTUVWXYZ23456789`（RVA `0x52EDE9`），分隔符集 `-`、空格、`\t`、`\r`、`\n` |
| RVA `0x52F1D0` | 编码器（机器码用） | `ABCDEF1234567890`（RVA `0x52F1D0`），同样忽略 `-`/空白 |

解码器的关键行为（反汇编 `0x52ECE4..0x52EDDD` 逐条确认）：

1. 从字符串**末尾往前**逐字符扫描（`mov dl,[edx+ebx-1]`，`dec ebx` 循环）；
2. 每个字符在 `0x52EDE9` 字符表里查序号（`Pos`，命中失败或 >`0x1F` 直接跳过该字符）；
3. `shl ax, cl; or di, ax` 后 `shift += 5`，累计满 8 位就吐出一个字节（`and dl,0FFh` 后追加到结果串），再把余量右移 8 位；
4. 扫完后若仍有残余位且非零，再补一个字节。

这就是典型的 **5 bit/字符、LSB 优先、从串尾反向累积** 的 Base32。用这段逻辑对已复现的机器码做交叉验证可闭环：

```text
机器码 49A8E-EC310-FDFEA-B4527  --(ABCDEF1234567890 十六进制解码)-->  9E 0D 44 28 6F 53 54 01 9A 7C
                                                                    └CRC16┘└──── RC4(K,P) ────┘
```

与第九节 9.2 的机器码构造 `LE16(CRC32(P)) || RC4(K16,P)` 逐字节一致。**同一份代码里，机器码用"十六进制字符表 + CRC16 前缀 + RC4 外壳"封装，许可文本用"Base32 字符表"封装**——两套文本编码、同一套密码学骨架。

### 10.4 已实证：格式不对的数据，根本不进入密码学环节

为了验证"读到数据 ≠ 通过校验"，向 `HKCU\Software\PlayDRM\akabeesoft3\boseikanojo` 依次写入 4 种候选载荷，并在 `CRC32 (RVA 0x52E83C)`、`RC4_KSA (RVA 0x52F378)` 上下硬件断点，记录每一次调用的入参：

| 实验 | 写入位置 / 形态 | 观测结果 |
|---|---|---|
| A | 默认值（无名值），`REG_BINARY`，4 字节 `2F D0 7B 8F`（真实票据 `T`） | `Key` 长度探测后即放弃；**对这份数据零次 CRC32/RC4**；5 个节的 32B `RC4_KSA` **0 次**；仍然弹注册窗体 |
| B | 默认值，`REG_BINARY`，64 字节 `AB` | 同上，零次密码学调用 |
| C | 默认值 / `Key`，`REG_SZ`，`AAAAA-AAAAA-AAAAA-AAAAA` | 同上；仅在窗体里反复生成机器码（`CRC32(8B) + RC4_KSA(16B, ecd4fd73…)` 成对出现 6 次） |
| D | `Key`，`REG_SZ`，123 字符合法 Base32（64 字节 `0x41` 的编码） | 同上，仍然零次针对该数据的 CRC32/RC4 |

结论很硬：**只把 `T` 明文塞进注册表是无效的**。`T` 只是许可记录解出来的"内容物"，记录本身必须满足私有 Base32 文本 + 内层封装（CRC 前缀 + RC4）的格式；格式不成立时，代码在进入任何哈希/解密之前就 return，`T` 保持 `0`。

> 顺带印证：窗体出现后机器码生成仍在跑（`CRC32(P=8B)` → `RC4_KSA(key=ecd4fd73…, 16B)`），说明"算机器码给用户看"与"验许可"是两条独立路径，未授权时前者照常工作。

### 10.5 判定链全景（结论）

```mermaid
flowchart TD
    A["RegOpenKeyExA(HKCU, Software\\PlayDRM\\akabeesoft3\\boseikanojo, KEY_READ)<br/>ret RVA 0x50AD67"] --> B["RegQueryValueExA(\"Key\") 取长度"]
    B -->|"值不存在 / 长度不符"| Z["T 保持 0"]
    B -->|"读到文本"| C["私有 Base32 解码 (RVA 0x52ECE4)<br/>忽略 - 与空白，5bit LSB，从串尾反向"]
    C -->|"字符越界 / 长度畸形"| Z
    C --> D["二进制记录 = [LE16(CRC32(载荷))] || RC4(构建内嵌产品密钥, 载荷)"]
    D -->|"① 前缀 CRC32 不符"| Z
    D --> E["② RC4 解密得到载荷"]
    E -->|"③ 产品/版本/硬件绑定字段不符"| Z
    E --> F["④ 取出 4 字节票据 T"]
    F --> G{"T == 0 ?"}
    G -->|"是"| Z2["按未授权处理：<br/>密钥后半段用 MD5(00 00 00 00) = f1d3ff84…<br/>不进入 5 节解密，弹注册窗体"]
    G -->|"否"| H["MD5(T) = 32B RC4 密钥的后 16 字节<br/>(如 T=8F7BD02F → 3afc8867…)"]
    H --> I["5 次 32B RC4_KSA 解密 5 个游戏节"]
    I --> J["逐节校验描述符 +0x3C 的 CRC32"]
    J -->|"不符"| Z3["Program integrity check failed.<br/>(或 0x90053001 哨兵)"]
    J -->|"相符"| K["移交 Kirikiri2 OEP，正常启动"]
```

**证据强度分级**（避免把推断当实证）：

| 环节 | 状态 | 依据 |
|---|---|---|
| 注册表路径 / `KEY_READ` / 调用点 RVA | ✅ 实证 | 本轮 `RegOpenKeyExA` 断点序列，序号 10 命中 |
| 值名 `Key` 被读取（先取长度，`EAX=0`） | ✅ 实证 | 本轮 `RegQueryValueExA` 记录，`ret=+0x50AFFB` |
| 每次运行变化的派生值名 | ✅ 实证 | 两轮分别得到两个不同的 22 字符名字 |
| 私有 Base32 解码器（含字符表、反向累积） | ✅ 实证 | 反汇编 `0x52ECE4` + Python 复现往返一致 |
| 机器码十六进制编解码 + `LE16(CRC32)\|\|RC4` 封装 | ✅ 实证 | 第十节 10.3 交叉验证；hwid 报告已完整复现 |
| 乱写数据不触发任何 CRC32/RC4 | ✅ 实证 | 实验 A–D，四组均零调用 |
| 记录内层 = CRC 前缀 + RC4(产品密钥) + 载荷字段 | 🟡 高置信推断 | 与同一样本内已复现的机器码封装完全同构；本轮未取得真实授权记录，无法直接观测该层 |
| `T → MD5(T) → 32B RC4 后半段` | ✅ 实证 | 本报告 5.4 与 2026-09-13 日志交叉验证 |
| 节解密后 CRC32 是最终判据 | ✅ 实证 | 描述符 `+0x3C` 字段 + 未授权时 `MD5(0)` 解密全乱码 |

### 10.6 这条链如何解释 `Mai@KF.dll` 的全部动作

把 10.5 的判定链和第三节的 7 个 Hook 对照，补丁的每一处设计都能被"它跳过了链上的哪一环"精确解释：

| 判定链环节 | `Mai@KF.dll` 的对应动作 | 为什么必须这么做 |
|---|---|---|
| 磁盘完整性自校验（读自身） | `MyNtCreateFile` 把 `<exe>` 重定向为 `<exe>.org` | 改过 8 字节导入表，读自身必然哈希不符 |
| `EP_RegLoadAndCheckKey` 整体 | Stage 2 拦截 VM 令牌 `0x8ED66033`，注入 `mov eax,1` | 一次性废掉"读注册表 → 解码 → 校验 → 取 `T`"整条链 |
| `T` 的来源 | `MyRegOpenKeyExA` 只取路径当"记录名"，用 `M_S1` 4-DWORD 异或得到 `T` | 不依赖真实注册表内容，可离线、可跨机器 |
| `MD5(T)` 拼进 32B 密钥 | Stage 1 在 `RC4_KSA` 入口覆写后 16 字节 | 只让授权返回 `1` 而不给 `T`，节解密仍是 `MD5(0)` → 必崩（5.4 已证"缺一不可"） |
| 节 CRC32 校验 | 由正确的 `T` 自然通过（描述符 `+0x3C`） | 这是"补丁是否真的对"的唯一硬指标：5 节明文与未加壳 `bosei.exe` 逐字节一致 |
| API 仿真/字节窃取 | Stage 3 短路 `RVA 0x5C58D8` | 保护 `CreateProcessW` / `EnumFontFamiliesExW` 的内联钩子不被 `E9` 拷贝破坏 |

也就是说：**PlayDRM 的"授权有效性"并不是一个可以单点 patch 的布尔判断，而是一条"文本解码 → 完整性 → 解密 → 取票据 → 派生节密钥 → 节 CRC32"的密码学链**。`Mai@KF.dll` 的高明之处是把链的两端都替换掉（入口的 `EP_RegLoadAndCheckKey` 直接返回真、出口的 `RC4_KSA` 密钥材料直接换成真实 `T`），中间的注册表文本解码与记录校验被整体绕过——这也解释了为什么"只补 `0x111CD` 那个窗口哨兵"毫无用处：哨兵在链的末端，而链的前端根本没通过。

### 10.7 复现步骤（可直接照做）

1. **准备**：确认 `HKCU\Software\PlayDRM\akabeesoft3\boseikanojo` 存在（值 `Key` 可先留空），用 x32dbg 打开原版 `game1_org1.exe`，确保 ScyllaHide 已隐藏 `IsDebuggerPresent`。
2. **观察读取点**（节 8 未解包前用**软件断点**在系统 DLL 上即可）：
   ```text
   bp kernelbase.RegOpenKeyExA
   ```
   连续 `F9`，到序号 10（第 11 次命中）即 `Software\PlayDRM\akabeesoft3\boseikanojo`，返回地址 `mod.main()+0x50AD67`。
3. **观察值读取**：把断点换到 `kernelbase.RegQueryValueExA`，过滤 `[esp] == mod.main()+0x50AFFB`，可见值名 `Key` 与两次长度探测。
4. **验证"格式闸门"**：分别写入 10.4 表中的 A–D 四种载荷；在 `mod.main()+0x52E83C`（CRC32）与 `mod.main()+0x52F378`（RC4_KSA）下**硬件执行断点**（务必在 `RegOpenKeyExA` 命中、节 8 解包**之后**再下，否则会被自解包覆盖）：
   - 未授权：只有 `CRC32(8B P)` + `RC4_KSA(16B, ecd4fd73…)` 的机器码生成对；
   - 已授权：应出现 **5 次 `RC4_KSA(key_len = 0x20)`**，且 `key[16..31] == MD5(T)`。
5. **交叉核对**：`MD5(2F D0 7B 8F) = 3afc8867f48a04063d8c6c947deb1d2c`；未授权时同一位置恒为 `f1d3ff8443297732862df21dc4e57262 = MD5(00 00 00 00)`。


### 10.8 能否由票据 `T` 反推出注册表里那段文本？



**(1) 数学上不可逆**

1. `T` 只是载荷里的一段。机器码的先例已经证明这类记录是"多字段 + 校验"结构（`P` = 掩码 + 若干 16 位分量，`T` 只相当于其中一个字段）；单凭 4 字节无法恢复其余字段，而缺了它们 CRC 必然对不上。
2. 记录整体受前缀 CRC 约束。改任何一个字节，`LE16(CRC32(P))` 立刻失配——想把 `T` 换成别的值，必须同时重算整段。
3. 若内层还有 RC4，则 `密文 = 明文 ⊕ 密钥流`，密钥流由**构建内嵌的产品密钥**决定，而这段密钥根本不在注册表数据里；没有它，`T` 与密文之间不存在可逆映射。

**(2) 实验上：按最可能的封装"正向构造"，三种长度全被拒**

按 `Key = Base32( LE16(CRC32(P)) || P )` 构造（`P` 里放真实 `T`），逐个装进注册表并在 `CRC32`/`RC4_KSA` 下断：

| 候选 | `P`（hex） | 生成的 `Key` 文本 | 观测 |
|---|---|---|---|
| T4 | `2fd07b8f` | `ERRRJ-C848J` | 对该数据 0 次 CRC32/RC4；32B `RC4_KSA` 0 次；仍弹注册窗体 |
| T16 | `2fd07b8f` + 12×`00` | `AAAAA-AAAAA-AAAAA-AAAAE-RRRJC-8Q2T` | 同上 |
| T32 | `2fd07b8f` + 28×`00` | `AAAAA-AAAAA-AAAAA-AAAAA-AAAAA-AAAAA-AAAAA-AAAAA-AAAAA-ERRRJ-C8WSR` | 同上 |

三组的"调用指纹"与未授权基线**完全一致**：只有 6 次 `CRC32(8B P)` + `RC4_KSA(16B, ecd4fd73…)` 的机器码生成对，没有任何一次针对候选载荷的运算。说明封装假设（`CRC16 || 明文载荷`）不成立，长度也不对。

**(3) 结论与代价评估**

要"由 `T` 生成一条合法记录"，至少要补两个未知量：

- **构建内嵌的产品密钥 `K`**（用于 RC4 那一层）；
- **记录的真实布局与固定长度**（字段顺序、硬件绑定字段的算法），以及前缀 CRC 的覆盖范围。

这两样只能从加载器的原生代码里静态挖（节 8 的 Delphi 实现 + 被虚拟化的解析逻辑），工作量相当于写一个 keygen.对补丁作者来说性价比太低。
