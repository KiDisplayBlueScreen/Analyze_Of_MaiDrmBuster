# MaiDrmBuster / Mai@KF.dll 逆向分析报告

> 目标：`F:\Gal\MaiDrmBuster_V0.66\MaiDrmBuster.exe`（MD5 fbb5a5153eb885d12dfa354802ab7db5）
> 分析日期：2026-09-13。所有地址均经 IDA 反编译 / x64dbg 动态验证。
> 关联文件：`payload_fixed.exe`（重建载荷 IDB）、`mai@kf.dll`（消费端 IDB）、`mdb_table.bin` / `mdb_table_parsed.txt`（明文记录表）

---

## 一、如何手动 dump MaiDrmBuster.exe 的载荷

### 1. 静态结构（为什么 dump 不到模块）

| 项目 | 值 |
|---|---|
| 文件区段 | 全标准（.text/.rdata/.data/.pdata/.rsrc/.reloc），**无 VM/壳区段** |
| .text 内容 | ~60KB MSVC CRT + loader stub |
| Overlay | file offset `0x32A00` 起，~1.7MB，熵 7.998（LZMA 家族压缩的真实程序）|
| 壳 stub 链 | `WinMain(0x140002C40)` → 读自身 → `sub_1400023E0` 定位 payload → `sub_1400016E0`（LZMA 解码）→ `sub_140002920` 手动映射：`VirtualAlloc(RWX)` → 拷 sections → DIR64 重定位 → `LoadLibraryA/GetProcAddress` 填 IAT → call Entry |

载荷是**手动映射的，不在模块列表**——`dump_module` 类工具全部失效。

### 2. 定位载荷基址（每次运行都漂移）

在 `kernel32!ReadFile` 断点命中时：

```
payload 基址 = [rsp] - 0xEC4C
```

`0xEC4C` 是壳内 ReadFile 包装函数尾部的固定偏移（`mov eax,[rsp+0x40]; add rsp,0x38; ret`）。
实测多次验证：`[rsp]=0x345EC4C → base 0x3450000`；`0x347EC4C → 0x3470000`；`0x342EC4C → 0x3420000`。

（x64dbg 命令栏直接看 `[rsp]`，或从栈窗口栈顶读返回地址。）

### 3. 转储（x64dbg 手动）

载荷 SizeOfImage = `0x371000`（~3.6MB），内存布局为**平面镜像：RVA = 基址偏移**（节被连续映射）：

```
savedata "E:\...\payload_raw.bin", <基址>, 0x371000
```

（MCP 插件禁用 savedata 时用 memory_read 按 0x80000 分块自拼。）

### 4. 重建可分析 PE

- 节表被故意写花：两个随机节名（`bywdiysr`/`nlxfdfhn`，RWX），一个表项 VA=0x83827F4A（垃圾）
- 修复方法：RVA=文件偏移重写节表、垃圾节清零、ImageBase 置 0x140000000 → `payload_fixed.exe`（已在 IDA 中建 IDB）

### 5. 载荷内的关键地址（RVA 固定，跨运行有效）

| RVA | 功能 |
|---|---|
| 0x2C40 | WinMain |
| 0x62A0 | **driver**（特征码生成总控）|
| 0x60C0 | PRNG（CRC32 时间种子）|
| 0x5ED0 | mdb.mai 记录解析器（解压+查找）|
| 0x5F95 | 解压器返回点（dump mdb 明文表的断点位，见附录）|
| 0xAB60 | **补丁组装器**（M0~M16/M_S0/M_S1 替换）|
| 0xB922 / 0xB84D | WriteFile 写 DLL / 写 game.exe 的调用点 |
| 0xEC4C | ReadFile 包装尾部（基址锚点）|
| 0xEC9C | WriteFile 上层调用者 |

---

## 二、生成补丁 DLL 的全过程

总控 `driver sub_1400062A0`，每次生成读取顺序：**模板 Mai@KF.dll（0xAFC00 整读）→ 目标 game.exe（一次读完）→ mdb.mai（解密+解压，取 T）→ 328 字节配置块**。

### 1. 特征码生成（driver，DRM 模式）

```
T    = mdb.mai 记录[+0x60]           // 滚动 XOR 解密 → LZMA 解压 → 0x70 记录表
rnd1/2/3 = PRNG()                    // sub_1400060C0：crc32(4B of 7)+tick → 再 CRC32 取反
sig[0] = T    ^ rnd1                 // 唯一带秘密的槽
sig[1] =      rnd2
sig[2] =      rnd3
sig[3] = rnd1 ^ rnd2 ^ rnd3          // 自校验
```

非 DRM 模式：`sig[0] = rnd1`（不掩 T）。所以**每次生成的 16 字节都不同**——随机信封，防静态提取/补丁复用；消费端 4-DWORD 全 XOR 时随机数成对抵消，还原出恒定的 T。

### 2. 补丁组装（`sub_14000AB60`）

对目标 exe 的导入表：

| 操作 | 目标 exe 侧 | DLL 模板侧 |
|---|---|---|
| DLL 名匹配 DRM DLL（`aProtectDll`，大小写不敏感）| 导入表 DLL 名改写为 **`Mai@KF.dll`** | — |
| 每个导入函数 | 函数名改写为 **`M0`~`M16`** | 标记槽 M0..M16 写入 **`MaiHook:<原DRM DLL>\0<原函数名>`** |
| M_S0 槽 | — | ← **328 字节配置块**（第 3 次 ReadFile 的去向）|
| M_S1 槽（文件偏移 **0x95D0**）| — | ← **16 字节特征码** |

其余改动（各游戏相同）：`0x19A0` = MaiHook 描述符区；`0x5EA0` = UTF-16 "MaiPatch" + 大段代码清零；`0x5FC7` = 2 字节 hook 模式旗标。

### 3. 写出与重启

- `WriteFile` 写回 game.exe（导入表已改，~7.1MB）→ `WriteFile` 写出 Mai@KF.dll（719872B）→ **进程自动重启进入下一阶段**（两段式流程）。

### 4. mdb.mai 格式

```
文件(6979B) = 滚动 XOR( LZMA 家族压缩( 记录表 ) )
  滚动 XOR：init 0xDEB63CCF，k = ROL32(k,8) - 0x56E07DF1，逐字节取 k 低 8 位
  记录表：351 条 × 0x70 = 39312B
    [0x00..0x5F] name（"厂商/作品" slug，由 sub_140004560 从游戏路径派生查找键）
    [0x60..0x63] T（票据值 DWORD）
    [0x64..0x6F] 填充
```

示例记录：`akabeesoft3/boseikanojo → T=8F7BD02F`；`glovety/aikome → T=0E9C95AE`。
交叉验证：xindaoxi 补丁 DLL 的 sig 解掩码 T 精确命中表项（代数闭环）；costsuma1 无匹配 = 非 DRM 模式，符合设计。

---

## 三、补丁 DLL（Mai@KF.dll）的挂钩位置

mai@kf.dll IDB，base 0x10000000。DLL 加载后按 M_S0/MaiHook 描述符安装 API 钩子，然后等待触发：

| 钩子点 | 函数（RVA）| 作用 |
|---|---|---|
| `LoadStringA` | MyLoadStringA @ **0x100112E0** | **模块指纹触发器**：扫调用模块前 384 个 DWORD 找 `"ini3"`(0x32336E69) + 导出 `EP_RegLoadAnCheckKey`（Base64 `"RVBfUmVnTG9hZEFuZENoZWNrS2V5"` 动态解码，防字符串查杀）→ 命中且未补丁过（g_PatchedModuleBases 去重）→ 装 3 个补丁器 |
| PlayDRM 验证器入口 | sub_100103C0 @ **0x100103C0** | 在 PlayDRM 模块内扫特征 prologue **`53 56 57 55 81 C4 00 FF FF FF`**（push ebx/esi/edi/ebp; sub esp,0xFFFF00）→ VirtualAlloc RWX 写 15B 跳板：`pushad/push eax/ecx/edx; call sub_1000EFA0; popad; jmp [trampoline]`（trampoline 由 sub_1000E150 重定位原指令构建）|
| `RegOpenKeyExA` | MyRegOpenKeyExA @ **0x10011540** | 拦截 PlayDRM 的注册表访问（路径含 "PlayDRM"），section/key 作记录名 → 首次触发 T 还原 |
| `GetPrivateProfileStringW` | MyGetPrivateProfileStringW @ **0x10011800** | 同上，ini 侧 |
| `ntdll!NtContinue` / `KiUserExceptionDispatcher` | 描述符数据区 | 异常分发路径挂钩（PlayDRM 的 SEH/异常校验侧）|
| 另两个补丁器 | sub_1000FF50 / sub_10010530 | EP_RegLoadAnCheckKey 路径 / 异常流钩子安装（未展开）|

## 四、绕过原理

### 1. 秘密还原（老师找到的那句 `xor ecx,[esi+edx]`）

`sub_1000D4E0` @ 0x1000D4E0（由 MyRegOpenKeyExA/MyGetPrivateProfileStringW 首次触发）：

```c
v2 = M_S1 槽（16 字节特征码，RVA 0xA1D0 / 文件偏移 0x95D0）;
record_T = v2[0]^v2[1]^v2[2]^v2[3];   // 随机掩码成对抵消 → 还原 mdb 票据明文 T
dword_100AEEFC = record_T;            // 缓存，仅一次
```

非 DRM 游戏：解压 DLL 内嵌 5MB 数据库（sub_100465D0）按名字查 0x70 记录。

### 2. 校验劫持（核心）

inline hook 回调 `sub_1000EFA0` @ 0x1000EFA0，被钩的 PlayDRM 验证器每次执行（`eax==0x20`）：

```c
MD5Digest(&dword_100AEEFC, 4, digest);  // MD5(还原出的 T)
memcpy(edx + 0x10, digest, 0x10);       // 覆写 DRM 校验结构的「期望哈希」槽
```

PlayDRM 随后自算哈希与 `edx+0x10` 比较 —— **分子分母都是 Mai@KF 喂的值，恒等通过**。
缓存值不存在  → ExitProcess。

### 3. 特征码的定位

特征码 16 字节只是 **T 的随机掩码运输载体**：生成器掩入（`T^rnd1, rnd2, rnd3, rnd1^rnd2^rnd3`），消费端 XOR 还原，再 MD5 注入。每次生成值都不同（防 DRM 厂商按固定字节扫描封杀、防补丁复用），但解出的 T 对同一游戏恒定 —— 真正参与校验的是 `MD5(T)`。

### 4. T 的来源（推断）

T 是作者对每个游戏的 PlayDRM/Enigma（`EP_` 前缀 = Enigma Protector 注册 SDK）离线提取的**真实许可秘密值**：因为校验链中存在钩子覆盖不到的环节（异常流校验等），喂进去的必须是 DRM 真正期望的值。mdb.mai 即作者维护的「游戏→票据值」破解数据库（351 条，含 _chs/_win10/_dlc 后缀变体，持续更新）。

---

## 五、概念解释：滚动 XOR 与 LZMA 家族解密

mdb.mai 的解密链是「**先剥 XOR 混淆 → 再 LZMA 解压 → 得明文记录表**」，两层的原理与直觉如下。

### 1. 滚动 XOR（rolling-key XOR）

**XOR 的自反性**是一切的基础：`a ^ k ^ k = a` —— 加密和解密是**同一个操作**，拿同样的密钥流再异或一遍就还原。

**固定密钥的弱点**：若整份文件都用同一个字节 k 异或，明文里的规律会原样透出来（比如大片 `0x00` 会直接映出密钥 k 本身）——静态看一眼密文就能猜出密钥。

**滚动密钥**就是为堵这个洞：密钥不再是常数，而是一个不断变化的 32 位状态 `k`，每处理一个字节就按规则演化一步。mdb.mai 的具体规则：

```c
// 逐字节处理
ciphertext[i] = plaintext[i] ^ (uint8)k;      // 只取 k 的低 8 位当当前密钥
k = ROL32(k, 8) - 0x56E07DF1;                 // 然后演化状态
// 初始 k = 0xDEB63CCF
```

- `ROL32(k, 8)`：循环左移 8 位 = 把最高字节转到最低字节 —— 相当于让 4 个字节**轮流上岗**当当前密钥，形成 4 字节的基础周期；
- 每步再 `- 0x56E07DF1` 打破周期：让密钥流在 2³² 步内不重复，肉眼/统计上更像随机噪声。

**形象类比**：固定 XOR 是「一把钥匙锁所有门」；滚动 XOR 是「一串按规律旋转变化的钥匙盘」。但钥匙盘的起点（`0xDEB63CCF`）和旋转规则（常量）都硬编码在程序里 —— 逆出这两个常量，就能**正向复演出整串钥匙流**，再 XOR 一遍即解密。所以它只是混淆（obfuscation），不是加密：无密钥协商、无私钥，破解成本 = 读两行反汇编。

（实证：Python 复现该算法解出中间层；中途踩过的坑：`- 0x56E07DF1 & 0xFFFFFFFF` 运算符优先级 + 负数未先掩 32 位会污染 ROL，需写 `((k << 8 | k >> 24) - 0x56E07DF1) & 0xFFFFFFFF`。）

### 2. LZMA 家族压缩（区间编码器）

**为什么当初看到熵 7.998 就判断是压缩流**：压缩的本质是去除冗余，理想压缩的输出每字节携带 ~8 bit 信息量 → 香农熵逼近上限 8。加密数据同样高熵，但 LZMA 输出会留下可辨识的结构指纹。

**区间编码（range coder）直觉**：LZMA 不是逐字节替换，而是把整条消息看作一个精确的算术概率区间，按「符号出现概率越高、区间切分越细长」逐位编码，最后输出一串几乎均匀的比特流 —— 这就是 Overlay 开头 `05 39 d0 84 21 08 42 10...` 那种**周期性 `00001` 位模式**的来源。

**解码器核心结构**（对应壳 stub `sub_1400016E0` / mdb 解压器 `sub_140010C00` 反编译）：

| 特征 | 含义 |
|---|---|
| 512 节点字面量树 | 每个字面量字节按 8 个二叉分支逐位走树定位（概率高的位走短路径）|
| `sym < 256` | 输出一个字面量字节 |
| `sym == 256` | LZMA 流结束标志（EOPM, End Of Probabilistic Marker）|
| `sym > 256` | 匹配长度：Elias-gamma 型续位循环读长度 |
| `*ii = ii[v49 - dist]` | 距离回溯拷贝 —— 滑动窗口内把之前出现过的内容复制过来（去重就是靠这个）|

**形象类比**：像一本按词频编页码的书 —— 常见词给超短页码、生僻词给长页码；解码器照着**同一本概率字典**逐位走树，把页码逐个翻译回词。压缩器和解压器必须共享完全相同的概率模型，这也是为什么这个解码器是自包含 0x854 字节的位运算大函数（当初差点被当成 VM）。

### 3. 两层叠加的观测特征（为什么静态看不出来）

mdb.mai 的封装顺序是 **XOR(压缩(明文))**：

- 压缩层先把明文记录表变成熵 ~8 的高熵流；
- 外层滚动 XOR **不改变熵**（异或只是置换字节值分布），所以整个文件从头到尾熵都 ≈ 8，静态分析分不清哪层是哪层；
- 解密必须**按相反顺序**：先滚动 XOR（用代码里逆出的常量复演密钥流）剥出压缩流 → 再 LZMA 解压 → 得到 351 条 × 0x70 的明文记录表。

壳的 Overlay 同理（`XOR? → LZMA → 手动映射的 PE`），这也是「无 VM 区段却处处像 VM」观感的最终解释：满熵数据 + 满屏位运算的自包含解码器，是压缩器而非虚拟机。

---

## 附：mdb.mai 明文表手动 dump 法（可复现）

1. `kernel32!ReadFile` 断点命中 → 算基址 `base = [rsp] - 0xEC4C`
2. `bp base+0x5F95`（`sub_140005ED0` 内 `call sub_140010C00` 的返回点，5MB 缓冲 `rbp` 释放前）
3. 放行跑完所有 ReadFile 命中，断下后：
   - `rbp` = 明文记录表；`[rsp+0xA0]`（DWORD）= 表大小（本次 0x9990 = 351 条）
4. `savedata "mdb_table.bin", rbp, [rsp+0xa0]`



