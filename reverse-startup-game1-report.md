# startup.exe 与 game1.exe 的来源关系、复现过程与原理

## 结论

本次实测未发现“startup.exe 解压或生成 game1.exe”的正常启动链。当前 startup.exe 是受 Enigma 保护的 NW.js 版 PlayDRM 授权启动器，内嵌 package.json、网页、JavaScript 与 Node 模块。其内嵌配置明确指定外部启动目标为 `bosei.exe`，PlayDRM.js 在授权条件满足后使用 `child_process.execFile()` 启动这个路径。

当前目录的 `game1.exe` 可以由 `game1.exe.org` 仅修改 8 个字节精确重建；`game1.exe.org` 与 `bosei_Packed2.exe.org` 完全相同。新生成的 `startup-extraction-work/evidence/game1.reproduced.exe` 与当前 `game1.exe` 逐字节一致。本次证明了文件间的内容关系；这些文件当初由谁改名、何时保存，不在本次字节证据可确定的范围内。

## 一、范围与样本

范围和授权：[scope.md](startup-extraction-work/scope.md)。日期：2026-11-29。

| 文件 | 大小 / B | MD5 | 观察 |
|---|---:|---|---|
| startup.exe | 31,825,872 | dbc1985e3fa8e04a21b4b68667bc0780 | Enigma 保护的授权启动器 |
| game1.exe.org | 7,113,168 | 70df1040a1201f36e8bd141daea24312 | 第二导入 DLL 为 user32.dll，符号 MessageBoxA |
| bosei_Packed2.exe.org | 7,113,168 | 70df1040a1201f36e8bd141daea24312 | 与 game1.exe.org 全文件一致 |
| game1.exe | 7,113,168 | fa86266e2a1f23491809428dc1dfc77c | 第二导入 DLL 为 Mai@KF.dll，符号 M0 |
| 当前 bosei.exe | 3,875,840 | 779105a709a1575ea3802883aaf9867c | 已有另一份重建 PE，不能直接当作上述 7 MB 原件 |

startup.exe 的 SHA256 为 `7c923f43d7fc205bc217345582c5bb40fa7befc40747ac23acff40f67412efd5`；game1.exe 的 SHA256 为 `2ea266d3d3d2fd66f48c1481c5cd4161728fb60253717923a596ce96b3f11c48`。

## 二、为什么不能先假定它是自解压游戏主程序

startup.exe 为 x86 PE，ImageBase 为 `0x400000`，入口 RVA 为 `0x2F9FF24`。前多个节熵接近 8，导入表稀疏：kernel32 中只保留 GetModuleHandleA、GetProcAddress、ExitProcess、LoadLibraryA 等，另有 GUI、注册表、文件、网络、密码学 DLL 的少量占位导入。这支持“运行期恢复代码和导入”的判断；稀疏表不能代表其全部运行期能力。

磁盘扫描没有发现 ZIP 本地文件头 `50 4B 03 04`、ZIP 结束记录 `50 4B 05 06`，Python zipfile 也不能将其打开为 ZIP。`0x1E58400` 起的 7,120 字节尾部区域与 PE Security Directory 的证书表位置、长度对应，不能将其直接叫做附加游戏压缩包。

NW.js 本身支持将 ZIP 格式的应用包追加到 EXE，也支持普通目录部署；但当前样本外面还有 Enigma 保护。不能套用“改名 .zip 就能直接取出 game1.exe”的方法。[NW.js 官方打包说明](https://nwjs.readthedocs.io/en/nw20/For%20Users/Package%20and%20Distribute/)

Enigma 的虚拟文件功能可以让进程访问内嵌文件，而磁盘目录中不存在相应实体。它还可以设置是否落盘、是否允许枚举、是否共享到子进程。这解释了为何普通文件浏览器与受保护进程内的文件访问会看到不同结果。[Enigma 官方文件虚拟化说明](https://enigmaprotector.com/en/help/manual/programoverview-virtualbox-files)

## 三、实际验证：让启动器自己读取内部配置

### 1. 建立独立目录

在当前工作区创建 `startup-extraction-work`，起初只将 startup.exe 复制进去。没有复制 bosei.exe、game1.exe、data.bin、package.json 或 src 目录。这一步排除了脚本直接读到当前目录已有游戏文件的混淆。

本次启动使用：

```powershell
$scratchPath = Join-Path (Get-Location) 'startup-extraction-work'
New-Item -ItemType Directory -Path $scratchPath -Force | Out-Null
Copy-Item -LiteralPath '.\startup.exe' -Destination (Join-Path $scratchPath 'startup.exe')
Start-Process -FilePath (Join-Path $scratchPath 'startup.exe') `
  -WorkingDirectory $scratchPath `
  -ArgumentList '--remote-debugging-port=19227',
                '--disable-background-networking',
                '--disable-component-update',
                '--disable-sync',
                '--no-first-run',
                '--proxy-server=127.0.0.1:9' `
  -WindowStyle Hidden
```

命令行网络参数用于减少分析副本的后台网络行为，不应将其当作进程级防火墙规则。

### 2. 连接本地 DevTools

读取 `http://127.0.0.1:19227/json`，该样本确实返回一个标题为 PlayDRM 的页面，其地址指向独立目录的 `src/index.html`，尽管磁盘上没有这个文件。

读取运行期 `process.versions`，得到：

```text
node-webkit 0.8.5
Node.js     0.10.22
Chromium    30.0.1599.66
V8          3.20.15.5
```

在该页面的 DevTools Console 中执行以下代码，读取的是受保护启动器进程内的文件视图：

```javascript
var fs = window.require('fs');
var path = window.require('path');
var root = path.dirname(process.execPath);
var config = JSON.parse(
  fs.readFileSync(path.join(root, 'package.json'), 'utf8')
);
console.log(config.main);
console.log(config.playdrm.execPath);
console.log(config.playdrm.execOnline);
```

本次输出：

```text
src/index.html
bosei.exe
false
```

内嵌 package.json 的相关内容为：

```json
{
  "main": "src/index.html",
  "name": "PlayDRM",
  "version": "5.0.0",
  "playdrm": {
    "licenseTitle": "母性カノジョ -子宮 帰還編-",
    "licenseId": "akabeesoft3.boseikanojo",
    "regApi": "https://play.dlsite.com/api/playdrm/registration",
    "execPath": "bosei.exe",
    "execOnline": false
  }
}
```

`execOnline=false` 是该配置的启动前在线检查开关，不表示整个授权系统没有注册验证。initialize() 仍会检查注册状态。

### 3. 导出内部源码

本次通过本地 DevTools 的 Runtime.evaluate 调用了 fs.readFileSync，再将返回的数据写到分析目录下。可在 Console 中对指定文件执行：

```javascript
var fs = window.require('fs');
var path = window.require('path');
var root = path.dirname(process.execPath);
var out = path.join(root, 'evidence');
try { fs.mkdirSync(out); }
catch (e) { if (e.code !== 'EEXIST') throw e; }

fs.writeFileSync(
  path.join(out, 'package.json'),
  fs.readFileSync(path.join(root, 'package.json'))
);
fs.writeFileSync(
  path.join(out, 'app.js'),
  fs.readFileSync(path.join(root, 'src/js/app.js'))
);
fs.writeFileSync(
  path.join(out, 'PlayDRM.js'),
  fs.readFileSync(path.join(root, 'src/js/class/PlayDRM.js'))
);
```

原理是：fs 最终通过 Node/libuv 调用 Windows 文件 API，Enigma 虚拟文件层在该进程内响应内嵌文件的读取。这里利用的是文件已经可被运行时读取的状态，不需要离线猜测 Enigma 容器格式。输出文件是正常磁盘文件，可在进程结束后继续分析。

实际脚本为 [export-evidence.js](startup-extraction-work/export-evidence.js)，本地 CDP 驱动为 [cdp_eval.py](startup-extraction-work/cdp_eval.py)。后者使用本机 Python 3.12 的 websockets 包；旧版 Chromium 连接需关闭 WebSocket 压缩，本次使用 compression=None。

同目录枚举 fs.readdirSync 在该样本内返回 EISDIR，故本次使用已知路径读取，不把枚举失败误认为没有内嵌文件。

### 4. 检查它是否提供游戏 EXE

在独立副本中，以下路径均读取失败，返回 ENOENT：

```text
<startup目录>\game1.exe
<startup目录>\game.exe
<startup目录>\data\game1.exe
<startup目录>\bosei.exe
```

与此同时 package.json、src/index.html、src/js/app.js、src/js/class/PlayDRM.js 均可成功读取。这区分了“虚拟文件读取机制正常”和“所查询游戏文件不存在”两种情形。

这组证据和 execPath / execFile 调用共同证明：本次正常启动路径依赖外部 bosei.exe；没有观察到从 startup.exe 释放 game1.exe 的行为。此结论不等同于对其全部未执行代码与任意隐藏路径做了穷尽证明。

## 四、启动链的具体代码

导出的 app.js 先加载配置：

```javascript
var PlayDRM = window.require('./js/class/PlayDRM.js');
var Config = window.require('../package.json').playdrm;
playdrm = new PlayDRM(Config);
```

initialize() 返回后，app.js 在 `registrationKeyStatus === 1` 时进入游戏启动流程；否则展示授权界面。execGame() 先执行 execCheck，再调用 PlayDRM 实例的 execGame。

PlayDRM 构造函数保存：

```javascript
this.execPath = Config.execPath;
```

PlayDRM.prototype.execGame 中实际启动程序的语句为：

```javascript
child_process.execFile(
  path.resolve(process.execPath, '../', _this.execPath),
  args,
  { cwd: cwd },
  callback
);
```

对当前配置而言，最终路径为 `startup.exe 所在目录\bosei.exe`。这条调用接收一个路径，创建目标进程；源码中这一步没有将 startup.exe 的某一段字节解压后另存成 game1.exe。

调用关系为：

```text
startup.exe
  → Enigma 初始化保护与虚拟文件层
  → NW.js 加载内嵌 package.json
  → src/index.html → src/js/app.js
  → PlayDRM.initialize() 检查注册状态
  → execCheck()
  → child_process.execFile("同目录\\bosei.exe", ...)
  → 外部游戏主程序运行
```

## 五、当前 game1.exe 真正可以如何得到

### 1. 取得原游戏主程序的副本

当前工作区已有两个内容完全相同的原件副本：

```text
game1.exe.org
bosei_Packed2.exe.org
```

二者均为 7,113,168 字节，MD5 为 `70df1040a1201f36e8bd141daea24312`。将其中之一复制为另一个文件名可以得到相同的受保护游戏映像，但仅复制或改名不会得到当前已修改的 game1.exe 哈希，也不会完成脱壳。

### 2. 对比原件与当前 game1.exe

全部差异只有以下 8 个字节：

| 文件偏移 | 原字节 / ASCII | 当前字节 / ASCII | 作用 |
|---|---|---|---|
| 0x4A88BD..0x4A88C2 | `75 73 65 72 33 32` / user32 | `4D 61 69 40 4B 46` / Mai@KF | DLL 导入名称从 user32.dll 改为 Mai@KF.dll |
| 0x4A8993..0x4A8994 | `65 73` / es | `30 00` / 0 + NUL | 原导入名称 MessageBoxA 从第二字符起改为 0 与字符串结束符，变成 M0 |

DLL 名称从 `0x4A88BD` 开始，两者均为 10 个可见字符，加结尾 NUL 共 11 字节。符号名称从 `0x4A8992` 开始，首字母 M 没有变化。写入 `M0\0` 后，剩余旧字符串的尾字节仍在文件中，但加载器不再将它们作为该名称的一部分读取。

### 3. 用可验证脚本生成一个新副本

已写好并执行 [verify_game1_origin.py](startup-extraction-work/verify_game1_origin.py)。从当前数据目录运行：

```powershell
python .\startup-extraction-work\verify_game1_origin.py
```

脚本校验输入 MD5、两个原件的一致性和待修改字节，再进行两处变更，最后强制检查输出与当前 game1.exe 全文件一致。输出位置为：

```text
startup-extraction-work\evidence\game1.reproduced.exe
```

实际结果：

```text
output_equals_current_game1 = true
different_byte_count        = 8
MD5                        = fa86266e2a1f23491809428dc1dfc77c
SHA256                     = 2ea266d3d3d2fd66f48c1481c5cd4161728fb60253717923a596ce96b3f11c48
```

这个过程是“从外部原件重建当前补丁版本”，不应称为“从 startup.exe 解压 game1.exe”。输出没有执行，也没有覆盖工作区原件。

### 4. 这两处变更的加载原理

Windows 加载 PE 时会解析导入描述符、加载其中指名的 DLL，并按名称解析导入符号。本次将一项原本的 `user32.dll!MessageBoxA` 导入改成 `Mai@KF.dll!M0`，使游戏进入入口代码前就会加载 Mai@KF.dll 及其初始化逻辑。

这解释了为什么修改只涉及 8 字节，游戏的加密节、Enigma 存根、资源与其他代码均可保持原样。后续补丁对 RC4 KSA 密钥等内容的干预属于运行期逻辑，不是把 startup.exe 转换成游戏主程序的步骤。

## 六、常见方法为什么不适用于当前样本

- 将 startup.exe 改名 ZIP：本次磁盘格式检查不支持该路径，外层为 Enigma 保护。
- 直接使用 EnigmaVBUnpacker v0.58：本地工具标注支持 Enigma Virtual Box，且内部明确拒绝 Enigma Protector。工具作者也说明两者保护不同，不能因为名字里都有 Enigma 就混用。[作者说明](https://lifeinhex.com/updated-enigma-virtual-box-unpacker-again/)
- 在 startup.exe 内搜索 game1.exe 的 MZ 头：没找到不能单独证明没有加密内嵌文件。决定性证据来自运行期文件视图、实际配置及 execFile 代码。
- 对启动器内存直接 dump：通常得到的是授权启动器自己的映像。要还原已解密的游戏代码，分析对象应切换到外部游戏进程，且需要另行处理 IAT、入口和重定位。
- 复制当前 bosei.exe：当前 bosei.exe 是另一个 3,875,840 字节的已有 PE，不能代替本次 7,113,168 字节原件。

## 七、证据链与验证边界

| Evidence | source_ref / 复现 | hash |
|---|---|---|
| E-01 | startup.exe PE 节、导入、签名表与压缩包签名扫描 | startup.exe SHA256 见上 |
| E-02 | 独立目录运行，只复制 startup.exe；CDP inspect-vfs.js | evidence/vfs-inspection.json；动态状态 |
| E-03 | 导出的 package.json，execPath=bosei.exe | SHA256 be428d18bbde3d90458e7cfc5056642d8067371e782e3adc0b1c7e1791eea960 |
| E-04 | 导出的 app.js，注册状态判断及 execGame 调用链 | SHA256 6d7bb56e1823a367dd657b344fabc52a937e3c324e6e0ce77b3cb21ea9e0f90a |
| E-05 | 导出的 PlayDRM.js，execFile 调用 | SHA256 a6f79989f4691576121dfa7022b6f0d4ee2d2b52aff7e3df4331b7ffb05a056b |
| E-06 | verify_game1_origin.py；evidence/game1-origin-verification.json | 输出 SHA256 与现有 game1.exe 相同 |

| Finding | severity | evidence_ids | confidence | location | status |
|---|---|---|---|---|---|
| F-01：正常启动链通过外部 bosei.exe 执行游戏 | n/a_re | E-02～E-05 | 高 | package.json / PlayDRM.execGame | 已验证配置与代码 |
| F-02：当前 game1.exe 与两个原件之间仅有 8 字节导入名称差异 | n/a_re | E-06 | 高 | 导入名称区 | 全文件复现成功 |
| F-03：没有实证支持“当前 startup.exe 内直接取出同名 game1.exe” | n/a_re | E-01～E-05 | 高，限于正常路径与已查询文件 | 独立运行副本 | 已完成针对性排查 |

P-01（callflow）：E-02 → E-03 → E-04 → E-05，说明从启动器到外部 EXE 的正常路径。

P-02（solve）：E-06 中校验原件 → 两处导入名称变更 → 全文件一致比较，重建当前 game1.exe。


