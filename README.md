# 微信小程序逆向分析工具箱 v1.0.0

> 微信小程序逆向一体化工具箱：自动识别加密 → 解密 → 反编译 → 混淆修复 → 接口抓取 → 源码审计，双击一个 cmd 跑完。

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-Windows%2010%20%7C%2011-blue.svg)]()
[![PowerShell](https://img.shields.io/badge/PowerShell-5.1%2B-5391FE.svg)]()
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-orange.svg)]()

---
## 特别注意
从仓库克隆好时，请先双击“点我启动”然后选择菜单1功能进行项目依赖自检并进行安装补全，安装补全依赖时请使用vpn;或直接下载发行版ZIP文件即可
## 这是什么

`wxdecompile` 工具箱面向 PC 微信 3.x / 4.x 的小程序缓存，把「拿到包 → 还原成可读工程 → 看清它在请求什么」这条链路全部收进一个终端菜单。

它不只是解包脚本。真正的难点在后面：微信把包加密了（`V1MMWX`），开发者工具又给代码叠了多层混淆 —— 字符串塞进数组、控制流压成 `while(!![])` 状态机、标识符变成 `_0x4f2a1b`。本工具箱在 wedecode 反编译引擎之上补齐了**加密自动识别与还原**、**7 项混淆矫正**、**接口审计**与**敏感信息扫描**，最终产物可以直接导入微信开发者工具、也可以直接丢进 IDE 阅读。

底层是 PowerShell 5.1 + 内置 Node 运行时，**零外部依赖、零安装**，双击即用。

---

## 核心能力

| 能力 | 说明 |
| --- | --- |
| **自动识别加密方式** | 先判明文，再看 `V1MMWX` 魔数，都不是则依次尝试 5 种候选算法，**谁能通过结构校验就用谁** |
| **内置解密引擎** | PBKDF2-HMAC-SHA1 + AES-256-CBC + XOR 全自研，不依赖外部程序，40 个包实测全通过 |
| **一键反编译 + 修复** | 单条命令完成 解密 → 反编译 → 7 项混淆矫正 → 生成可导入工程的骨架 |
| **混淆修复 7 项** | 编码矫正、JSON 修复、app.json 矫正、`usingComponents` 路径修复、空壳页面识别、缺失分包检测、骨架补全 |
| **接口抓取** | 对接老鹰抓包 TraceEagle，支持 HAR 导入、抓包与源码接口差异比对 |
| **静态接口审计** | 批量提取 `wx.request` / `uni.request` / `axios` / `fetch` 等调用点，输出带 `文件:行号` 的 CSV 与 Markdown |
| **敏感信息扫描** | AppSecret / 密钥 / 手机号 / 身份证 / 内网 IP / 云开发环境，12 条规则分级 |
| **缓存清理** | 按 AppID 列出 `*.wxapkg` 占用，回收站式备份，可一键还原 |
| **全中文交互** | 菜单化操作，每步都有明确提示，不需要记命令行参数 |

---

## 安装

**免安装（推荐）**

下载压缩包解压，双击 `点我启动.cmd`。压缩包已内置 Node 运行时与 wedecode 引擎。

**从源码**

```bash
git clone https://github.com/beizhinb666/wxdecompile.git
cd wxdecompile
```

然后补齐运行时（仓库不含二进制）：

```bash
# 方式 A：双击一键脚本，自动下载 Node 便携版并安装 wedecode
安装运行时.cmd

# 方式 B：手动
#   1. 下载 Node.js v22 LTS 便携版，把 node.exe 放到 runtime/node/node.exe
#   2. 安装反编译引擎
npm install --prefix tools/wedecode wedecode@0.10.6
```

环境要求：Windows 10 / 11，PowerShell 5.1+，无需管理员权限。

---

## 快速开始

### 1. 拿到 `.wxapkg`

工具只负责处理包，不负责帮你从设备里取包。PC 微信的缓存在：

```
Windows:  %APPDATA%\Tencent\xwechat\radium\users\<hash>\applet\packages\<AppID>\<version>\
Windows:  Documents\WeChat Files\Applet\<AppID>\<version>\          (微信 3.x)
```

`packages\` 下面是一堆 `<AppID>\<version>\` 目录，里面就是 `__APP__.wxapkg` 和各分包。

### 2. 一条命令跑完

双击 **`一键反编译.cmd`**，或在主菜单按 **`4`**：

```
扫描本机小程序包 → 选择目标 → 自动识别加密并解密 → 反编译 → 7 项混淆修复 → 完成
```

### 3. 分步执行（需要细粒度控制时）

主菜单 `点我启动.cmd` 提供 15 个功能项，见下一节。

---

## 功能一览

| 编号 | 功能 | 说明 |
| :--: | --- | --- |
| `1` | 环境自检 / 修复依赖 | 检查内置 Node、wedecode、解密能力、TraceEagle、REA、微信客户端、缓存目录 |
| `2` | 选择微信安装路径 & 缓存目录 | 自动探测 + 手动指定，结果写入 `config.json` |
| `3` | 扫描本机小程序包 | 列出全部 AppID / 版本 / 包数 / 大小 / 是否加密 / 更新时间 |
| `4` | **一键反编译 + 混淆修复** | 推荐。自动识别加密方式并解密，再反编译，再执行 7 项修复 |
| `5` | 仅反编译 | 只还原代码，不做任何改写，保留引擎原始输出 |
| `6` | 仅解包 | `--unpack-only`，只拆包不还原代码，用于快速看资源 |
| `7` | 混淆修复（对已有产物） | 单独对某个目录跑修复，不动反编译 |
| `8` | 抓取功能接口 | 启动老鹰抓包 / 导入 HAR / 抓包与源码接口差异比对 |
| `9` | 批量分析 API 接口与代码位置 | 输出 CSV + Markdown，带 `文件:行号` 定位 |
| `A` | 敏感信息扫描 | AppSecret / 密钥 / 手机号 / 身份证 / 内网 IP / 云开发环境 |
| `B` | 生成综合报告 | 汇总结构、接口、敏感信息、抓包、修复状态 |
| `C` | wedecode 可视化界面 | 启动本地 Web UI |
| `D` | REA 深度分析联动 | 调 REA 对产物做 AI 辅助逆向 |
| `G` | wxapkg 加密识别与还原 | 单文件 / 批量解密、加密方式识别、明文结构校验 |
| `H` | 一键清理小程序缓存包 | 按 AppID 列占用，支持全清 / 选清 / 按天数清，回收站式备份可还原 |
| `E` | 我的产物管理 | 列出历史产物，可打开 / 修复 / 分析 / 出报告 |
| `F` | 清理临时文件 | 清空 `work` 目录 |

三个直达入口，跳过主菜单：

```bash
一键反编译.cmd      # 菜单 4
一键分析接口.cmd    # 菜单 9
一键清理缓存.cmd    # 菜单 H
```

---

## 输出结构

```
output/<AppID>_<version>_<时间戳>/
├── app.js                       # 还原后的全局逻辑
├── app.json                     # 已矫正：页面去重、subPackages 规范、补 sitemapLocation
├── app.wxss
├── pages/                       # 页面，按原始路由组织
│   └── index/
│       ├── index.js             # 已还原、已格式化
│       ├── index.json           # usingComponents 路径已修复
│       ├── index.wxml
│       └── index.wxss
├── components/                  # 自定义组件
├── utils/                       # 工具模块
├── assets/                      # 图片 / 字体 / 音视频
├── subpackages/                 # 分包
├── project.config.json          # 已补 appid / miniprogramRoot，可直接导入开发者工具
├── sitemap.json
├── 修复报告.md                   # 7 项修复的统计与问题清单
└── _分析结果/                    # 菜单 9 / A 产出
    ├── 接口清单.csv
    ├── 接口汇总.csv
    ├── 域名统计.csv
    ├── 敏感信息.csv
    └── API分析报告.md
```

---

## 自动识别加密并解密

PC 微信把下载下来的小程序包加密，文件头 6 字节固定为 `V1MMWX`。但线上能拿到的包不止这一种形态，所以菜单 `4` / `5` / `6` 在反编译前会先做一次**自动识别**，而不是无脑套一个算法。

### 识别顺序

```
① 结构校验：首字节 0xBE + 第 13 字节 0xED + 索引表可完整遍历
   ├─ 通过  -> 明文，直接用
   └─ 不通过
        ↓
② 看文件头魔数
   ├─ V1MMWX -> 加密包，进入解密
   └─ 其它
        ↓
③ 依次尝试 5 种候选算法，每个结果都重新做结构校验
   ├─ 有一个通过 -> 采用该算法，替换原文件
   └─ 全部不通过 -> 保留原文件交给 wedecode 兜底，并报告失败原因
```

**关键点：判断标准是「结构校验是否通过」，不是「魔数像不像」。** 所以算法认错的可能性被压到极低 —— 错的密钥解出来就是一堆随机字节，不可能凑出合法的 `0xBE` + `0xED` + 可遍历索引表。

### 5 种候选算法

| # | 算法 | 适用 |
| :--: | --- | --- |
| A | 跳 6 字节头 + AES-256-CBC + 余下 XOR(AppID 倒数第 2 字符) | 标准 PC 微信包（绝大多数） |
| B | 同上，但密钥只取 PBKDF2 前 16 字节 | 旧版微信的 AES-128 变体 |
| C | 从偏移 0 开始 AES-256-CBC（不跳头） | 魔数被抹掉的包 |
| D | XOR 密钥改用 AppID 最后一个字符 | 少数魔改包 |
| E | 只做 AES，不做 XOR | 尾部未加密的包 |

AES 参数全变体共用：

```
key = PBKDF2-HMAC-SHA1(password   = 小程序 AppID,
                       salt       = "saltiest",
                       iterations = 1000,
                       dkLen      = 32)     -> 32 字节，直接作 AES-256 密钥
iv  = "the iv: 16 bytes"                -> 16 字节 ASCII，注意结尾没有句点
对 1024 字节做 AES-CBC 解密（无填充），取前 1023 字节作为明文头部
```

> **最容易踩的坑：这里的 AppID 是小程序 AppID（`wx` 开头 18 位，即缓存目录的父目录名），不是登录账号的 `wxid_xxx`。**
> 传账号 wxid 一定失败 —— 这是绝大多数人卡住的地方。

### 运行时看到什么

```
[>>]  自动识别加密方式并解密...

      · __APP__.wxapkg                V1MMWX 加密 -> 已还原  索引 174 个文件
      · _subpages_notice_.wxapkg      V1MMWX 加密 -> 已还原  索引 30 个文件
      · __PLUGINCODE__.wxapkg         明文  512.0 KB  索引 3 个文件

[OK]  识别出加密包 2 个 → 已还原 2 个
      命中算法：V1MMWX 标准（AES-256 + XOR） × 2
```

失败时不会静默跳过，会明确告诉你卡在哪：

```
      · bad.wxapkg                    还原失败  全部候选算法均未通过结构校验
                                      （V1MMWX 标准（AES-256 + XOR）：首字节不是 0xBE，实际 0x00）。
                                      AppID 可能不对，或不是 PC 微信的包
```

### 实测

```
15 个小程序 / 40 个包文件 / 30.00 MB
加密包 40 个 -> 已还原 40 个，失败 0 个，耗时 11 秒
命中算法：V1MMWX 标准（AES-256 + XOR） × 40
```

单个 2.01 MB 的包从识别到还原 0.66 秒。

---

## 混淆修复做了什么

`wedecode` 还原出来的工程有几个固定缺陷，本工具箱逐项矫正：

**1. 编码矫正** —— 去掉 UTF-8 BOM；把误判成 GBK 的文件转回 UTF-8。

**2. JSON 修复** —— 去 `//` 与 `/* */` 注释、去尾逗号、单引号转双引号、给裸 key 补引号。

**3. app.json 矫正** —— 页面去重、`subpackages` 改名 `subPackages`、分包 `root` 去首尾斜杠、`entryPagePath` 校验、补 `sitemapLocation`。

**4. usingComponents 路径修复** —— wedecode 会丢掉组件路径开头的 `/`，导致所有组件引用失效。工具会判断路径实际存在于根目录后补回 `/components/...` 绝对路径。实测一个 2 MB 的包能修 357 处 / 51 个文件，missing 从 325 降到 0。

**5. 空壳页面识别** —— 识别被填了 `Page({})` 默认模板的页面，这类基本都是缺失分包导致的。

**6. 缺失分包检测** —— 核对 `subPackages` 声明的目录是否真实存在，缺失的列清单。

**7. 骨架补全** —— 缺 `app.js` / `app.wxss` / `sitemap.json` 就补最小骨架；`project.config.json` 缺 `appid` / `miniprogramRoot` 为空时自动补全。

修复结果写成 `修复报告.md` 放在产物根目录，含统计表、缺失分包清单、空壳页面清单、失效组件引用清单。

> 修复是**渐进式**的：任何一步失败都不会中断整个流程，失败项会记录在报告里。

---

## 接口抓取

两条通道，互相补位。

**静态通道** —— 菜单 `9` 扫描 AST，匹配所有网络调用点：

- `wx.request` / `wx.uploadFile` / `wx.downloadFile` / `wx.connectSocket`
- `uni.request` / `uni.uploadFile` / `axios` / `fetch` / `jQuery.ajax` / `XMLHttpRequest` / `WebSocket`
- 拼接型 URL（`baseUrl + '/api/user'`）这类是重打包后分析的重点
- 从 `app.json` 的 `networkTimeout` / `requestDomain` 目录维度聚合

**抓包通道** —— 菜单 `8` 对接老鹰抓包 TraceEagle：

1. `8` → `1` 启动老鹰抓包图形界面
2. 选「指定程序抓包」，目标选 `Weixin.exe` / `WeChatAppEx.exe`
3. 开始抓包，正常操作小程序
4. 导出 HAR
5. `8` → `3` 导入 HAR，自动提取接口并出报告

**差异比对** —— 菜单 `8` → `4`，把抓到的接口和源码静态接口做比对，输出**「仅抓包出现的接口」**清单。这些接口在源码里找不到静态调用，通常是动态拼接域名、服务端下发或加密参数生成的 —— 往往是逆向的重点。

输出示例：

```json
{
  "endpoints": [
    {
      "method": "POST",
      "url": "https://api.example.com/v2/order/create",
      "domain": "api.example.com",
      "source": "static",
      "params": ["skuId", "count", "token"],
      "callers": ["pages/order/confirm.js:142"]
    }
  ],
  "domains": ["api.example.com", "cdn.example.com"]
}
```

---

## 缓存清理

菜单 `H` 或 `一键清理缓存.cmd`。

```
   序号 AppID               包数 体积       加密    最后使用
   ----------------------------------------------------------------
   1    wxd0e404d795ea6f80  24   11.17 MB   全加密  12-13 12:40
   2    wx49625208931d29ec  1    4.77 MB    全加密  12-13 12:36
   合计：15 个小程序，40 个包文件，占用 30.00 MB
```

**默认不清除任何东西，只是搬家**：把 `*.wxapkg` 移到 `work\cache_backup_<时间戳>\<AppID>\<原相对路径>`，写 `_manifest.json` 记录原始路径，菜单内 `4` 可一键反向还原。永久删除需手输大写 `DELETE` 二次确认。

只处理 `*.wxapkg`，同目录其它文件一律不动；清理前检测微信是否运行，占用中的文件跳过并计入失败数，不中断流程。

> 清理后回微信重新打开对应小程序，它会自动重新下载缓存，不影响正常使用。

---

## 配置文件

`config.json`（首次运行自动生成，不纳入版本控制）：

```json
{
  "version": "1.0.0",
  "wechatInstall": "C:\\Program Files\\Tencent\\Weixin\\Weixin.exe",
  "appletRoots": [],
  "customPackDir": "",
  "lastAppId": "wx32ef3d399acbc53d",
  "lastOutput": "output\\wx32ef3d399acbc53d_0_20261213_134512",
  "usePx": false,
  "keepWork": false
}
```

| 字段 | 说明 |
| --- | --- |
| `wechatInstall` | 微信安装路径，菜单 `2` 自动探测 |
| `appletRoots` | 自定义小程序缓存根目录，扫描时会一起遍历 |
| `customPackDir` | 额外的包目录，优先级最高 |
| `lastOutput` | 最近一次反编译产物，菜单 `7` / `9` / `B` 默认指向它 |
| `usePx` | 是否把 `rpx` 解析成 `px` |
| `keepWork` | 是否保留 `work` 中转目录（排查问题时打开） |

---

## 工作原理

```
微信缓存 *.wxapkg
   │
   ├─ ① 扫描      遍历 3.x / 4.x 全部缓存根目录，按 AppID 聚合
   │
   ├─ ② 识别      结构校验 -> 魔数判断 -> 5 候选算法择优
   │
   ├─ ③ 解密      PBKDF2-SHA1 派生密钥 + AES-256-CBC 解 1024 字节 + 余下 XOR
   │
   ├─ ④ 反编译    wedecode 还原 JS / WXML / WXSS / JSON，主包分包插件全覆盖
   │
   ├─ ⑤ 修复      7 项矫正：编码、JSON、app.json、组件路径、空壳页、分包、骨架
   │
   ├─ ⑥ 审计      静态接口提取 + 敏感信息扫描 + 抓包差异比对
   │
   └─ ⑦ 输出      可导入开发者工具的工程 + 修复报告 + CSV / Markdown 分析结果
```

`.wxapkg` 结构本身不复杂：14 字节头部（`0xBE` 魔数、索引区长度、文件数），随后是 4 字节文件数，然后每个文件一条记录 —— 文件名长度（4B）、文件名、文件偏移（4B）、文件大小（4B）。真正耗时间的是第 ④ 到 ⑥ 步。

---

## Roadmap

- [x] wxapkg 解密（V1MMWX 标准 + 4 种变体）
- [x] 加密方式自动识别（结构校验择优）
- [x] 反编译（主包 / 分包 / 插件）
- [x] 混淆修复 7 项
- [x] 静态接口审计（CSV / Markdown）
- [x] 敏感信息扫描
- [x] 抓包对接与差异比对
- [x] 缓存清理与备份还原
- [x] 综合报告生成
- [ ] 运行时接口 Hook（补 `--runtime` 通道）
- [ ] 混淆还原增强（字符串数组还原、控制流平坦化重建）
- [ ] 自定义 AST 修复插件机制

---

### FAQ

**Q：扫描不到任何小程序包？**

A：小程序包只在「打开过」之后才会缓存到本地。先在微信里打开一次目标小程序再扫描。微信 4.x 的包在 `%APPDATA%\Tencent\xwechat\radium\users\<hash>\applet\packages\`，微信 3.x 在 `Documents\WeChat Files\Applet\`。

**Q：解密报「AppID 可能不对」？**

A：这里的 AppID 必须是**小程序 AppID**（`wx` 开头 18 位，就是缓存目录的父目录名），不是登录账号的 `wxid_xxx`。工具会从目录名自动猜，猜不到才让你手输。

**Q：自动识别会不会把明文包误判成加密？**

A：不会。明文判定在第一步，只要首字节 `0xBE`、第 13 字节 `0xED`、索引表能完整遍历，就直接判定明文、完全不碰。反过来，错误密钥解出来的字节不可能凑出合法索引表，所以也不会把加密包当明文放过。

**Q：反编译出来很多页面是空模板？**

A：缺分包。分包 `wxapkg` 必须和主包放在同一目录一起反编译。工具会提示缺哪些分包目录，回到微信里把对应功能点一遍让它下载分包，再重新扫描。

**Q：产物导入微信开发者工具报错？**

A：先跑菜单 `7` 修复。修复后 `project.config.json` 里的 `appid` 会被补成真实 AppID，`miniprogramRoot` 补成 `./`。

**Q：老鹰抓包启动时弹 UAC？**

A：抓原始包需要管理员权限，点「是」即可。不想提权就在配置里改用 `-no-elevate` 启动引擎，网卡层功能会不可用。

**Q：处理大包很慢？**

A：瓶颈在 wedecode 的 JS 格式化。关掉 `usePx` 能省一部分时间；纯看结构不还原代码可以用菜单 `6`（仅解包）。

---

## 开源协议

本项目基于 [MIT License](LICENSE) 开源。

```
MIT License

Copyright (c) 2026 北执 (QQ: 3598620439)

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

---

## 免责声明

本工具仅用于**已获授权的安全评估、自有小程序代码审计、反编译原理学习**。

使用者应遵守《网络安全法》《数据安全法》《个人信息保护法》及目标小程序的服务条款。严禁用于非法获取他人代码、数据或商业机密。因使用本工具产生的一切后果由使用者自行承担。

---

<div align="center">

**作者：北执　　QQ：3598620439**

**https://github.com/beizhinb666/wxdecompile/**

**本项目完全免费，付费购买即为被骗**

</div>
