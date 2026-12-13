# 微信小程序逆向分析工具箱 v1.0.0

> **本项目完全免费开源（MIT）。如果你是付费买来的，那么你就被骗了。**
>
> **仓库地址：https://github.com/beizhinb666/wxdecompile/**
>
> **作者：北执　　QQ：3598620439**

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-Windows%2010%2F11-blue.svg)]()
[![PowerShell](https://img.shields.io/badge/PowerShell-5.1%2B-5391FE.svg)]()

一套面向微信小程序（PC 端 3.x / 4.x）的**反编译 + 加密还原 + 混淆修复 + 接口抓取 + 代码审计**一体化工具。
集成 `wedecode` 反编译引擎、老鹰抓包 `TraceEagle`、`REA` 逆向分析引擎，全部能力收在一个终端菜单里。

双击 `启动.cmd` 即可运行，免安装、免配置。

---

## ⚠️ 关于收费的严正声明

**本项目完全免费使用。**

- 源码公开在 [github.com/beizhinb666/wxdecompile](https://github.com/beizhinb666/wxdecompile/)，任何人可自由下载、使用、修改、分发。
- **作者从未授权任何人对本工具收费。**
- **如果你是花钱买到的，说明你被骗了 —— 请立即申请退款，并到这里免费获取：**
  👉 https://github.com/beizhinb666/wxdecompile/
- 遇到倒卖的，欢迎到仓库提 Issue 曝光。

---

## 一、快速开始

1. 双击 **`启动.cmd`**
2. 首次运行先按 **`1`** 做环境自检（会自动显示各组件状态）
3. 在微信里打开一次目标小程序（让它把包缓存到本地）
4. 按 **`3`** 扫描本机小程序包
5. 按 **`4`** 一键反编译 + 混淆修复

需要一步到位的话，直接双击 **`一键反编译.cmd`**，会跳过主菜单直达反编译流程。

> **从源码仓库克隆的用户**：仓库不包含二进制运行时（`runtime/node/` 与 `tools/wedecode/` 被 `.gitignore` 排除）。
> 首次运行菜单 `1` 会自动提示并安装 wedecode；Node 运行时可用 `安装运行时.cmd` 一键下载，或参考 [第七章](#七从源码运行)。

---

## 二、功能清单

| 编号 | 功能 | 说明 |
| :--: | --- | --- |
| `1` | 环境自检 / 修复依赖 | 检查内置 Node、wedecode、解密能力、TraceEagle、REA、微信客户端、缓存目录 |
| `2` | 选择微信安装路径 & 缓存目录 | 自动探测 + 手动指定，结果写入 `config.json` |
| `3` | 扫描本机小程序包 | 列出全部 AppID / 版本 / 包数 / 大小 / 是否加密 / 更新时间 |
| `4` | **一键反编译 + 混淆修复** | 推荐。先做加密还原，再反编译，再执行 7 项修复 |
| `5` | 仅反编译 | 只还原代码，不做任何改写，保留引擎原始输出 |
| `6` | 仅解包 | `--unpack-only`，只拆包不还原代码，用于快速看资源 |
| `7` | 混淆修复（对已有产物） | 单独对某个目录跑修复，不动反编译 |
| `8` | 抓取功能接口 | 启动老鹰抓包 / 导入 HAR / 抓包与源码接口差异比对 |
| `9` | 批量分析 API 接口与代码位置 | 输出 CSV + Markdown，带 `文件:行号` 定位 |
| `A` | 敏感信息扫描 | AppSecret / 密钥 / 手机号 / 身份证 / 内网 IP / 云开发环境 |
| `B` | 生成综合报告 | 汇总结构、接口、敏感信息、抓包、修复状态 |
| `C` | wedecode 可视化界面 | 启动本地 Web UI（`http://localhost:3000`） |
| `D` | REA 深度分析联动 | 调 REA 对产物做 AI 辅助逆向 |
| `G` | **wxapkg 加密还原（V1MMWX）** | 单文件 / 批量解密、加密状态检测、明文结构校验 |
| `H` | **一键清理小程序缓存包** | 按 AppID 列出缓存占用，支持全清 / 选清 / 按天数清，**回收站式备份可一键还原** |
| `E` | 我的产物管理 | 列出历史产物，可打开 / 修复 / 分析 / 出报告 |
| `F` | 清理临时文件 | 清空 `work` 目录 |

> 一步直达：`一键反编译.cmd` / `一键分析接口.cmd` / `一键清理缓存.cmd` 会跳过主菜单，直接进入对应流程。

---

## 三、wxapkg 加密还原（V1MMWX）

PC 微信会把下载下来的小程序包加密，文件头 6 字节固定为 `V1MMWX`。
**本工具内置完整解密算法，不依赖任何外部程序。**

### 算法

```
1) 派生密钥
     key = PBKDF2-HMAC-SHA1(password   = 小程序 AppID,
                            salt       = "saltiest",
                            iterations = 1000,
                            dkLen      = 32)        -> 32 字节，直接作为 AES-256 密钥

2) AES 解密
     iv = "the iv: 16 bytes"                        -> 16 字节 ASCII
     对去掉 6 字节文件头后的 1024 字节做 AES-256-CBC 解密（无填充）
     得到 1024 字节明文头部，取前 1023 字节

3) XOR 还原
     剩余字节（从偏移 1030 到文件末尾）逐字节 XOR
     XOR 密钥 = AppID 倒数第二个字符的 ASCII 值

4) 结构校验
     正确还原后的 wxapkg：
       偏移 0      = 0xBE
       偏移 5..8   = 索引区长度 - 18（uint32 大端）
       偏移 13     = 0xED
       偏移 14..17 = 文件数量（uint32 大端）
       之后为索引表：每项 = uint32 名称长度 + 名称 + uint32 数据偏移 + uint32 数据长度
```

> **关键点：`wxid` 传的是小程序 AppID（`wx` 开头的 18 位），不是登录账号的 wxid。**
> 传账号 wxid 一定解密失败 —— 这是绝大多数人踩的坑。

### 用法

- **自动**：菜单 `4` / `5` / `6` 反编译时会自动先做加密还原，只有结构校验通过才替换原文件，失败则回退给 wedecode 兜底。
- **手动**：菜单 `G`
  - `1` 解密单个文件
  - `2` 批量解密一个目录（输出到 `decrypted/`）
  - `3` 仅检测加密状态 / 校验明文结构

### 实测

```
wxd0e404d795ea6f80  28 个加密包       -> 全部还原成功，0 失败
wx32ef3d399acbc53d  __APP__.wxapkg    -> 174 个文件
wxaed5ace05d92b218  __PLUGINCODE__.wxapkg -> 3 个文件
还原后首 16 字节: BE 00 00 00 00 00 00 2B 96 00 20 06 1D ED 00 00   (0xBE ... 0xED 结构正确)
```

---

## 四、三种反编译模式的区别

| | 菜单 `4` 一键反编译+修复 | 菜单 `5` 仅反编译 | 菜单 `6` 仅解包 |
| --- | --- | --- | --- |
| 解密 `V1MMWX` 加密包 | 是 | 是 | 是 |
| 还原 JS / WXML / WXSS / JSON | 是 | 是 | 否 |
| 混淆修复 7 项 | 是 | 否 | 否 |
| 产物可直接导入微信开发者工具 | 是 | 多数可以 | 否 |

> 需要审计代码、定位接口 → 用 `4`
> 需要拿到引擎的「原样输出」做对比 → 用 `5`
> 只关心图片/字体/静态资源 → 用 `6`

---

## 五、混淆修复具体修了什么

`wedecode` 还原出来的工程有几个固定缺陷，本工具箱逐项矫正：

1. **编码矫正** —— 去掉 UTF-8 BOM；把误判成 GBK 的文件转回 UTF-8
2. **JSON 修复** —— 去 `//` 与 `/* */` 注释、去尾逗号、单引号转双引号、给裸 key 补引号
3. **app.json 矫正** —— 页面去重、`subpackages` 改名 `subPackages`、分包 `root` 去首尾斜杠、`entryPagePath` 校验、补 `sitemapLocation`
4. **usingComponents 路径修复** —— wedecode 会丢掉组件路径开头的 `/`，导致所有组件引用失效。工具会判断路径实际存在于根目录后补回 `/components/...` 绝对路径（实测一个 2 MB 的包能修 357 处）
5. **空壳页面识别** —— 识别被填了 `Page({})` 默认模板的页面，这类基本都是缺失分包导致的
6. **缺失分包检测** —— 核对 `subPackages` 声明的目录是否真实存在，缺失的列清单
7. **骨架补全** —— 缺 `app.js` / `app.wxss` / `sitemap.json` 就补最小骨架；`project.config.json` 缺 `appid` / `miniprogramRoot` 为空时自动补全

修复结果会写成 `修复报告.md` 放在产物根目录，含统计表、缺失分包清单、空壳页面清单、失效组件引用清单。

---

## 六、抓取功能接口

### 方式一：PC 端抓包（推荐，免代理免证书）

1. 菜单 `8` → `1` 启动老鹰抓包图形界面
2. 界面里选「指定程序抓包」，目标选 `Weixin.exe` / `WeChatAppEx.exe`
3. 开始抓包，然后正常操作小程序
4. 导出 HAR
5. 菜单 `8` → `3` 导入 HAR，自动提取接口并出报告

### 方式二：手机端抓包

1. 手机与电脑同一 Wi-Fi
2. 手机 Wi-Fi 设置手动代理，主机填电脑内网 IP，端口 `8787`
3. 手机浏览器访问 `http://<电脑IP>:8787` 安装根证书
4. 操作小程序后导出 HAR

### 抓包 vs 源码 差异比对

菜单 `8` → `4`。会把抓到的接口和反编译源码里的静态接口做比对，输出**「仅抓包出现的接口」**清单。
这些接口在源码里找不到静态调用，通常是动态拼接域名、服务端下发或加密参数生成的 —— 往往是逆向的重点。

---

## 七、从源码运行

```bash
git clone https://github.com/beizhinb666/wxdecompile.git
cd wxdecompile
```

然后任选一种补齐运行时：

**A. 一键脚本（推荐）**

双击 `安装运行时.cmd`，自动下载官方 Node 便携版并安装 wedecode。

**B. 手动**

1. 下载 Node.js 便携版（v22 LTS），把 `node.exe` 放到 `runtime/node/node.exe`
2. 在工具目录执行：
   ```bash
   npm install --prefix tools/wedecode wedecode@0.10.6
   ```

补齐后双击 `启动.cmd`，按 `1` 自检确认全绿即可。

> 作者分发的完整压缩包已内置这两部分，解压即用，无需上述步骤。

---

## 八、API 接口分析输出什么

在产物目录下生成 `_分析结果\`：

| 文件 | 内容 |
| --- | --- |
| `接口清单.csv` | 每个调用点：类型、方法、URL、文件、行号、列号、代码片段 |
| `接口汇总.csv` | 按 URL 去重，含调用次数与出现位置 |
| `域名统计.csv` | 按域名聚合，含示例路径与首次出现位置 |
| `敏感信息.csv` | 级别、类型、命中值、文件、行号、代码片段 |
| `API分析报告.md` | 概览、调用类型分布、域名排行、接口清单、敏感信息 |

识别的调用类型：`wx.request`、`wx.uploadFile`、`wx.downloadFile`、`wx.connectSocket`、`wx.cloud.callFunction`、`uni.request`、`uni.uploadFile`、`axios`、`jQuery.ajax`、`fetch`、`WebSocket`、`XMLHttpRequest`。

---

## 九、一键清理小程序缓存包

菜单 `H`，或直接双击 `一键清理缓存.cmd`。

微信每打开一个小程序就会在本地落一份 `*.wxapkg` 缓存，几十上百个小程序堆下来很容易吃掉几个 G。
这个功能按 AppID 聚合列出占用，支持三种清理范围和两种清理方式。

### 扫描结果

```
   序号 AppID               包数 体积       加密    最后使用
   ----------------------------------------------------------------
   1    wxd0e404d795ea6f80  24   11.17 MB   全加密  12-13 12:40
   2    wx49625208931d29ec  1    4.77 MB    全加密  12-13 12:36
   3    wx49ea5d38c4d121ca  2    4.01 MB    全加密  12-13 12:39
   ...
   合计：15 个小程序，40 个包文件，占用 30.00 MB
         其中 40 个为 V1MMWX 加密包（反编译前会自动解密还原）
```

「加密」列直接调用解密模块探测文件头 `V1MMWX`，标 `明文` / `混合` / `全加密`，
顺手就能看出哪些包反编译时需要走解密。

### 清理范围

| 选项 | 行为 |
| :--: | --- |
| `1` | 清理全部小程序缓存 |
| `2` | 按序号选择（支持 `1,3,5` 逗号分隔） |
| `3` | 只清理超过 N 天没打开过的 |
| `4` | 还原某一次备份 |

### 清理方式

| 选项 | 行为 | 可还原 |
| :--: | --- | :--: |
| `1` | **移到备份目录**（默认推荐） | 是 |
| `2` | 永久删除（需手输大写 `DELETE` 二次确认） | 否 |

**默认不清除任何东西，只是搬家。** 备份落在：

```
work\cache_backup_<yyyyMMdd_HHmmss>\
├── _manifest.json                    ← 原始路径 / 备份路径 / 大小
└── <AppID>\<版本>\<原文件名>.wxapkg   ← 完整保留原目录结构
```

菜单 `H` → `4` 选择任意一次备份即可原样还原，还原成功后备份目录自动回收。

### 安全性设计

- 只处理 `*.wxapkg`，同目录的其它文件（`app-config.json`、`*.dat` 等）一律不动
- 清理前检测微信是否在运行，占用中的文件会跳过并计入失败数，不会中断流程
- 可选的「顺带清理空目录」只删确实已经空了的版本目录 / AppID 目录
- 永久删除模式下输入任何非 `DELETE` 的内容都会取消

> 清理后回到微信重新打开对应小程序，它会自动重新下载缓存，不影响正常使用。

---

## 十、目录结构

```
wxdecompile/
├── 启动.cmd                 ← 双击这个
├── 一键反编译.cmd           ← 直达反编译
├── 一键分析接口.cmd         ← 直达接口分析
├── 一键清理缓存.cmd         ← 直达缓存清理
├── 安装运行时.cmd           ← 从源码部署时补依赖
├── config.json              ← 路径等配置（首次运行自动生成）
├── LICENSE                  ← MIT
├── README.md
├── core/                    ← 程序主体（PowerShell）
│   ├── App.ps1              主菜单
│   ├── Common.ps1           公共库
│   ├── Doctor.ps1           环境自检
│   ├── Detect.ps1           微信路径探测 / 包扫描
│   ├── Decrypt.ps1          wxapkg 加密还原（V1MMWX）
│   ├── Decompile.ps1        反编译
│   ├── Repair.ps1           混淆修复
│   ├── Audit.ps1            接口与敏感信息分析
│   ├── Capture.ps1          抓包与 HAR 解析
│   ├── Clean.ps1            小程序缓存清理 / 备份还原
│   └── Report.ps1           综合报告 / REA 联动 / 清理
├── runtime/node/            ← 内置 Node 运行时（不纳入 Git）
├── tools/wedecode/          ← 反编译引擎（不纳入 Git）
├── output/                  ← 反编译产物
├── work/                    ← 临时中转（含 cache_backup_* 备份）
└── logs/                    ← 运行日志
```

---

## 十一、常见问题

**Q：扫描不到任何小程序包？**
A：小程序包只在「打开过」之后才会缓存到本地。先在微信里打开一次目标小程序再扫描。
微信 4.x 的包在 `%APPDATA%\Tencent\xwechat\radium\users\<hash>\applet\packages\`，
微信 3.x 在 `Documents\WeChat Files\Applet\`。

**Q：反编译出来很多页面是空模板？**
A：缺分包。分包 `wxapkg` 必须和主包放在同一目录一起反编译。工具会提示缺哪些分包目录，回到微信里把对应功能点一遍让它下载分包，再重新扫描。

**Q：解密报「AppID 可能不对」？**
A：`wxid` 参数必须是**小程序 AppID**（`wx` 开头 18 位，就是缓存目录的父目录名），不是登录账号的 `wxid_xxx`。

**Q：产物导入微信开发者工具报错？**
A：先跑菜单 `7` 修复。修复后 `project.config.json` 里的 `appid` 会被补成真实 AppID，`miniprogramRoot` 补成 `./`。

**Q：老鹰抓包启动时弹 UAC？**
A：抓原始包需要管理员权限，点「是」即可。不想提权就在配置里改用 `-no-elevate` 启动引擎，网卡层功能会不可用。

**Q：从 GitHub 克隆后双击没反应 / 提示缺 Node？**
A：仓库不含二进制。双击 `安装运行时.cmd`，或参考 [第七章](#七从源码运行)。

**Q：清理缓存后小程序打不开了？**
A：回微信重新打开该小程序即可，它会自动重新下载缓存。如果清理时选了「永久删除」且想找回原始包，
只能重新打开小程序让微信重下；如果用的是默认的备份模式，菜单 `H` → `4` 就能原样还原。

**Q：清理时提示部分文件失败？**
A：微信正在运行会占用缓存文件。完全退出微信（托盘图标也退出）后重试，或直接忽略 —— 失败的文件不会被删除。

---

## 十二、技术栈与致谢

- [wedecode](https://github.com/biggerstar/wedecode) —— wxapkg 反编译引擎，MIT
- [TraceEagle 老鹰抓包](https://www.traceeagle.com/) —— HTTPS 抓包与解密
- [REA](https://github.com/morluto/rea) —— AI 辅助逆向分析引擎

本工具箱在其之上做了流程编排、加密还原、混淆修复、接口审计、报告生成与全中文交互。

---

## 十三、开源协议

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

## 十四、免责声明

本工具仅用于**已获授权的安全评估、自有小程序代码审计、反编译原理学习**。

使用者应遵守《网络安全法》《数据安全法》《个人信息保护法》及目标小程序的服务条款。
严禁用于非法获取他人代码、数据或商业机密。因使用本工具产生的一切后果由使用者自行承担。

---

<div align="center">

**作者：北执　　QQ：3598620439**

**https://github.com/beizhinb666/wxdecompile/**

**本项目完全免费，付费购买即为被骗**

</div>
