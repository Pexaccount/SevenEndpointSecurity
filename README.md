<p align="center">
  <a href="https://github.com/Pexaccount/SevenEndpointSecurity">
    <img src="https://sevenep.newera2625.top/logo.png" alt="SevenEndpointSecurity" width="80" height="80">
  </a>
</p>

<h3 align="center">SevenEndpointSecurity</h3>

<p align="center">
  适用于 Windows 的终端防护平台（EPP），集成终端检测与响应（EDR）
  <br />
  <a href="https://github.com/Pexaccount/SevenEndpointSecurity/tree/main/docs">项目文档</a>
  ·
  <a href="https://github.com/Pexaccount/SevenEndpointSecurity/issues">问题反馈</a>
  ·
  <a href="https://github.com/Pexaccount/SevenEndpointSecurity/releases">下载</a>
  <br />
  <a href="README.en.md">English</a>
  ·
  简体中文
  ·
  <a href="README.zh-HANT.md">繁體中文</a>
</p>

### 运行环境

- Windows 10 或 Windows 11（x64）
- 管理员权限
- Microsoft Edge WebView2 运行时

### 使用方法

#### 安装与启动

1. 打开 [GitHub Releases](https://github.com/Pexaccount/SevenEndpointSecurity/releases)，下载 **SevenEndpointDownloader**，按提示完成安装。
2. 启动 `SevenEndPoint.exe`。SevenEP 在后台运行，右键单击系统托盘图标即可打开控制台。
3. 如需独立的 WinUI 3 界面，可安装 [SevenEndpoint Console](https://github.com/WinDF-NES/SevenEndpointConsole/releases)。控制台支持在线下载插件。

#### 选择防护模式

默认模式会在进程启动时扫描其映像。如果日常使用中希望减少启动时的干预，可在**控制台 → 设置**中开启 `DefenseMode`。开启后会跳过进程映像扫描，保留行为追踪和新写入磁盘的文件扫描。SevenAgent 仍会拦截部分高置信度威胁。

#### 查看拦截原因

在控制台中选中一条拦截记录，打开**行为链**。从父进程开始，沿连线查看它启动了哪些子进程、加载了哪些模块、写入了哪些文件。每个节点都会列出相关事件和分值，方便定位触发拦截的操作。

**进程已终止**只说明该进程已停止运行。要确认文件是否被隔离或回滚，请查看对应的文件处置记录。

![SevenEP 行为链示例，展示父子进程、命中规则和处置记录](https://github.com/user-attachments/assets/d9826772-3f96-4255-973a-123183e2058d)

### 防护架构

SevenEP 使用 Python 和 C 开发，结合用户态检测与内核态文件监控。项目部分开源，公开了行为规则和部分组件的源码。

- **Endpoint** 负责进程防护、文件扫描和 ABD 感染防护。
- **SevenAgent** 通过 Windows 事件跟踪（ETW）采集进程启动、模块加载等事件，并匹配行为规则。
- **SevenEDRDriver** 通过文件系统微筛选器（Minifilter）回调监控文件操作。
- **Behavior EDR** 将同一进程及其子进程的证据汇总到行为链中，按规则评分，触发拦截和回滚。可以和其他防护组件共享已知的威胁情报，回滚和追溯行为和操作。

开发者可从[项目文档](https://github.com/Pexaccount/SevenEndpointSecurity/tree/main/docs)了解模块分工、扫描 Worker、行为评分和日志，或查看 [SevenAgent 源码与规则](https://github.com/Pexaccount/SevenEndpointSecurity/tree/main/SevenAgent)。

### SevenEngine

SevenEngine V4 使用基于 1,220 维特征的 LightGBM 模型扫描 Windows PE 文件。SevenEP 还集成了 Xdows 和 Tanka2 引擎，并提供 [SevenEngine 云鉴定](https://sevenengine-cloud.onrender.com/)。另外接入了SevenCloud SHA256云情报[SevenCloud](https://sevencloud-v2.app.workbuddy.host/?sharecode=AYTB455U4S)，储存了1300万以上的SHA256。未命中、无法链接时使用机学再次扫描。

<details>
<summary>查看 2026 年 12 月 5 日的 BrewTotal 评测记录</summary>

[BrewTotal 竞技场](http://frp-add.com:53747/arena)当日记录的 SevenEngine 误报率为 **0.09%**，仅有一款参评引擎的误报率更低。该结果仅反映当次评测的样本集。

![BrewTotal 竞技场中的 SevenEngine 历史评测结果](https://github.com/user-attachments/assets/7c72b580-df54-4ead-acba-669303d737cf)

</details>

### 鸣谢

| 贡献者 | 项目贡献 | QQ |
| --- | --- | --- |
| [WinDF](https://github.com/WinDF-NES) | 开发 WinUI 3 控制台分支，提供正式、实验和预览更新通道 | 3293269439 |
| Shiyi | 提供 Xdows 系列扫描引擎 | 2966643247 |
| QBZ-191 | 提供 Tanka2 命令行调用组件 | 3862067059 |
| MEMZUAC（西瓜杀毒） | 为 SevenEP 提供上百条行为规则 | 3118296183 |
| 零度C-Mint（SouXiao） | 为 SevenEngine V2 提供恶意样本特征 | 3327867352 |

### 反馈与联系

遇到误报、漏报或运行问题，请提交 [GitHub Issue](https://github.com/Pexaccount/SevenEndpointSecurity/issues) 或发邮件至 [pextechnology@qq.com](mailto:pextechnology@qq.com)。请附上 SevenEP 版本、Windows 版本、复现步骤和相关事件时间。提交前请隐去日志或截图中的个人信息。

- [SevenEP 官方 QQ 群](https://qm.qq.com/q/5PTqeSIfhm) · [新启年工作室官网](https://www.newera2625.top/) · [工作室 QQ 群](https://qm.qq.com/q/FcNEgTxFtK)
- 开发者 [Karlmayer](https://github.com/Pexaccount) · [WinDF](https://github.com/WinDF-NES)
- 哔哩哔哩 `Karlmayer` · `新启年工作室-NES`

### 许可协议

本项目的使用与分发条款见 [LICENSE](https://github.com/Pexaccount/SevenEndpointSecurity/blob/main/LICENSE)。
