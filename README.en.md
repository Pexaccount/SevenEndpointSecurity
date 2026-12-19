<p align="center">
  <a href="https://github.com/Pexaccount/SevenEndpointSecurity">
    <img src="https://sevenep.newera2625.top/logo.png" alt="SevenEndpointSecurity" width="80" height="80">
  </a>
</p>

<h3 align="center">SevenEndpointSecurity</h3>

<p align="center">
  Endpoint protection (EPP) and endpoint detection and response (EDR) for Windows
  <br />
  <a href="https://github.com/Pexaccount/SevenEndpointSecurity/tree/main/docs">Documentation</a>
  ·
  <a href="https://github.com/Pexaccount/SevenEndpointSecurity/issues">Feedback</a>
  ·
  <a href="https://github.com/Pexaccount/SevenEndpointSecurity/releases">Download</a>
  <br />
  English
  ·
  <a href="README.md">简体中文</a>
  ·
  <a href="README.zh-HANT.md">繁體中文</a>
</p>

### Requirements

- Windows 10 or 11 (x64)
- Administrator privileges
- Microsoft Edge WebView2 Runtime

### Usage

#### Install and start SevenEP

1. Download **SevenEndpointDownloader** from [GitHub Releases](https://github.com/Pexaccount/SevenEndpointSecurity/releases) and follow the installer prompts.
2. Start `SevenEndPoint.exe`. SevenEP runs in the background. Right-click its system tray icon to open the console.
3. For a standalone WinUI 3 interface, install [SevenEndpoint Console](https://github.com/WinDF-NES/SevenEndpointConsole/releases). You can download plugins from the console.

#### Choose a protection mode

By default, SevenEP scans executable images when processes start. To reduce interruptions at launch, enable `DefenseMode` in **Console → Settings**. This skips process image scans while keeping behavior tracking and scans of newly written files active. SevenAgent can still block certain high-confidence threats.

#### Investigate a block

Select a blocked event in the console and open its **behavior chain**. Start at the parent process and follow the connections to see which child processes it launched, which modules they loaded, and which files they wrote. Each node shows the events and scores behind the decision.

**Process terminated** means the process stopped running. Check the file records separately to confirm whether SevenEP quarantined a file or rolled back a change.

![SevenEP behavior chain showing parent and child processes, matched rules, and response actions](https://github.com/user-attachments/assets/d9826772-3f96-4255-973a-123183e2058d)

### Architecture

SevenEP combines user-mode detection with kernel-mode file monitoring. It is written in Python and C. The project is partially open source, with public behavior rules and source code for selected components.

- **Endpoint** handles process protection, file scanning, and ABD file infection protection.
- **SevenAgent** collects events such as process creation and module loads through Event Tracing for Windows (ETW) and matches them against behavior rules.
- **SevenEDRDriver** monitors file operations through file system minifilter callbacks.
- **Behavior EDR** correlates evidence across related processes, scores the behavior chain, and triggers blocking and rollback actions.

See the [project documentation](https://github.com/Pexaccount/SevenEndpointSecurity/tree/main/docs) for the architecture, scan workers, scoring, and logs. The [SevenAgent directory](https://github.com/Pexaccount/SevenEndpointSecurity/tree/main/SevenAgent) contains the agent source and rules.

### SevenEngine

SevenEngine V4 scans Windows PE files with a LightGBM model that uses 1,220 features. SevenEP also integrates the Xdows and Tanka2 engines. [SevenEngine Cloud](https://sevenengine-cloud.onrender.com/) offers online file analysis.

<details>
<summary>View the BrewTotal results from December 5, 2026</summary>

SevenEngine recorded a **0.09%** false positive rate on the [BrewTotal Arena](http://frp-add.com:53747/arena) leaderboard, the second lowest among the engines tested that day. This result applies to that test set.

![Historical SevenEngine result on the BrewTotal Arena leaderboard](https://github.com/user-attachments/assets/7c72b580-df54-4ead-acba-669303d737cf)

</details>

### Acknowledgments

| Contributor | Contribution | QQ |
| --- | --- | --- |
| [WinDF](https://github.com/WinDF-NES) | WinUI 3 console fork and stable, experimental, and preview update channels | 3293269439 |
| Shiyi | Xdows scanning engines | 2966643247 |
| QBZ-191 | Tanka2 command-line integration | 3862067059 |
| MEMZUAC (西瓜杀毒) | More than 100 behavior rules for SevenEP | 3118296183 |
| 零度C-Mint (SouXiao) | Malicious file features for SevenEngine V2 | 3327867352 |

### Feedback and contact

To report a false positive, a missed detection, or a software issue, open a [GitHub issue](https://github.com/Pexaccount/SevenEndpointSecurity/issues) or email [pextechnology@qq.com](mailto:pextechnology@qq.com). Include your SevenEP and Windows versions, steps to reproduce the issue, and the event time. Redact personal information from logs and screenshots before sharing them.

- [SevenEP QQ group](https://qm.qq.com/q/5PTqeSIfhm) · [NewEra Studio](https://www.newera2625.top/) · [Studio QQ group](https://qm.qq.com/q/FcNEgTxFtK)
- Developers [Karlmayer](https://github.com/Pexaccount) · [WinDF](https://github.com/WinDF-NES)
- Bilibili `Karlmayer` · `新启年工作室-NES`

### License

See [LICENSE](https://github.com/Pexaccount/SevenEndpointSecurity/blob/main/LICENSE) for the terms of use and distribution.
