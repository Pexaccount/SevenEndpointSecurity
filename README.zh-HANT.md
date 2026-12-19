<p align="center">
  <a href="https://github.com/Pexaccount/SevenEndpointSecurity">
    <img src="https://sevenep.newera2625.top/logo.png" alt="SevenEndpointSecurity" width="80" height="80">
  </a>
</p>

<h3 align="center">SevenEndpointSecurity</h3>

<p align="center">
  適用於 Windows 的端點防護平台（EPP），整合端點偵測與回應（EDR）
  <br />
  <a href="https://github.com/Pexaccount/SevenEndpointSecurity/tree/main/docs">專案文件</a>
  ·
  <a href="https://github.com/Pexaccount/SevenEndpointSecurity/issues">問題回報</a>
  ·
  <a href="https://github.com/Pexaccount/SevenEndpointSecurity/releases">下載</a>
  <br />
  <a href="README.en.md">English</a>
  ·
  <a href="README.md">简体中文</a>
  ·
  繁體中文
</p>

### 系統需求

- Windows 10 或 Windows 11（x64）
- 系統管理員權限
- Microsoft Edge WebView2 執行階段

### 使用方式

#### 安裝與啟動

1. 前往 [GitHub Releases](https://github.com/Pexaccount/SevenEndpointSecurity/releases)，下載 **SevenEndpointDownloader**，依照提示完成安裝。
2. 啟動 `SevenEndPoint.exe`。SevenEP 會在背景執行，在系統匣圖示上按一下滑鼠右鍵即可開啟主控台。
3. 如需獨立的 WinUI 3 介面，可安裝 [SevenEndpoint Console](https://github.com/WinDF-NES/SevenEndpointConsole/releases)。主控台支援線上下載外掛程式。

#### 選擇防護模式

預設模式會在處理程序啟動時掃描其映像。若想減少啟動時的干預，可在**主控台 → 設定**中開啟 `DefenseMode`。開啟後會略過處理程序映像掃描，保留行為追蹤和新寫入磁碟的檔案掃描。SevenAgent 仍會攔截部分高可信度威脅。

#### 查看攔截原因

在主控台中選取一筆攔截記錄，開啟**行為鏈**。從父處理程序開始，沿著連線查看它啟動了哪些子處理程序、載入了哪些模組、寫入了哪些檔案。每個節點都會列出相關事件和分數，方便找出觸發攔截的操作。

**處理程序已終止**只代表該處理程序已停止執行。若要確認檔案是否已隔離或復原，請查看相關的檔案處置記錄。

![SevenEP 行為鏈範例，顯示父子處理程序、符合的規則和處置記錄](https://github.com/user-attachments/assets/d9826772-3f96-4255-973a-123183e2058d)

### 防護架構

SevenEP 以 Python 和 C 開發，結合使用者模式偵測與核心模式檔案監控。專案採部分開源方式，公開了行為規則及部分元件的原始碼。

- **Endpoint** 負責處理程序防護、檔案掃描和 ABD 感染防護。
- **SevenAgent** 透過 Windows 事件追蹤（ETW）收集處理程序啟動、模組載入等事件，並比對行為規則。
- **SevenEDRDriver** 透過檔案系統微篩選器（Minifilter）的回呼函式監控檔案操作。
- **Behavior EDR** 將同一處理程序及其子處理程序的證據彙整到行為鏈中，依規則評分，觸發攔截和復原。

開發者可從[專案文件](https://github.com/Pexaccount/SevenEndpointSecurity/tree/main/docs)了解模組分工、掃描 Worker、行為評分及記錄檔，也可查看 [SevenAgent 原始碼與規則](https://github.com/Pexaccount/SevenEndpointSecurity/tree/main/SevenAgent)。

### SevenEngine

SevenEngine V4 使用具有 1,220 項特徵的 LightGBM 模型掃描 Windows PE 檔案。SevenEP 也整合了 Xdows 與 Tanka2 引擎，並提供 [SevenEngine 雲端鑑定](https://sevenengine-cloud.onrender.com/)。

<details>
<summary>查看 2026 年 12 月 5 日的 BrewTotal 評測記錄</summary>

在當日的 [BrewTotal 競技場](http://frp-add.com:53747/arena)排行榜中，SevenEngine 的誤報率為 **0.09%**，是當日受測引擎中第二低的結果。這項結果僅反映該次評測的樣本集。

![BrewTotal 競技場中的 SevenEngine 歷史評測結果](https://github.com/user-attachments/assets/7c72b580-df54-4ead-acba-669303d737cf)

</details>

### 鳴謝

| 貢獻者 | 專案貢獻 | QQ |
| --- | --- | --- |
| [WinDF](https://github.com/WinDF-NES) | 開發 WinUI 3 主控台分支，提供正式、實驗和預覽更新通道 | 3293269439 |
| Shiyi | 提供 Xdows 系列掃描引擎 | 2966643247 |
| QBZ-191 | 提供 Tanka2 命令列呼叫元件 | 3862067059 |
| MEMZUAC（西瓜防毒） | 為 SevenEP 提供上百條行為規則 | 3118296183 |
| 零度C-Mint（SouXiao） | 為 SevenEngine V2 提供惡意樣本特徵 | 3327867352 |

### 意見回報與聯絡方式

遇到誤報、漏報或執行問題，請提交 [GitHub Issue](https://github.com/Pexaccount/SevenEndpointSecurity/issues) 或寄信至 [pextechnology@qq.com](mailto:pextechnology@qq.com)。請附上 SevenEP 版本、Windows 版本、重現步驟和相關事件時間。提交前請隱去記錄檔或螢幕擷取畫面中的個人資訊。

- [SevenEP 官方 QQ 群](https://qm.qq.com/q/5PTqeSIfhm) · [新啟年工作室官網](https://www.newera2625.top/) · [工作室 QQ 群](https://qm.qq.com/q/FcNEgTxFtK)
- 開發者 [Karlmayer](https://github.com/Pexaccount) · [WinDF](https://github.com/WinDF-NES)
- 嗶哩嗶哩 `Karlmayer` · `新启年工作室-NES`

### 授權條款

本專案的使用與散布條款請見 [LICENSE](https://github.com/Pexaccount/SevenEndpointSecurity/blob/main/LICENSE)。
