# NetPulse

[中文说明](#中文说明) | [English](#english)

---

## 中文说明

**NetPulse** 是一个**纯静态、零后端、开箱即用**的浏览器端网络诊断面板，可直接部署到 **GitHub Pages**，用于快速评估代理节点或本地出口的 **IP 纯净度、网络稳定度、泄露风险与连通性能**。

### 核心功能

1. **网络 IP 纯净度与多源画像**
   - 聚合 `ipapi.is`、`ipwho.is`、`FreeIPAPI`、`GeoJS`、`IPLocation.net`、`Blackbox (ipinfo.app)`、`Cloudflare Trace` 与 `ipify (IPv4 / IPv6)` 多源数据。
   - **透明可解释评分（0–100）**：依据 Bogon 保留地址、Blackbox 代理/机房标记、FreeIPAPI `isProxy`、ASN/运营商类型（家宽 ISP vs 数据中心）、Cloudflare WARP 状态、以及多库国家定位是否漂移（辅助发现“IP 送中 / 定位偏移”）给出分项扣分明细。
   - 支持手动输入任意 IPv4 / IPv6 地址查询，或留空自动检测当前浏览器出口。

2. **网络稳定度实时压测**
   - 支持高频（`500 ms` / `1000 ms`）突发（`20` / `40` 次）或持续监控模式，可选 Cloudflare Edge、Google Static、Google DoH、GitHub API、AliDNS DoH 等基准节点。
   - 实时绘制延迟柱状与折线图，并计算 **Min / Avg / P95 / Max RTT**、**抖动（Jitter）** 与 **超时丢包率**。

3. **WebRTC 与 DNS 泄露 / 污染检测**
   - 通过浏览器 `RTCPeerConnection` + STUN 检测 ICE 候选地址，识别是否暴露本地内网 IP（RFC1918）或与 HTTP 出口不一致的真实公网 IP。
   - 并发比对 `Cloudflare DoH`、`Google DoH` 与 `AliDNS DoH` 对 `x.com`、`gemini.google.com`、`chatgpt.com`、`www.youtube.com` 的解析结果，辅助排查国内 DNS 污染与分流误命中。

4. **AI / 流媒体连通性与轻量边缘测速**
   - 浏览器端实测 `Google Gemini`、`ChatGPT`、`Claude`、`YouTube`、`Netflix`、`GitHub` 可达性与握手延迟，并结合出口国家码标示地区兼容提示。
   - 基于 `speed.cloudflare.com/__down` 测量 **首包延迟（TTFB）** 与 **下行吞吐速率（Mbps）**。

5. **节点横向对比与报告导出**
   - 每次检测可保存至浏览器 `localStorage`，方便切换不同代理节点后横向对比纯净度、延迟、抖动与速率。
   - 支持一键复制 **Markdown 诊断报告**、导出 **JSON**，以及 **中文 / English** 界面切换。

### 浏览器端限制说明

- 受浏览器同源策略（CORS）限制，纯静态页面在探测第三方 AI / 流媒体端点时仅能测量连接可达性、耗时及出口地区兼容性，无法读取登录态页面内容或账号级锁区状态。
- 本工具所有请求均由你的浏览器本地直接发起，不经过任何自建中转服务器，也不收集或上传任何检测数据。

### 本地运行

无需安装依赖或构建步骤，在项目根目录启动任意静态文件服务器即可：

```bash
python3 -m http.server 8080
```

然后打开浏览器访问 `http://localhost:8080`。

### 部署到 GitHub Pages

仓库已内置 `.github/workflows/pages.yml`：
1. 将代码推送到 GitHub 仓库的 `main` 分支；
2. 进入仓库 **Settings → Pages → Build and deployment**，将 **Source** 选为 **GitHub Actions**；
3. 等待 Workflow 运行完成后即可通过 `https://<你的用户名>.github.io/<仓库名>/` 访问。

### 项目结构

```text
net-pulse/
├── index.html                    # 单页应用入口与布局
├── assets/
│   ├── css/
│   │   └── styles.css            # 响应式暗色遥测界面样式
│   └── js/
│       ├── main.js               # 状态管理、i18n、历史对比与导出
│       ├── ipPurity.js           # 多源 IP 纯净度与 GeoIP 交叉比对
│       ├── stability.js          # 连续 RTT/Jitter/丢包压测与 Canvas 图表
│       ├── leaks.js              # WebRTC ICE 与三方 DoH 污染比对
│       └── unlockAndSpeed.js     # AI/流媒体可达性与 Cloudflare 边缘测速
└── .github/workflows/
    └── pages.yml                 # GitHub Pages 自动部署工作流
```

---

## English

**NetPulse** is a **zero-backend, pure-static** browser diagnostic dashboard ready for **GitHub Pages**. It helps evaluate proxy or local egress **IP purity, connection stability, WebRTC/DNS leaks, service reachability, and edge download speed**.

### Features

- **IP Purity & Multi-Source GeoIP Cross-Check**: Aggregates `ipapi.is`, `ipwho.is`, `FreeIPAPI`, `GeoJS`, `IPLocation.net`, `Blackbox (ipinfo.app)`, `Cloudflare Trace`, and `ipify (IPv4/IPv6)` with an auditable 0–100 score breakdown (proxy/datacenter flags, ASN classification, WARP detection, and cross-provider GeoIP drift).
- **Real-Time Stability Monitor**: Configurable burst (`20` / `40` probes) or continuous monitoring at `500 ms` / `1000 ms` intervals with live Canvas visualization for Min / Avg / P95 / Max RTT, Jitter, and timeout/loss percentage.
- **WebRTC & DoH DNS Leak / Poisoning Check**: Inspects WebRTC ICE candidates against your HTTP exit IP and compares `Cloudflare DoH`, `Google DoH`, and `AliDNS DoH` responses.
- **AI / Streaming Reachability & Edge Speed Test**: Probes reachability/latency to Gemini, ChatGPT, Claude, YouTube, Netflix, and GitHub, plus a 5 MB Cloudflare edge download speed & TTFB test.
- **Node Snapshot Comparison & Export**: Stores snapshots in `localStorage` for side-by-side node comparisons and exports Markdown or JSON diagnostic reports.

### Local Development

```bash
python3 -m http.server 8080
```

Open `http://localhost:8080`.
