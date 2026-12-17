import { runIpPurityCheck } from './ipPurity.js';
import { computeStabilityStats, drawStabilityChart, probeOnce } from './stability.js';
import { runDnsCompareCheck, runWebRtcLeakCheck } from './leaks.js';
import { runEdgeSpeedTest, runServiceReachability } from './unlockAndSpeed.js';

const STORAGE_KEY = 'netpulse_history_v1';

const I18N = {
  zh: {
    subtitle: 'IP 纯净度 · 稳定性监控 · 泄露与连通诊断',
    runAll: '一键全面检测',
    copyReport: '复制报告',
    exportJson: '导出 JSON',
    kpiExitIp: '当前出口 IP',
    kpiPurity: 'IP 纯净度评分',
    kpiStability: '网络稳定度',
    kpiLeak: '泄露与协议栈',
    waiting: '等待检测…',
    purityTitle: '1. 网络 IP 纯净度与多源画像',
    purityDesc: '聚合多源公开 GeoIP、ASN 归属、代理/机房黑名单与 Cloudflare 边缘信息，交叉比对定位一致性。',
    customIpPlaceholder: '留空检测本机出口，或输入 IPv4/IPv6 查询',
    testPurity: '检测纯净度',
    notTested: '尚未检测',
    sourceCompare: '多源数据库定位与风控交叉比对',
    colSource: '数据源',
    colIp: '识别 IP',
    colLocation: '归属地',
    colAsn: 'ASN / 运营商',
    colRisk: '纯净/风险标记',
    clickToStart: '点击上方按钮开始检查…',
    stabilityTitle: '2. 网络稳定度实时压测',
    stabilityDesc: '连续高频 HTTP 探测目标节点，统计真实往返延迟（RTT）、抖动（Jitter）、P95 延迟与超时丢包率。',
    startStability: '开始压测',
    stopStability: '停止压测',
    metricMin: '最低',
    metricAvg: '平均',
    metricP95: 'P95',
    metricMax: '最高',
    metricJitter: '抖动 Jitter',
    metricLoss: '丢包 / 超时',
    leakTitle: '3. WebRTC 与 DNS 泄露/污染检测',
    leakDesc: '探测浏览器 WebRTC ICE 候选地址是否暴露真实公网/内网 IP，并对比海外 DoH 与国内 DoH 解析差异。',
    testLeaks: '检测泄露',
    webrtcHeading: 'WebRTC ICE 候选地址',
    dnsHeading: 'DoH 解析比对（污染检测）',
    colDomain: '域名',
    colStatus: '状态',
    unlockSpeedTitle: '4. AI / 流媒体连通性与轻量测速',
    unlockSpeedDesc: '浏览器端真实连通与延迟探测，并测量 Cloudflare 边缘下载吞吐与 TTFB。',
    testReachability: '连通检测',
    testSpeed: '边缘测速',
    speedDownload: '下行吞吐',
    speedTtfb: '首包 TTFB',
    speedSize: '测试样本',
    serviceProbeHeading: '常用服务与 AI 端点可达性（浏览器实测）',
    corsNote: '说明：受浏览器同源策略（CORS）限制，纯静态前端只能测量服务可达性、握手耗时与出口 IP 地区兼容度，无法读取第三方页面登录态或账号锁区提示。',
    historyTitle: '5. 节点对比记录（本地保存）',
    historyDesc: '每次检测自动保留在浏览器本地，方便你切换不同代理节点后横向对比纯净度、延迟与下行速率。',
    saveSnapshot: '保存当前快照',
    clearHistory: '清空记录',
    colTime: '时间',
    colPurityScore: '纯净度',
    colLatencyJitter: '均延迟 / 抖动 / 丢包',
    colSpeed: '下行速率',
    noHistory: '暂无快照记录。',
    footerNote: 'NetPulse · 纯静态零后端架构 · 所有检测均在你的浏览器本地实时发起',
    verdictGood: '较纯净 / 低风险',
    verdictWarn: '中等 / 机房或共享特征',
    verdictBad: '高风险 / 强代理特征',
    sigBogon: 'Bogon 保留地址',
    sigBogonClean: '非保留地址',
    sigBlackboxFlagged: 'Blackbox 标记为代理/机房',
    sigBlackboxClean: 'Blackbox 未标记代理',
    sigBlackboxUnknown: 'Blackbox 暂无响应',
    sigFreeipProxy: 'FreeIPAPI 判定为代理',
    sigFreeipClean: 'FreeIPAPI 非代理',
    sigTypeDatacenter: 'ASN 含机房/云厂商特征',
    sigTypeIsp: 'ASN 呈原生家宽/运营商特征',
    sigTypeMixed: 'ASN 含混合运营/数据中心特征',
    sigTypeUnknown: 'ASN 类型未知',
    sigWarp: 'Cloudflare WARP 出口',
    sigGeoDrift: '多库定位存在漂移',
    sigGeoConsistent: '多库定位一致'
  },
  en: {
    subtitle: 'IP Purity · Stability Monitor · Leak & Reachability Diagnostics',
    runAll: 'Run Full Suite',
    copyReport: 'Copy Markdown',
    exportJson: 'Export JSON',
    kpiExitIp: 'Exit IP',
    kpiPurity: 'IP Purity Score',
    kpiStability: 'Network Stability',
    kpiLeak: 'Leaks & Stack',
    waiting: 'Waiting…',
    purityTitle: '1. IP Purity & Multi-Source Profile',
    purityDesc: 'Aggregates multiple CORS GeoIP feeds, ASN ownership, proxy risk flags, and Cloudflare edge telemetry.',
    customIpPlaceholder: 'Leave empty for current exit IP, or enter IPv4/IPv6',
    testPurity: 'Check Purity',
    notTested: 'Not Tested',
    sourceCompare: 'Cross-Provider GeoIP & Risk Comparison',
    colSource: 'Provider',
    colIp: 'Detected IP',
    colLocation: 'Location',
    colAsn: 'ASN / Carrier',
    colRisk: 'Risk / Purity Flag',
    clickToStart: 'Click the button above to start…',
    stabilityTitle: '2. Real-Time Stability Probe',
    stabilityDesc: 'Continuous HTTP probes measuring RTT, RFC-style Jitter, P95 latency, and timeout/loss rate.',
    startStability: 'Start Probe',
    stopStability: 'Stop Probe',
    metricMin: 'Min',
    metricAvg: 'Avg',
    metricP95: 'P95',
    metricMax: 'Max',
    metricJitter: 'Jitter',
    metricLoss: 'Loss / Timeout',
    leakTitle: '3. WebRTC & DNS Leak / Poisoning Check',
    leakDesc: 'Inspects browser WebRTC ICE candidates and compares overseas DoH resolvers against AliDNS.',
    testLeaks: 'Check Leaks',
    webrtcHeading: 'WebRTC ICE Candidates',
    dnsHeading: 'DoH Resolution Comparison',
    colDomain: 'Domain',
    colStatus: 'Status',
    unlockSpeedTitle: '4. AI / Streaming Reachability & Edge Speed',
    unlockSpeedDesc: 'Measures browser reachability/latency plus Cloudflare edge throughput and TTFB.',
    testReachability: 'Probe Services',
    testSpeed: 'Run Speed Test',
    speedDownload: 'Download',
    speedTtfb: 'TTFB',
    speedSize: 'Payload',
    serviceProbeHeading: 'Service & AI Endpoint Reachability',
    corsNote: 'Note: Due to browser CORS restrictions, a static web app verifies reachability, handshake RTT, and exit-country compatibility, not logged-in account locks.',
    historyTitle: '5. Local Node Comparison History',
    historyDesc: 'Saved in browser localStorage so you can switch proxies and compare purity, stability, and speed.',
    saveSnapshot: 'Save Snapshot',
    clearHistory: 'Clear',
    colTime: 'Time',
    colPurityScore: 'Purity',
    colLatencyJitter: 'Avg / Jitter / Loss',
    colSpeed: 'Download',
    noHistory: 'No snapshots saved yet.',
    footerNote: 'NetPulse · Zero-backend static web app · All probes run live from your browser',
    verdictGood: 'Clean / Low Risk',
    verdictWarn: 'Moderate / Hosting or Shared',
    verdictBad: 'High Risk / Flagged Proxy',
    sigBogon: 'Bogon / Reserved IP',
    sigBogonClean: 'Routable Public IP',
    sigBlackboxFlagged: 'Blackbox Proxy/DC Flag (Y)',
    sigBlackboxClean: 'Blackbox Clean (N)',
    sigBlackboxUnknown: 'Blackbox Unavailable',
    sigFreeipProxy: 'FreeIPAPI isProxy: true',
    sigFreeipClean: 'FreeIPAPI isProxy: false',
    sigTypeDatacenter: 'Hosting / Datacenter ASN',
    sigTypeIsp: 'Carrier / ISP ASN Pattern',
    sigTypeMixed: 'Mixed ISP & Hosting ASN',
    sigTypeUnknown: 'Unknown ASN Type',
    sigWarp: 'Cloudflare WARP Active',
    sigGeoDrift: 'Cross-Provider Geo Drift',
    sigGeoConsistent: 'Consistent GeoIP'
  }
};

const state = {
  lang: 'zh',
  purity: null,
  stabilitySamples: [],
  stabilityStats: null,
  stabilityRunning: false,
  stabilityTimer: null,
  webrtc: null,
  dnsRows: null,
  services: null,
  speed: null
};

function esc(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function t(key) {
  return I18N[state.lang]?.[key] || I18N.zh[key] || key;
}

function setToast(msg) {
  const el = document.getElementById('toast-status');
  if (el) el.textContent = msg;
}

function applyTranslations() {
  document.documentElement.lang = state.lang === 'zh' ? 'zh-CN' : 'en';
  document.querySelectorAll('[data-i18n]').forEach((el) => {
    const key = el.getAttribute('data-i18n');
    if (key && I18N[state.lang][key]) el.textContent = I18N[state.lang][key];
  });
  document.querySelectorAll('[data-i18n-placeholder]').forEach((el) => {
    const key = el.getAttribute('data-i18n-placeholder');
    if (key && I18N[state.lang][key]) el.placeholder = I18N[state.lang][key];
  });
  const btnStab = document.getElementById('btn-toggle-stability');
  if (btnStab) btnStab.textContent = state.stabilityRunning ? t('stopStability') : t('startStability');
  if (state.purity) renderPurity(state.purity);
  if (state.webrtc || state.dnsRows) renderLeaks();
  if (state.services) renderServices(state.services);
}

function signalLabel(sig) {
  const map = {
    bogon: t('sigBogon'),
    bogonClean: t('sigBogonClean'),
    blackboxFlagged: t('sigBlackboxFlagged'),
    blackboxClean: t('sigBlackboxClean'),
    blackboxUnknown: t('sigBlackboxUnknown'),
    freeipProxy: t('sigFreeipProxy'),
    freeipClean: t('sigFreeipClean'),
    typeDatacenter: t('sigTypeDatacenter'),
    typeIsp: t('sigTypeIsp'),
    typeMixed: t('sigTypeMixed'),
    typeUnknown: t('sigTypeUnknown'),
    cfWarpActive: t('sigWarp'),
    geoDrift: t('sigGeoDrift'),
    geoConsistent: t('sigGeoConsistent')
  };
  const base = map[sig.key] || sig.key;
  return sig.detail ? `${base} (${sig.detail})` : base;
}

function renderPurity(res) {
  document.getElementById('kpi-ip').textContent = res.ip;
  document.getElementById('kpi-geo').textContent = `${res.countryCode} · ${res.city} · ${res.asnOrg}`;

  const tier = res.score >= 80 ? 'good' : res.score >= 55 ? 'warn' : 'bad';
  const verdict = res.score >= 80 ? t('verdictGood') : res.score >= 55 ? t('verdictWarn') : t('verdictBad');

  document.getElementById('kpi-purity').textContent = `${res.score} / 100`;
  document.getElementById('kpi-purity-tag').textContent = verdict;

  const ring = document.getElementById('purity-ring');
  ring.className = `score-ring ${tier}`;
  document.getElementById('purity-score-num').textContent = String(res.score);
  document.getElementById('purity-verdict').textContent = verdict;

  const sigUl = document.getElementById('purity-signals');
  sigUl.innerHTML = res.signals
    .map((s) => {
      const badgeClass = s.status === 'ok' ? 'badge-ok' : s.status === 'warn' ? 'badge-warn' : s.status === 'bad' ? 'badge-bad' : 'badge-neutral';
      const deltaText = s.delta === 0 ? 'OK' : String(s.delta);
      return `<li><span>${esc(signalLabel(s))}</span><span class="badge ${badgeClass}">${esc(deltaText)}</span></li>`;
    })
    .join('');

  const cfEdge = res.cfTrace ? `${res.cfTrace.colo || '?'} · warp=${res.cfTrace.warp || '?'} · ${res.cfTrace.http || ''}` : '—';
  const stackInfo = `v4: ${res.ipv4 || '—'} | v6: ${res.ipv6 || 'None'}`;
  const kvData = [
    ['IPv4 / IPv6', stackInfo],
    ['ASN / Org', res.asnLabel],
    ['Timezone', res.timezone],
    ['Cloudflare Edge', cfEdge],
    ['Geo Consensus', res.uniqueCountries.join(', ') || '—'],
    ['Network Type', res.netType.toUpperCase()]
  ];
  document.getElementById('purity-kv').innerHTML = kvData
    .map(([k, v]) => `<div class="kv-item"><span>${esc(k)}</span><strong class="mono">${esc(v)}</strong></div>`)
    .join('');

  document.getElementById('purity-sources-body').innerHTML = res.sources
    .map((s) => {
      const cls = s.riskLevel === 'ok' ? 'badge-ok' : s.riskLevel === 'bad' ? 'badge-bad' : 'badge-neutral';
      return `<tr>
        <td><strong>${esc(s.name)}</strong></td>
        <td class="mono">${esc(s.ip)}</td>
        <td>${esc(s.location)}</td>
        <td class="mono">${esc(s.asn)}</td>
        <td><span class="badge ${cls}">${esc(s.risk)}</span></td>
      </tr>`;
    })
    .join('');

  if (res.ipv6) {
    document.getElementById('kpi-leak-meta').textContent = `IPv6 Active (${res.ipv6.slice(0, 18)}…)`;
  } else {
    document.getElementById('kpi-leak-meta').textContent = 'IPv4 Only';
  }
}

function renderStability(stats) {
  document.getElementById('stat-min').textContent = stats.min != null ? `${stats.min} ms` : '—';
  document.getElementById('stat-avg').textContent = stats.avg != null ? `${stats.avg} ms` : '—';
  document.getElementById('stat-p95').textContent = stats.p95 != null ? `${stats.p95} ms` : '—';
  document.getElementById('stat-max').textContent = stats.max != null ? `${stats.max} ms` : '—';
  document.getElementById('stat-jitter').textContent = stats.jitter != null ? `${stats.jitter} ms` : '—';
  document.getElementById('stat-loss').textContent = `${stats.lossPct.toFixed(1)}% (${stats.lossCount}/${stats.total})`;

  document.getElementById('kpi-stability').textContent = stats.total ? `${stats.score} / 100` : '—';
  document.getElementById('kpi-stability-meta').textContent =
    stats.avg != null ? `avg ${stats.avg}ms · jitter ${stats.jitter}ms · loss ${stats.lossPct.toFixed(0)}%` : 'All timed out';

  drawStabilityChart(document.getElementById('stability-chart'), state.stabilitySamples);
}

function renderLeaks() {
  const webrtcEl = document.getElementById('webrtc-results');
  if (state.webrtc) {
    const w = state.webrtc;
    const rows = [];
    if (!w.supported) {
      rows.push('<div class="stack-item"><span>WebRTC</span><span class="badge badge-neutral">Unsupported</span></div>');
    } else if (!w.candidates.length) {
      rows.push('<div class="stack-item"><span>ICE Candidates</span><span class="badge badge-ok">Protected / No IP Exposed</span></div>');
    } else {
      if (w.publicIps.length) {
        const cls = w.leaked ? 'badge-bad' : 'badge-ok';
        const msg = w.leaked ? 'LEAK (Differs from Exit IP)' : 'Matches Exit IP';
        rows.push(`<div class="stack-item"><span class="mono">Public: ${esc(w.publicIps.join(', '))}</span><span class="badge ${cls}">${msg}</span></div>`);
      }
      if (w.localIps.length) {
        rows.push(`<div class="stack-item"><span class="mono">Local LAN: ${esc(w.localIps.join(', '))}</span><span class="badge badge-warn">RFC1918 Exposed</span></div>`);
      }
      if (w.mdnsHosts.length) {
        rows.push(`<div class="stack-item"><span class="mono">mDNS: ${esc(w.mdnsHosts.join(', '))}</span><span class="badge badge-ok">Obfuscated (.local)</span></div>`);
      }
    }
    webrtcEl.innerHTML = rows.join('');

    const leakText = w.leaked ? 'WebRTC LEAK' : 'No WebRTC Leak';
    document.getElementById('kpi-leak').textContent = leakText;
  }

  if (state.dnsRows) {
    document.getElementById('dns-compare-body').innerHTML = state.dnsRows
      .map((r) => {
        const cls = r.status === 'consistent' ? 'badge-ok' : r.status === 'poisoned' ? 'badge-warn' : 'badge-bad';
        const label = r.status === 'consistent' ? 'Consistent' : r.status === 'poisoned' ? 'AliDNS Differs / Poisoned' : 'Over-wall DoH Failed';
        return `<tr>
          <td class="mono">${esc(r.domain)}</td>
          <td class="mono">${esc(r.cfIp)}</td>
          <td class="mono">${esc(r.gIp)}</td>
          <td class="mono">${esc(r.aliIp)}</td>
          <td><span class="badge ${cls}">${label}</span></td>
        </tr>`;
      })
      .join('');
  }
}

function renderServices(items) {
  document.getElementById('service-grid').innerHTML = items
    .map((item) => {
      let cls = 'badge-ok';
      let txt = `Reachable · ${item.rtt}ms`;
      if (item.regionStatus === 'unreachable') {
        cls = 'badge-bad';
        txt = item.error || 'Timeout';
      } else if (item.regionStatus === 'region_blocked') {
        cls = 'badge-warn';
        txt = `RTT ${item.rtt}ms · ${item.exitCountryCode} Restricted`;
      }
      return `<div class="service-card"><strong>${esc(item.name)}</strong><span class="badge ${cls}">${esc(txt)}</span></div>`;
    })
    .join('');
}

function loadHistory() {
  try {
    return JSON.parse(localStorage.getItem(STORAGE_KEY) || '[]');
  } catch {
    return [];
  }
}

function saveHistoryEntry() {
  if (!state.purity && !state.stabilityStats && !state.speed) return;
  const list = loadHistory();
  const entry = {
    time: new Date().toLocaleTimeString(),
    ip: state.purity?.ip || '—',
    location: state.purity
      ? `${state.purity.countryCode}${state.purity.cfTrace?.colo ? ` · ${state.purity.cfTrace.colo}` : ''}`
      : '—',
    purity: state.purity ? `${state.purity.score}/100` : '—',
    stability: state.stabilityStats?.avg != null
      ? `${state.stabilityStats.avg}ms / ${state.stabilityStats.jitter}ms / ${state.stabilityStats.lossPct.toFixed(0)}%`
      : '—',
    speed: state.speed?.mbps != null ? `${state.speed.mbps} Mbps` : '—'
  };
  list.unshift(entry);
  localStorage.setItem(STORAGE_KEY, JSON.stringify(list.slice(0, 15)));
  renderHistory();
}

function renderHistory() {
  const list = loadHistory();
  const body = document.getElementById('history-body');
  if (!list.length) {
    body.innerHTML = `<tr><td colspan="6" class="muted">${esc(t('noHistory'))}</td></tr>`;
    return;
  }
  body.innerHTML = list
    .map(
      (item) => `<tr>
        <td class="mono">${esc(item.time)}</td>
        <td class="mono">${esc(item.ip)}</td>
        <td>${esc(item.location)}</td>
        <td class="mono">${esc(item.purity)}</td>
        <td class="mono">${esc(item.stability)}</td>
        <td class="mono">${esc(item.speed)}</td>
      </tr>`
    )
    .join('');
}

async function handlePurityCheck() {
  const btn = document.getElementById('btn-check-purity');
  btn.disabled = true;
  setToast('Checking IP purity...');
  try {
    const customIp = document.getElementById('input-custom-ip').value;
    const res = await runIpPurityCheck(customIp);
    state.purity = res;
    renderPurity(res);
    setToast(`IP purity done (${res.ip})`);
    return res;
  } finally {
    btn.disabled = false;
  }
}

async function startStabilityProbe() {
  if (state.stabilityRunning) {
    state.stabilityRunning = false;
    if (state.stabilityTimer) clearTimeout(state.stabilityTimer);
    document.getElementById('btn-toggle-stability').textContent = t('startStability');
    setToast('Stability probe stopped');
    return;
  }

  const target = document.getElementById('select-target').value;
  const maxCount = Number(document.getElementById('select-count').value);
  const intervalMs = Number(document.getElementById('select-interval').value);

  state.stabilitySamples = [];
  state.stabilityRunning = true;
  document.getElementById('btn-toggle-stability').textContent = t('stopStability');
  setToast('Running stability probe...');

  const loop = async () => {
    if (!state.stabilityRunning) return;
    const sample = await probeOnce(target, 4000);
    if (!state.stabilityRunning) return;
    state.stabilitySamples.push(sample);
    state.stabilityStats = computeStabilityStats(state.stabilitySamples);
    renderStability(state.stabilityStats);

    if (maxCount > 0 && state.stabilitySamples.length >= maxCount) {
      state.stabilityRunning = false;
      document.getElementById('btn-toggle-stability').textContent = t('startStability');
      setToast(`Stability done (${state.stabilitySamples.length} probes)`);
      return;
    }
    state.stabilityTimer = setTimeout(loop, intervalMs);
  };

  await loop();
}

async function handleLeakCheck() {
  const btn = document.getElementById('btn-check-leaks');
  btn.disabled = true;
  setToast('Checking WebRTC & DoH leaks...');
  try {
    const [webrtc, dnsRows] = await Promise.all([
      runWebRtcLeakCheck(state.purity?.ip || ''),
      runDnsCompareCheck()
    ]);
    state.webrtc = webrtc;
    state.dnsRows = dnsRows;
    renderLeaks();
    setToast('Leak check done');
  } finally {
    btn.disabled = false;
  }
}

async function handleServiceProbe() {
  const btn = document.getElementById('btn-check-unlock');
  btn.disabled = true;
  setToast('Probing services...');
  try {
    const cc = state.purity?.countryCode || '';
    const items = await runServiceReachability(cc);
    state.services = items;
    renderServices(items);
    setToast('Service probe done');
  } finally {
    btn.disabled = false;
  }
}

async function handleSpeedTest() {
  const btn = document.getElementById('btn-run-speed');
  btn.disabled = true;
  const bar = document.getElementById('speed-progress');
  bar.style.width = '0%';
  setToast('Running 5MB Cloudflare edge speed test...');
  try {
    const res = await runEdgeSpeedTest((pct) => {
      bar.style.width = `${pct}%`;
    });
    state.speed = res;
    document.getElementById('speed-mbps').textContent = res.ok ? `${res.mbps} Mbps` : (res.error || 'Failed');
    document.getElementById('speed-ttfb').textContent = res.ttfbMs != null ? `${res.ttfbMs} ms` : '—';
    document.getElementById('speed-bytes').textContent = res.bytes ? `${(res.bytes / 1048576).toFixed(2)} MB` : '—';
    setToast(res.ok ? `Speed test: ${res.mbps} Mbps` : 'Speed test failed');
  } finally {
    btn.disabled = false;
  }
}

async function handleRunAll() {
  const btn = document.getElementById('btn-run-all');
  btn.disabled = true;
  try {
    await handlePurityCheck();
    await Promise.all([handleLeakCheck(), handleServiceProbe(), handleSpeedTest()]);
    document.getElementById('select-count').value = '20';
    if (!state.stabilityRunning) {
      await startStabilityProbe();
      // Wait for the 20 probes or let user see live updates
      const pollDone = setInterval(() => {
        if (!state.stabilityRunning) {
          clearInterval(pollDone);
          saveHistoryEntry();
        }
      }, 600);
    }
  } finally {
    btn.disabled = false;
  }
}

function buildMarkdownReport() {
  const lines = [
    `# NetPulse Diagnostic Report (${new Date().toISOString()})`,
    '',
    `- **Exit IP**: ${state.purity?.ip || 'N/A'} (${state.purity?.countryCode || '?'} · ${state.purity?.asnLabel || '?'})`,
    `- **IP Purity Score**: ${state.purity ? `${state.purity.score}/100` : 'N/A'}`,
    `- **IPv6**: ${state.purity?.ipv6 || 'None'}`,
    `- **Cloudflare Trace**: ${state.purity?.cfTrace ? `loc=${state.purity.cfTrace.loc}, colo=${state.purity.cfTrace.colo}, warp=${state.purity.cfTrace.warp}` : 'N/A'}`,
    `- **Stability**: ${state.stabilityStats ? `avg ${state.stabilityStats.avg}ms, jitter ${state.stabilityStats.jitter}ms, p95 ${state.stabilityStats.p95}ms, loss ${state.stabilityStats.lossPct.toFixed(1)}%` : 'N/A'}`,
    `- **Edge Speed**: ${state.speed?.ok ? `${state.speed.mbps} Mbps (TTFB ${state.speed.ttfbMs}ms)` : 'N/A'}`,
    `- **WebRTC Public IPs**: ${state.webrtc?.publicIps?.join(', ') || 'None / Protected'} (leaked=${Boolean(state.webrtc?.leaked)})`
  ];
  return lines.join('\n');
}

function bindEvents() {
  document.getElementById('btn-check-purity').addEventListener('click', handlePurityCheck);
  document.getElementById('btn-toggle-stability').addEventListener('click', startStabilityProbe);
  document.getElementById('btn-check-leaks').addEventListener('click', handleLeakCheck);
  document.getElementById('btn-check-unlock').addEventListener('click', handleServiceProbe);
  document.getElementById('btn-run-speed').addEventListener('click', handleSpeedTest);
  document.getElementById('btn-run-all').addEventListener('click', handleRunAll);

  document.getElementById('btn-save-snapshot').addEventListener('click', () => {
    saveHistoryEntry();
    setToast('Snapshot saved');
  });
  document.getElementById('btn-clear-history').addEventListener('click', () => {
    localStorage.removeItem(STORAGE_KEY);
    renderHistory();
    setToast('History cleared');
  });

  document.getElementById('btn-export-md').addEventListener('click', async () => {
    const md = buildMarkdownReport();
    try {
      await navigator.clipboard.writeText(md);
      setToast('Markdown report copied');
    } catch {
      setToast('Copy blocked by browser');
    }
  });

  document.getElementById('btn-export-json').addEventListener('click', () => {
    const blob = new Blob([JSON.stringify(state, null, 2)], { type: 'application/json' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = `netpulse-report-${Date.now()}.json`;
    a.click();
    URL.revokeObjectURL(a.href);
    setToast('JSON exported');
  });

  document.getElementById('btn-lang').addEventListener('click', () => {
    state.lang = state.lang === 'zh' ? 'en' : 'zh';
    applyTranslations();
  });

  window.addEventListener('resize', () => {
    drawStabilityChart(document.getElementById('stability-chart'), state.stabilitySamples);
  });
}

bindEvents();
applyTranslations();
renderHistory();
drawStabilityChart(document.getElementById('stability-chart'), []);
