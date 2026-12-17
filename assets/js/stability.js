const CORS_TARGETS = new Set([
  'https://speed.cloudflare.com/cdn-cgi/trace',
  'https://dns.google/resolve?name=example.com&type=A',
  'https://api.github.com',
  'https://dns.alidns.com/resolve?name=example.com&type=A'
]);

export function computeStabilityStats(samples) {
  const total = samples.length;
  const successes = samples.filter((s) => s.ok).map((s) => s.rtt);
  const lossCount = total - successes.length;
  const lossPct = total ? (lossCount / total) * 100 : 0;

  if (!successes.length) {
    return {
      total,
      successCount: 0,
      lossCount,
      lossPct,
      min: null,
      avg: null,
      p95: null,
      max: null,
      jitter: null,
      score: 0
    };
  }

  const sorted = [...successes].sort((a, b) => a - b);
  const min = sorted[0];
  const max = sorted[sorted.length - 1];
  const avg = successes.reduce((acc, v) => acc + v, 0) / successes.length;
  const p95Idx = Math.min(sorted.length - 1, Math.floor(0.95 * (sorted.length - 1)));
  const p95 = sorted[p95Idx];

  let diffSum = 0;
  for (let i = 1; i < successes.length; i += 1) {
    diffSum += Math.abs(successes[i] - successes[i - 1]);
  }
  const jitter = successes.length > 1 ? diffSum / (successes.length - 1) : 0;

  let score = 100;
  score -= lossPct * 3; // Heavy penalty for packet loss / timeouts
  if (avg > 400) score -= 25;
  else if (avg > 250) score -= 15;
  else if (avg > 150) score -= 7;
  if (jitter > 100) score -= 25;
  else if (jitter > 40) score -= 12;
  else if (jitter > 15) score -= 5;

  return {
    total,
    successCount: successes.length,
    lossCount,
    lossPct,
    min: Math.round(min),
    avg: Math.round(avg),
    p95: Math.round(p95),
    max: Math.round(max),
    jitter: Math.round(jitter),
    score: Math.max(0, Math.min(100, Math.round(score)))
  };
}

export async function probeOnce(baseUrl, timeoutMs = 4000) {
  const sep = baseUrl.includes('?') ? '&' : '?';
  const url = `${baseUrl}${sep}_np=${Date.now()}_${Math.random().toString(36).slice(2, 7)}`;
  const useCors = CORS_TARGETS.has(baseUrl);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  const t0 = performance.now();
  try {
    const res = await fetch(url, {
      mode: useCors ? 'cors' : 'no-cors',
      cache: 'no-store',
      signal: controller.signal
    });
    const rtt = Math.round(performance.now() - t0);
    if (useCors && !res.ok) {
      return { ok: false, rtt, error: `HTTP ${res.status}`, ts: Date.now() };
    }
    return { ok: true, rtt, ts: Date.now() };
  } catch (err) {
    const rtt = Math.round(performance.now() - t0);
    return {
      ok: false,
      rtt,
      error: err?.name === 'AbortError' ? 'Timeout' : String(err?.message || err),
      ts: Date.now()
    };
  } finally {
    clearTimeout(timer);
  }
}

export function drawStabilityChart(canvas, samples) {
  if (!canvas) return;
  const dpr = window.devicePixelRatio || 1;
  const rect = canvas.getBoundingClientRect();
  const width = Math.max(320, Math.round(rect.width || 900));
  const height = Math.max(180, Math.round(rect.height || 220));
  if (canvas.width !== width * dpr || canvas.height !== height * dpr) {
    canvas.width = width * dpr;
    canvas.height = height * dpr;
  }

  const ctx = canvas.getContext('2d');
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctx.clearRect(0, 0, width, height);

  const padL = 46;
  const padR = 16;
  const padT = 16;
  const padB = 26;
  const plotW = width - padL - padR;
  const plotH = height - padT - padB;

  const okRtts = samples.filter((s) => s.ok).map((s) => s.rtt);
  const maxVal = Math.max(150, ...okRtts, 250);
  const yMax = Math.ceil(maxVal / 50) * 50;

  ctx.strokeStyle = 'rgba(148, 163, 184, 0.14)';
  ctx.fillStyle = '#94a3b8';
  ctx.font = '11px ui-monospace, SFMono-Regular, monospace';
  ctx.lineWidth = 1;

  for (let i = 0; i <= 4; i += 1) {
    const val = Math.round((yMax / 4) * i);
    const y = padT + plotH - (val / yMax) * plotH;
    ctx.beginPath();
    ctx.moveTo(padL, y);
    ctx.lineTo(width - padR, y);
    ctx.stroke();
    ctx.fillText(`${val}ms`, 4, y + 4);
  }

  if (!samples.length) {
    ctx.fillStyle = '#64748b';
    ctx.font = '13px sans-serif';
    ctx.fillText('No probe data yet / 暂无压测数据', padL + 16, padT + plotH / 2);
    return;
  }

  const visible = samples.slice(-60);
  const step = plotW / Math.max(1, visible.length);
  const barW = Math.max(4, Math.min(18, step * 0.62));

  visible.forEach((s, idx) => {
    const x = padL + idx * step + (step - barW) / 2;
    if (!s.ok) {
      ctx.fillStyle = 'rgba(239, 68, 68, 0.85)';
      ctx.fillRect(x, padT, barW, plotH);
      return;
    }
    const barH = Math.max(3, (Math.min(s.rtt, yMax) / yMax) * plotH);
    const y = padT + plotH - barH;
    ctx.fillStyle = s.rtt <= 120 ? '#22c55e' : s.rtt <= 280 ? '#f59e0b' : '#ef4444';
    ctx.fillRect(x, y, barW, barH);
  });

  // Connect successful points with subtle polyline
  ctx.beginPath();
  ctx.strokeStyle = 'rgba(56, 189, 248, 0.9)';
  ctx.lineWidth = 1.8;
  let started = false;
  visible.forEach((s, idx) => {
    if (!s.ok) {
      started = false;
      return;
    }
    const cx = padL + idx * step + step / 2;
    const cy = padT + plotH - (Math.min(s.rtt, yMax) / yMax) * plotH;
    if (!started) {
      ctx.moveTo(cx, cy);
      started = true;
    } else {
      ctx.lineTo(cx, cy);
    }
  });
  ctx.stroke();

  ctx.fillStyle = '#94a3b8';
  ctx.font = '11px ui-monospace, SFMono-Regular, monospace';
  ctx.fillText(`Samples: ${samples.length}`, padL, height - 6);
}
