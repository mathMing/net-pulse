const UNSUPPORTED_AI_REGIONS = new Set(['CN', 'HK', 'MO', 'RU', 'BY', 'KP', 'IR', 'SY', 'CU']);

async function probeServiceEndpoint(service) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 4500);
  const t0 = performance.now();
  try {
    await fetch(`${service.url}${service.url.includes('?') ? '&' : '?'}_np=${Date.now()}`, {
      mode: 'no-cors',
      cache: 'no-store',
      signal: controller.signal
    });
    const rtt = Math.round(performance.now() - t0);
    return { ...service, reachable: true, rtt };
  } catch (err) {
    const rtt = Math.round(performance.now() - t0);
    return {
      ...service,
      reachable: false,
      rtt,
      error: err?.name === 'AbortError' ? 'Timeout' : 'Blocked/Err'
    };
  } finally {
    clearTimeout(timer);
  }
}

export async function runServiceReachability(exitCountryCode = '') {
  const services = [
    { id: 'gemini', name: 'Google Gemini', url: 'https://gemini.google.com/favicon.ico', aiRestricted: true },
    { id: 'chatgpt', name: 'ChatGPT (OpenAI)', url: 'https://chatgpt.com/favicon.ico', aiRestricted: true },
    { id: 'claude', name: 'Claude (Anthropic)', url: 'https://claude.ai/favicon.ico', aiRestricted: true },
    { id: 'youtube', name: 'YouTube', url: 'https://www.youtube.com/favicon.ico', aiRestricted: false },
    { id: 'netflix', name: 'Netflix', url: 'https://www.netflix.com/favicon.ico', aiRestricted: false },
    { id: 'github', name: 'GitHub', url: 'https://github.com/favicon.ico', aiRestricted: false }
  ];

  const cc = (exitCountryCode || '').toUpperCase();
  const results = await Promise.all(services.map(probeServiceEndpoint));

  return results.map((item) => {
    let regionStatus = 'ok';
    if (!item.reachable) {
      regionStatus = 'unreachable';
    } else if (item.aiRestricted && cc && UNSUPPORTED_AI_REGIONS.has(cc)) {
      regionStatus = 'region_blocked';
    }
    return { ...item, regionStatus, exitCountryCode: cc || '—' };
  });
}

export async function runEdgeSpeedTest(onProgress) {
  const testBytes = 5 * 1024 * 1024; // 5 MB lightweight edge sample
  const url = `https://speed.cloudflare.com/__down?bytes=${testBytes}&_np=${Date.now()}`;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 20000);

  const tStart = performance.now();
  let ttfbMs = null;
  let received = 0;

  try {
    const res = await fetch(url, { cache: 'no-store', signal: controller.signal });
    ttfbMs = Math.round(performance.now() - tStart);
    if (!res.ok) throw new Error(`HTTP ${res.status}`);

    if (res.body && typeof res.body.getReader === 'function') {
      const reader = res.body.getReader();
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        received += value.byteLength;
        if (onProgress) onProgress(Math.min(100, Math.round((received / testBytes) * 100)));
      }
    } else {
      const buf = await res.arrayBuffer();
      received = buf.byteLength;
      if (onProgress) onProgress(100);
    }

    const totalSec = Math.max(0.05, (performance.now() - tStart - ttfbMs) / 1000);
    const mbps = Number(((received * 8) / 1_000_000 / totalSec).toFixed(2));
    return { ok: true, mbps, ttfbMs, bytes: received };
  } catch (err) {
    return {
      ok: false,
      mbps: null,
      ttfbMs,
      bytes: received,
      error: err?.name === 'AbortError' ? 'Timeout' : String(err?.message || err)
    };
  } finally {
    clearTimeout(timer);
  }
}
