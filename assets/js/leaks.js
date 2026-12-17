function isPrivateOrReservedIp(ip) {
  if (!ip) return false;
  if (ip.includes(':')) {
    return ip.startsWith('fe80:') || ip.startsWith('fc') || ip.startsWith('fd') || ip === '::1';
  }
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some(Number.isNaN)) return false;
  const [a, b] = parts;
  if (a === 10 || a === 127 || a === 0) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 169 && b === 254) return true;
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
  if (a === 198 && (b === 18 || b === 19)) return true; // Benchmark / Clash Fake-IP
  return false;
}

export async function runWebRtcLeakCheck(httpExitIp) {
  if (typeof RTCPeerConnection === 'undefined') {
    return { supported: false, candidates: [], publicIps: [], localIps: [], mdnsHosts: [], leaked: false };
  }

  const found = new Map();
  let pc;
  try {
    pc = new RTCPeerConnection({
      iceServers: [
        { urls: 'stun:stun.l.google.com:19302' },
        { urls: 'stun:stun.cloudflare.com:3478' }
      ]
    });
    pc.createDataChannel('netpulse');

    await new Promise((resolve) => {
      const done = () => resolve();
      const timer = setTimeout(done, 3500);
      pc.onicecandidate = (event) => {
        if (!event.candidate) {
          clearTimeout(timer);
          done();
          return;
        }
        const cand = event.candidate.candidate || '';
        const parts = cand.split(/\s+/);
        // Format: candidate:... component protocol priority address port typ type ...
        const address = parts[4];
        const typIdx = parts.indexOf('typ');
        const typ = typIdx >= 0 ? parts[typIdx + 1] : 'unknown';
        if (address) {
          found.set(address, { address, type: typ, protocol: parts[2] || 'udp' });
        }
      };
      pc.createOffer()
        .then((offer) => pc.setLocalDescription(offer))
        .catch(() => {
          clearTimeout(timer);
          done();
        });
    });
  } catch (err) {
    return { supported: true, error: String(err?.message || err), candidates: [], publicIps: [], localIps: [], mdnsHosts: [], leaked: false };
  } finally {
    if (pc) pc.close();
  }

  const candidates = [...found.values()];
  const mdnsHosts = candidates.filter((c) => c.address.endsWith('.local')).map((c) => c.address);
  const ipCandidates = candidates.filter((c) => !c.address.endsWith('.local'));
  const localIps = ipCandidates.filter((c) => isPrivateOrReservedIp(c.address)).map((c) => c.address);
  const publicIps = ipCandidates.filter((c) => !isPrivateOrReservedIp(c.address)).map((c) => c.address);

  const leaked = Boolean(httpExitIp && publicIps.some((ip) => ip !== httpExitIp));

  return {
    supported: true,
    candidates,
    publicIps,
    localIps,
    mdnsHosts,
    leaked
  };
}

async function queryDoh(url) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 5000);
  try {
    const res = await fetch(url, {
      headers: { Accept: 'application/dns-json' },
      cache: 'no-store',
      signal: controller.signal
    });
    if (!res.ok) return { ok: false, ips: [], error: `HTTP ${res.status}` };
    const json = await res.json();
    const ips = (json.Answer || [])
      .filter((a) => a.type === 1 && a.data)
      .map((a) => a.data);
    return { ok: true, ips };
  } catch (err) {
    return { ok: false, ips: [], error: err?.name === 'AbortError' ? 'Timeout' : 'Failed' };
  } finally {
    clearTimeout(timer);
  }
}

function subnetPrefix24(ip) {
  const parts = (ip || '').split('.');
  return parts.length === 4 ? `${parts[0]}.${parts[1]}.${parts[2]}` : ip;
}

export async function runDnsCompareCheck() {
  const domains = ['x.com', 'gemini.google.com', 'chatgpt.com', 'www.youtube.com'];

  const rows = await Promise.all(
    domains.map(async (domain) => {
      const [cf, google, ali] = await Promise.all([
        queryDoh(`https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(domain)}&type=A`),
        queryDoh(`https://dns.google/resolve?name=${encodeURIComponent(domain)}&type=A`),
        queryDoh(`https://dns.alidns.com/resolve?name=${encodeURIComponent(domain)}&type=A`)
      ]);

      const cfIp = cf.ips[0] || (cf.ok ? 'No A record' : cf.error);
      const gIp = google.ips[0] || (google.ok ? 'No A record' : google.error);
      const aliIp = ali.ips[0] || (ali.ok ? 'No A record' : ali.error);

      let status = 'consistent';
      if (!cf.ok && !google.ok) {
        status = 'blocked';
      } else if (ali.ok && ali.ips.length && cf.ok && cf.ips.length) {
        const overseasPrefixes = new Set([...cf.ips, ...google.ips].map(subnetPrefix24));
        const aliMatches = ali.ips.some((ip) => overseasPrefixes.has(subnetPrefix24(ip)));
        const aliIsBogus = ali.ips.some((ip) => isPrivateOrReservedIp(ip));
        if (aliIsBogus || !aliMatches) {
          status = 'poisoned';
        }
      }

      return { domain, cfIp, gIp, aliIp, status };
    })
  );

  return rows;
}
