const FETCH_TIMEOUT_MS = 6500;

async function fetchWithTimeout(url, options = {}, timeoutMs = FETCH_TIMEOUT_MS) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, { ...options, signal: controller.signal, cache: 'no-store' });
    return res;
  } finally {
    clearTimeout(timer);
  }
}

async function fetchJsonSafe(url) {
  const t0 = performance.now();
  try {
    const res = await fetchWithTimeout(url);
    const ms = Math.round(performance.now() - t0);
    if (!res.ok) return { ok: false, status: res.status, ms };
    const data = await res.json();
    return { ok: true, data, ms };
  } catch (err) {
    return { ok: false, error: err?.name === 'AbortError' ? 'Timeout' : String(err?.message || err), ms: Math.round(performance.now() - t0) };
  }
}

async function fetchTextSafe(url) {
  const t0 = performance.now();
  try {
    const res = await fetchWithTimeout(url);
    const ms = Math.round(performance.now() - t0);
    if (!res.ok) return { ok: false, status: res.status, ms };
    const text = await res.text();
    return { ok: true, text, ms };
  } catch (err) {
    return { ok: false, error: err?.name === 'AbortError' ? 'Timeout' : String(err?.message || err), ms: Math.round(performance.now() - t0) };
  }
}

function parseCloudflareTrace(raw) {
  const map = {};
  for (const line of raw.split('\n')) {
    const idx = line.indexOf('=');
    if (idx > 0) map[line.slice(0, idx).trim()] = line.slice(idx + 1).trim();
  }
  return map;
}

const HOSTING_KEYWORDS = [
  'amazon', 'aws', 'google cloud', 'microsoft', 'azure', 'digitalocean',
  'linode', 'akamai connected cloud', 'vultr', 'hetzner', 'ovh', 'oracle',
  'cloudflare', 'tencent', 'alibaba', 'aliyun', 'bandwagon', 'hostwinds',
  'choopa', 'datacamp', 'm247', 'leaseweb', 'scaleway', 'contabo', 'server',
  'hosting', 'datacenter', 'data center', 'cloud'
];

const ISP_KEYWORDS = [
  'telecom', 'unicom', 'mobile', 'comcast', 'verizon', 'at&t', 'spectrum',
  'charter', 'cox', 'ntt', 'kddi', 'softbank', 'docomo', 'hkt', 'netvigator',
  'chunghwa', 'orange', 'vodafone', 'telefonica', 'bt ', 'deutsche telekom',
  'isp', 'broadband', 'communications'
];

function classifyNetwork(text) {
  const lower = (text || '').toLowerCase();
  const isHosting = HOSTING_KEYWORDS.some((kw) => lower.includes(kw));
  const isIsp = ISP_KEYWORDS.some((kw) => lower.includes(kw));
  if (isHosting && !isIsp) return 'datacenter';
  if (isIsp && !isHosting) return 'isp';
  if (isHosting && isIsp) return 'mixed';
  return 'unknown';
}

export async function runIpPurityCheck(customIp = '') {
  const target = customIp.trim();
  const ipapiUrl = target ? `https://api.ipapi.is/?q=${encodeURIComponent(target)}` : 'https://api.ipapi.is/';
  const ipwhoUrl = target ? `https://ipwho.is/${encodeURIComponent(target)}` : 'https://ipwho.is/';
  const freeIpUrl = target
    ? `https://free.freeipapi.com/api/json/${encodeURIComponent(target)}`
    : 'https://free.freeipapi.com/api/v1/json';
  const geojsUrl = target
    ? `https://get.geojs.io/v1/ip/geo/${encodeURIComponent(target)}.json`
    : 'https://get.geojs.io/v1/ip/geo.json';

  const [ipapi, ipwho, freeip, geojs, cfTraceRes, ipv4Res, ipv6Res] = await Promise.all([
    fetchJsonSafe(ipapiUrl),
    fetchJsonSafe(ipwhoUrl),
    fetchJsonSafe(freeIpUrl),
    fetchJsonSafe(geojsUrl),
    target ? Promise.resolve({ ok: false, skipped: true }) : fetchTextSafe('https://speed.cloudflare.com/cdn-cgi/trace'),
    target ? Promise.resolve({ ok: false, skipped: true }) : fetchJsonSafe('https://api.ipify.org?format=json'),
    target ? Promise.resolve({ ok: false, skipped: true }) : fetchJsonSafe('https://api64.ipify.org?format=json')
  ]);

  const cfTrace = cfTraceRes.ok ? parseCloudflareTrace(cfTraceRes.text) : null;
  const primaryIp =
    target ||
    ipapi.data?.ip ||
    ipwho.data?.ip ||
    freeip.data?.ipAddress ||
    geojs.data?.ip ||
    cfTrace?.ip ||
    ipv4Res.data?.ip ||
    '';

  const [iploc, blackbox] = primaryIp
    ? await Promise.all([
        fetchJsonSafe(`https://api.iplocation.net/?ip=${encodeURIComponent(primaryIp)}`),
        fetchTextSafe(`https://blackbox.ipinfo.app/lookup/${encodeURIComponent(primaryIp)}`)
      ])
    : [{ ok: false }, { ok: false }];

  const blackboxFlag = blackbox.ok ? blackbox.text.trim().toUpperCase() : null;
  const isBogon = Boolean(ipapi.data?.is_bogon);
  const freeProxyFlag = typeof freeip.data?.isProxy === 'boolean' ? freeip.data.isProxy : null;

  const asnOrg =
    ipapi.data?.company ||
    ipwho.data?.connection?.isp ||
    freeip.data?.asnOrganization ||
    geojs.data?.organization_name ||
    iploc.data?.isp ||
    '';
  const asnLabel =
    ipapi.data?.asn ||
    (ipwho.data?.connection?.asn ? `AS${ipwho.data.connection.asn} ${ipwho.data.connection.org || ''}`.trim() : '') ||
    geojs.data?.organization ||
    (freeip.data?.asn ? `AS${freeip.data.asn} ${freeip.data.asnOrganization || ''}`.trim() : '');

  const netType = classifyNetwork(`${asnOrg} ${asnLabel}`);

  // Gather country codes across all responsive sources to spot GeoIP drift
  const countryCodes = [];
  if (ipwho.ok && ipwho.data?.country_code) countryCodes.push(ipwho.data.country_code.toUpperCase());
  if (freeip.ok && freeip.data?.countryCode) countryCodes.push(freeip.data.countryCode.toUpperCase());
  if (geojs.ok && geojs.data?.country_code) countryCodes.push(geojs.data.country_code.toUpperCase());
  if (iploc.ok && iploc.data?.country_code2 && iploc.data.country_code2 !== '-') {
    countryCodes.push(iploc.data.country_code2.toUpperCase());
  }
  if (cfTrace?.loc) countryCodes.push(cfTrace.loc.toUpperCase());

  const uniqueCountries = [...new Set(countryCodes.filter(Boolean))];
  const hasGeoDrift = uniqueCountries.length > 1;

  // Transparent deterministic scoring
  let score = 100;
  const signals = [];

  if (isBogon) {
    score -= 40;
    signals.push({ key: 'bogon', status: 'bad', delta: -40 });
  } else {
    signals.push({ key: 'bogonClean', status: 'ok', delta: 0 });
  }

  if (blackboxFlag === 'Y') {
    score -= 30;
    signals.push({ key: 'blackboxFlagged', status: 'bad', delta: -30 });
  } else if (blackboxFlag === 'N') {
    signals.push({ key: 'blackboxClean', status: 'ok', delta: 0 });
  } else {
    signals.push({ key: 'blackboxUnknown', status: 'neutral', delta: 0 });
  }

  if (freeProxyFlag === true) {
    score -= 25;
    signals.push({ key: 'freeipProxy', status: 'bad', delta: -25 });
  } else if (freeProxyFlag === false) {
    signals.push({ key: 'freeipClean', status: 'ok', delta: 0 });
  }

  if (netType === 'datacenter') {
    score -= 20;
    signals.push({ key: 'typeDatacenter', status: 'warn', delta: -20 });
  } else if (netType === 'isp') {
    signals.push({ key: 'typeIsp', status: 'ok', delta: 0 });
  } else if (netType === 'mixed') {
    score -= 10;
    signals.push({ key: 'typeMixed', status: 'warn', delta: -10 });
  } else {
    score -= 8;
    signals.push({ key: 'typeUnknown', status: 'neutral', delta: -8 });
  }

  if (cfTrace?.warp && cfTrace.warp !== 'off') {
    score -= 10;
    signals.push({ key: 'cfWarpActive', status: 'warn', delta: -10, detail: cfTrace.warp });
  }

  if (hasGeoDrift) {
    score -= 15;
    signals.push({ key: 'geoDrift', status: 'warn', delta: -15, detail: uniqueCountries.join(' / ') });
  } else if (uniqueCountries.length === 1) {
    signals.push({ key: 'geoConsistent', status: 'ok', delta: 0, detail: uniqueCountries[0] });
  }

  score = Math.max(0, Math.min(100, score));

  const ipv4 = ipv4Res.ok ? ipv4Res.data?.ip : null;
  const ipv6Raw = ipv6Res.ok ? ipv6Res.data?.ip : null;
  const ipv6 = ipv6Raw && ipv6Raw.includes(':') ? ipv6Raw : null;

  const sources = [
    {
      name: 'ipapi.is',
      ip: ipapi.data?.ip || '—',
      location: ipapi.ok ? [ipapi.data.country, ipapi.data.region, ipapi.data.city].filter(Boolean).join(', ') : (ipapi.error || `HTTP ${ipapi.status || 'ERR'}`),
      asn: ipapi.data?.asn || ipapi.data?.company || '—',
      risk: ipapi.ok ? (ipapi.data.is_bogon ? 'Bogon' : 'OK (Free Tier)') : 'Failed',
      riskLevel: ipapi.ok ? (ipapi.data.is_bogon ? 'bad' : 'ok') : 'neutral'
    },
    {
      name: 'ipwho.is',
      ip: ipwho.data?.ip || '—',
      location: ipwho.ok && ipwho.data?.success !== false
        ? [ipwho.data.country_code, ipwho.data.region, ipwho.data.city].filter(Boolean).join(', ')
        : (ipwho.data?.message || ipwho.error || 'Failed'),
      asn: ipwho.data?.connection ? `AS${ipwho.data.connection.asn} ${ipwho.data.connection.isp || ''}`.trim() : '—',
      risk: ipwho.ok && ipwho.data?.success !== false ? 'Geo Verified' : 'Failed',
      riskLevel: ipwho.ok && ipwho.data?.success !== false ? 'ok' : 'neutral'
    },
    {
      name: 'FreeIPAPI',
      ip: freeip.data?.ipAddress || '—',
      location: freeip.ok ? [freeip.data.countryCode, freeip.data.regionName, freeip.data.cityName].filter(Boolean).join(', ') : (freeip.error || 'Failed'),
      asn: freeip.data?.asn ? `AS${freeip.data.asn} ${freeip.data.asnOrganization || ''}`.trim() : '—',
      risk: freeip.ok ? (freeip.data.isProxy ? 'isProxy: true' : 'isProxy: false') : 'Failed',
      riskLevel: freeip.ok ? (freeip.data.isProxy ? 'bad' : 'ok') : 'neutral'
    },
    {
      name: 'GeoJS',
      ip: geojs.data?.ip || '—',
      location: geojs.ok ? [geojs.data.country_code, geojs.data.region, geojs.data.city].filter(Boolean).join(', ') : (geojs.error || 'Failed'),
      asn: geojs.data?.organization || '—',
      risk: geojs.ok ? `Accuracy ±${geojs.data.accuracy || '?'}km` : 'Failed',
      riskLevel: geojs.ok ? 'ok' : 'neutral'
    },
    {
      name: 'IPLocation.net',
      ip: iploc.data?.ip || '—',
      location: iploc.ok ? [iploc.data.country_code2, iploc.data.country_name].filter(Boolean).join(' · ') : (iploc.error || 'Failed'),
      asn: iploc.data?.isp || '—',
      risk: iploc.ok ? 'Cross-check OK' : 'Failed',
      riskLevel: iploc.ok ? 'ok' : 'neutral'
    },
    {
      name: 'Blackbox + CF Trace',
      ip: cfTrace?.ip || primaryIp || '—',
      location: cfTrace ? `${cfTrace.loc || '?'} · Edge ${cfTrace.colo || '?'}` : 'Target Lookup',
      asn: cfTrace ? `${cfTrace.http || ''} · ${cfTrace.kex || cfTrace.tls || ''}`.trim() : '—',
      risk: blackboxFlag === 'Y' ? 'Proxy/Hosting Flag (Y)' : blackboxFlag === 'N' ? 'Clean (N)' : 'Unavailable',
      riskLevel: blackboxFlag === 'Y' ? 'bad' : blackboxFlag === 'N' ? 'ok' : 'neutral'
    }
  ];

  return {
    ip: primaryIp || 'Unknown',
    countryCode: uniqueCountries[0] || ipapi.data?.country || '—',
    uniqueCountries,
    hasGeoDrift,
    city: ipapi.data?.city || ipwho.data?.city || freeip.data?.cityName || '—',
    region: ipapi.data?.region || ipwho.data?.region || freeip.data?.regionName || '—',
    timezone: ipapi.data?.timezone || ipwho.data?.timezone?.id || geojs.data?.timezone || '—',
    asnLabel: asnLabel || '—',
    asnOrg: asnOrg || '—',
    netType,
    blackboxFlag,
    freeProxyFlag,
    ipv4,
    ipv6,
    cfTrace,
    score,
    signals,
    sources,
    checkedAt: new Date().toISOString()
  };
}
