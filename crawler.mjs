// crawler.mjs — SILIWBot v0.1
// Mengambil halaman dari daftar seeds.txt (BUKAN menjelajah web sendiri), lalu menulis indeks.json.
// Aturan: patuh robots.txt, tolak alamat internal (SSRF), batas ukuran dan waktu, jeda antar permintaan.
import fs from 'node:fs/promises';
import path from 'node:path';
import crypto from 'node:crypto';
import dns from 'node:dns/promises';
import net from 'node:net';
import { pathToFileURL } from 'node:url';

const BOT_TOKEN = 'SILIWBot';
const BOT_INFO = 'https://jipungstore.xyz/'; // ganti jika alamat situs Anda berbeda
const UA = `${BOT_TOKEN}/0.1 (+${BOT_INFO}; mesin pencari independen)`;
const MAX_PAGES = 200;      // batas halaman per proses
const DELAY_MS = 1500;      // jeda antar halaman
const TIMEOUT_MS = 15000;   // batas waktu per permintaan
const MAX_HTML = 1500000;   // batas unduhan per halaman (byte)
const MAX_ROBOTS = 300000;  // batas unduhan robots.txt (byte)
const MAX_REDIRECT = 3;
const KAT = ['umum', 'teknologi', 'pendidikan', 'berita', 'produk', 'lainnya'];
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const sha1 = (s) => crypto.createHash('sha1').update(s).digest('hex');
const key = (u) => String(u).replace(/\/$/, '');

/* ---------- seeds.txt: satu URL per baris, boleh diikuti " | kategori" ---------- */
export function parseSeeds(text) {
  const out = [], seen = new Set();
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.replace(/\s+#.*$/, '').trim();
    if (!line || line.startsWith('#')) continue;
    const [u, k] = line.split('|').map((s) => s.trim());
    let url;
    try { url = new URL(u); } catch { continue; }
    if (!/^https?:$/.test(url.protocol) || url.username || url.password) continue;
    url.hash = '';
    const kk = key(url.href);
    if (seen.has(kk)) continue;
    seen.add(kk);
    const kat = (k || '').toLowerCase();
    out.push({ url: url.href, kategori: KAT.includes(kat) ? kat : 'umum' });
  }
  return out;
}

/* ---------- Perlindungan SSRF: tolak alamat privat, loopback, dan sejenisnya ---------- */
export function privateV4(ip) {
  const p = ip.split('.').map(Number);
  return p[0] === 0 || p[0] === 10 || p[0] === 127 ||
    (p[0] === 100 && p[1] >= 64 && p[1] <= 127) ||
    (p[0] === 169 && p[1] === 254) ||
    (p[0] === 172 && p[1] >= 16 && p[1] <= 31) ||
    (p[0] === 192 && p[1] === 168) ||
    (p[0] === 192 && p[1] === 0 && p[2] === 0) ||
    (p[0] === 198 && (p[1] === 18 || p[1] === 19)) ||
    p[0] >= 224;
}
export function privateV6(ip) {
  const x = ip.toLowerCase();
  if (x === '::' || x === '::1') return true;
  if (/^fe[89ab]/.test(x) || /^f[cd]/.test(x) || x.startsWith('ff')) return true;
  const m = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/.exec(x);
  if (m) return privateV4(m[1]);
  return false;
}
export async function safeHost(host) {
  const h = host.replace(/^\[|\]$/g, '');
  if (net.isIP(h)) return !(net.isIPv4(h) ? privateV4(h) : privateV6(h));
  const a = await dns.lookup(h, { all: true });
  return a.length > 0 && a.every((r) => (r.family === 4 ? !privateV4(r.address) : !privateV6(r.address)));
}

/* ---------- Pengambilan halaman: pengalihan manual, batas ukuran dan waktu ---------- */
async function readBody(r, maxBytes) {
  if (!r.body) return Buffer.alloc(0);
  const reader = r.body.getReader();
  const chunks = [];
  let n = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    n += value.length;
    if (n > maxBytes) {
      chunks.push(value.subarray(0, value.length - (n - maxBytes)));
      try { await reader.cancel(); } catch {}
      break;
    }
    chunks.push(value);
  }
  return Buffer.concat(chunks);
}
function decode(buf, ctype) {
  let cs = (/charset\s*=\s*["']?([\w-]+)/i.exec(ctype || '') || [])[1];
  if (!cs) cs = (/<meta[^>]+charset\s*=\s*["']?([\w-]+)/i.exec(buf.subarray(0, 2048).toString('latin1')) || [])[1];
  try { return new TextDecoder(cs || 'utf-8').decode(buf); } catch { return buf.toString('utf8'); }
}
export async function fetchLimited(url, { maxBytes = MAX_HTML, accept = '*/*', guard = safeHost, fetchFn = fetch } = {}) {
  let cur = url;
  for (let hop = 0; hop <= MAX_REDIRECT; hop++) {
    const u = new URL(cur);
    if (!/^https?:$/.test(u.protocol) || u.username || u.password) throw new Error('URL tidak diizinkan');
    if (u.port && u.port !== '80' && u.port !== '443') throw new Error('port tidak diizinkan');
    if (!(await guard(u.hostname))) throw new Error('host privat atau tidak aman');
    const ac = new AbortController();
    const tm = setTimeout(() => ac.abort(), TIMEOUT_MS);
    try {
      const r = await fetchFn(u, {
        redirect: 'manual',
        signal: ac.signal,
        headers: { 'user-agent': UA, accept, 'accept-language': 'id,en;q=0.8' },
      });
      const loc = r.headers.get('location');
      if (r.status >= 300 && r.status < 400 && loc) {
        try { await r.body?.cancel(); } catch {}
        cur = new URL(loc, u).href;
        continue;
      }
      const buf = await readBody(r, maxBytes);
      return { status: r.status, headers: r.headers, text: decode(buf, r.headers.get('content-type')), finalUrl: u.href };
    } finally {
      clearTimeout(tm);
    }
  }
  throw new Error('terlalu banyak pengalihan');
}

/* ---------- robots.txt ---------- */
export function parseRobots(txt, token = BOT_TOKEN.toLowerCase()) {
  const groups = [];
  let cur = null, lastUA = false;
  for (let line of txt.split(/\r?\n/)) {
    line = line.replace(/#.*$/, '').trim();
    const m = /^([A-Za-z-]+)\s*:\s*(.*)$/.exec(line);
    if (!m) continue;
    const k = m[1].toLowerCase(), v = m[2].trim();
    if (k === 'user-agent') {
      if (!cur || !lastUA) { cur = { agents: [], rules: [] }; groups.push(cur); }
      cur.agents.push(v.toLowerCase());
      lastUA = true;
    } else {
      lastUA = false;
      if (cur && (k === 'allow' || k === 'disallow')) cur.rules.push({ allow: k === 'allow', path: v });
    }
  }
  let g = groups.filter((x) => x.agents.some((a) => a !== '*' && a && token.includes(a)));
  if (!g.length) g = groups.filter((x) => x.agents.includes('*'));
  return g.flatMap((x) => x.rules);
}
function robotsMatch(pat, p) {
  let re = '^' + pat.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*');
  if (re.endsWith('\\$')) re = re.slice(0, -2) + '$';
  return new RegExp(re).test(p);
}
export function robotsAllowed(rules, p) {
  let best = null;
  for (const r of rules) {
    if (r.path === '' || !robotsMatch(r.path, p)) continue;
    const len = r.path.length;
    if (!best || len > best.len || (len === best.len && r.allow)) best = { len, allow: r.allow };
  }
  return best ? best.allow : true;
}
async function getRobots(origin, ctx) {
  if (ctx.robots.has(origin)) return ctx.robots.get(origin);
  let rules;
  try {
    const r = await fetchLimited(origin + '/robots.txt', { maxBytes: MAX_ROBOTS, accept: 'text/plain,*/*', ...ctx.opts });
    if (r.status === 200) rules = parseRobots(r.text);
    else if (r.status >= 400 && r.status < 500) rules = [];          // tidak ada robots.txt: boleh
    else { rules = [{ allow: false, path: '/' }]; rules.unsure = true; }   // galat server: jangan ambil
  } catch {
    rules = [{ allow: false, path: '/' }];                                 // tidak bisa memastikan: jangan ambil
    rules.unsure = true;
  }
  ctx.robots.set(origin, rules);
  if (ctx.delay) await sleep(500);
  return rules;
}

/* ---------- Ekstraksi isi halaman (hanya judul, deskripsi singkat, kata kunci, bahasa) ---------- */
const ENT = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: ' ', middot: '·', ndash: '–', mdash: '—', hellip: '…' };
function unent(s) {
  return s.replace(/&(#x?[0-9a-f]+|[a-z]+);/gi, (m, e) => {
    if (e[0] === '#') {
      const c = e[1].toLowerCase() === 'x' ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10);
      return Number.isFinite(c) && c > 0 && c < 0x110000 ? String.fromCodePoint(c) : ' ';
    }
    return ENT[e.toLowerCase()] ?? m;
  });
}
function attrs(tag) {
  const o = {};
  const re = /([a-zA-Z_:][-a-zA-Z0-9_:.]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))/g;
  let m;
  while ((m = re.exec(tag))) o[m[1].toLowerCase()] = unent(m[2] ?? m[3] ?? m[4] ?? '');
  return o;
}
function metas(html) {
  const o = {};
  for (const t of html.match(/<meta\b[^>]*>/gi) || []) {
    const a = attrs(t);
    const k = (a.name || a.property || '').toLowerCase();
    if (k && a.content !== undefined && !(k in o)) o[k] = a.content;
  }
  return o;
}
function visible(html) {
  return unent(
    html.replace(/<!--[\s\S]*?-->/g, ' ')
      .replace(/<(script|style|noscript|svg|template|iframe)\b[\s\S]*?<\/\1>/gi, ' ')
      .replace(/<[^>]+>/g, ' ')
  ).replace(/\s+/g, ' ').trim();
}
function heads(html) {
  const r = [];
  for (const m of html.matchAll(/<h([12])\b[^>]*>([\s\S]*?)<\/h\1>/gi)) {
    const t = visible(m[2]);
    if (t) r.push(t.slice(0, 120));
    if (r.length >= 6) break;
  }
  return r;
}
const STOP = new Set('dan yang di ke dari untuk dengan pada ini itu atau adalah dalam juga akan tidak kami anda kita saya oleh sebagai karena dapat bisa lebih semua the and for with that this from you your are was not have has but can all our more about home page'.split(' '));
export function extractPage(htmlIn, url, kategori = 'umum') {
  const html = htmlIn.slice(0, 600000);
  const m = metas(html);
  if (/\bnoindex\b|\bnone\b/.test(((m.robots || '') + ' ' + (m.siliwbot || '')).toLowerCase())) return { skip: 'noindex' };
  const title = unent((/<title[^>]*>([\s\S]*?)<\/title>/i.exec(html) || [])[1] || '').replace(/\s+/g, ' ').trim();
  const text = visible(html);
  const desc = (m.description || m['og:description'] || text.slice(0, 200)).replace(/\s+/g, ' ').trim();
  const hs = heads(html);
  const lang = ((/<html[^>]*\blang\s*=\s*["']?([a-zA-Z-]+)/i.exec(html) || [])[1] || '').toLowerCase();
  const bahasa = lang.startsWith('id') || lang === 'in' ? 'id' : lang.startsWith('en') ? 'en' : 'lainnya';
  const kw = new Set((m.keywords || '').split(',').map((s) => s.trim().toLowerCase()).filter((s) => s && s.length <= 30).slice(0, 8));
  const freq = new Map();
  for (const w of (title + ' ' + hs.join(' ')).toLowerCase().match(/\p{L}{3,}/gu) || []) {
    if (!STOP.has(w)) freq.set(w, (freq.get(w) || 0) + 1);
  }
  for (const [w] of [...freq].sort((a, b) => b[1] - a[1])) {
    if (kw.size >= 12) break;
    kw.add(w);
  }
  const dewasa = /adult|mature|rta-5042-1996-1400-1577-rta/.test(((m.rating || '') + ' ' + (m.rta || '')).toLowerCase());
  return {
    judul: (title || new URL(url).hostname).slice(0, 120),
    deskripsi: desc.slice(0, 300),
    kata_kunci: [...kw],
    bahasa, kategori, dewasa,
    hash_isi: crypto.createHash('sha256').update(text.slice(0, 20000)).digest('hex').slice(0, 16),
  };
}

/* ---------- Satu halaman ---------- */
async function crawlOne(seed, ctx) {
  const u = new URL(seed.url);
  const rules = await getRobots(u.origin, ctx);
  if (rules.unsure) return { status: 'robots-gagal' };   // dihitung gagal: entri lama dipertahankan
  if (!robotsAllowed(rules, u.pathname + u.search)) return { status: 'robots' };
  const r = await fetchLimited(seed.url, { maxBytes: MAX_HTML, accept: 'text/html,application/xhtml+xml', ...ctx.opts });
  if (r.status !== 200) return { status: 'http', kode: r.status };
  if (/\bnoindex\b|\bnone\b/.test((r.headers.get('x-robots-tag') || '').toLowerCase())) return { status: 'noindex' };
  if (!/text\/html|application\/xhtml/i.test(r.headers.get('content-type') || '')) return { status: 'bukan-html', kode: r.status };
  const p = extractPage(r.text, seed.url, seed.kategori);
  if (p.skip) return { status: p.skip };
  return { status: 'ok', page: p };
}

/* ---------- Proses utama ---------- */
export async function main({ dir = '.', delay = DELAY_MS, guard, fetchFn } = {}) {
  const seeds = parseSeeds(await fs.readFile(path.join(dir, 'seeds.txt'), 'utf8')).slice(0, MAX_PAGES);
  let old = {};
  try { old = JSON.parse(await fs.readFile(path.join(dir, 'indeks.json'), 'utf8')); } catch {}
  const oldDocs = Array.isArray(old.dokumen) ? old.dokumen.filter((d) => d && typeof d.url === 'string') : [];
  const manual = oldDocs.filter((d) => d.sumber === 'manual');
  const manualKeys = new Set(manual.map((d) => key(d.url)));
  const prevCrawler = new Map(oldDocs.filter((d) => d.sumber === 'crawler').map((d) => [key(d.url), d]));
  const ctx = { robots: new Map(), delay, opts: { ...(guard ? { guard } : {}), ...(fetchFn ? { fetchFn } : {}) } };
  const today = new Date().toISOString().slice(0, 10);
  const out = [];
  const stat = { ok: 0, gagal: 0, dilarang: 0, manual: 0 };

  for (const [i, s] of seeds.entries()) {
    if (manualKeys.has(key(s.url))) { stat.manual++; console.log('LEWAT (sudah ada entri manual):', s.url); continue; }
    if (i > 0 && delay) await sleep(delay);
    let res;
    try { res = await crawlOne(s, ctx); } catch (e) { res = { status: 'galat', pesan: String(e.message || e) }; }
    const prev = prevCrawler.get(key(s.url));
    if (res.status === 'ok') {
      const p = res.page;
      out.push({
        id: prev?.id || 'c-' + sha1(key(s.url)).slice(0, 10),
        url: s.url,
        domain: new URL(s.url).hostname.replace(/^www\./, ''),
        judul: p.judul, deskripsi: p.deskripsi, kata_kunci: p.kata_kunci,
        kategori: p.kategori, bahasa: p.bahasa,
        sumber: 'crawler', status: 'aktif', dewasa: p.dewasa,
        skor_prior: prev?.skor_prior ?? 1,
        ditambahkan: prev?.ditambahkan || today,
        diperbarui: prev && prev.hash_isi === p.hash_isi ? prev.diperbarui || today : today,
        diperiksa: today, kode_http: 200, hash_isi: p.hash_isi,
      });
      stat.ok++;
      console.log('OK      ', s.url);
    } else if (res.status === 'robots' || res.status === 'noindex') {
      stat.dilarang++;
      console.log('DILARANG (' + res.status + '):', s.url);
    } else {
      stat.gagal++;
      console.log('GAGAL   ', s.url, res.status, res.kode || res.pesan || '');
      if (prev) out.push({ ...prev, diperiksa: today, kode_http: res.kode ?? null });
    }
  }
  console.log(`Ringkasan: ${stat.ok} berhasil, ${stat.gagal} gagal, ${stat.dilarang} dilarang robots/noindex, ${stat.manual} dilewati (sudah manual).`);
  if (seeds.length && stat.ok === 0) {
    console.error('Tidak ada halaman yang berhasil diambil. indeks.json TIDAK diubah.');
    process.exitCode = 1;
    return null;
  }
  const result = {
    skema: 1,
    dibuat: dt(old.dibuat) || today,
    diperbarui: today,
    catatan: 'Dibuat oleh SILIWBot dari daftar seeds.txt. Entri berlabel crawler diambil langsung dari halamannya, entri manual dipertahankan. Bukan hasil menjelajah seluruh web.',
    dokumen: [...manual, ...out.sort((a, b) => a.url.localeCompare(b.url))],
  };
  await fs.writeFile(path.join(dir, 'indeks.json'), JSON.stringify(result, null, 2) + '\n');
  return result;
}
function dt(v) { return typeof v === 'string' && /^\d{4}-\d{2}-\d{2}/.test(v) ? v.slice(0, 10) : null; }

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((e) => { console.error(e); process.exit(1); });
}
