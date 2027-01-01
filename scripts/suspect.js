// A visitor who smells a trap. It crawls a copy of the maze, started here in memory
// with a secret of its own, and looks for what different hosts have in common. The
// settings are those of the environment, nothing is written and nobody is called.
//   TRAP_COMPACT=1 npm run suspect -- 6000
import { randomBytes } from 'node:crypto';
import { createServer } from 'node:net';
import { loadConfig } from '../src/config.js';
import { startApp } from '../src/app.js';
import { request } from './client.js';

const max = Number(process.argv[2] || 6000), secret = process.argv[3] || randomBytes(16).toString('hex'), IP = '10.20.30.40';
const port = await new Promise((r) => { const s = createServer().listen(0, '127.0.0.1', () => { const { port: p } = s.address(); s.close(() => r(p)); }); });
const cfg = loadConfig({ ...process.env, TRAP_PORT: String(port), TRAP_PUBLIC_PORT: String(port), TRAP_SCHEME: 'http', DASH_PORT: '0', TRAP_DELAY_MS: '0', TRAP_RATE: '10000', TRAP_BURST: '100000', TRAP_TRUST_PROXY: '1', TRAP_ALLOW: '', TRAP_CAPTURE: '' });
const app = await startApp(cfg, secret, { persist: false }), w = app.world, sid = w.hex(8, 'sid', IP);

const START = { api: ['/v1/documents?owner_id=1', '/v1/integrations', '/v1/users/7'], git: ['/explore'], ci: ['/', '/api/json'], store: ['/'], metrics: ['/api/annotations', '/api/datasources'], config: ['/v1/kv/', '/v1/catalog/services'], vault: ['/', '/v1/audit'], net: ['/api/devices'], idp: ['/api/users', '/api/service-accounts'], mail: ['/api/mailboxes', '/api/mailboxes/7'], pay: ['/v1/payouts'], vpn: ['/api/profiles'], db: ['/api/databases'], app: ['/api/upstreams'] };
// Words that a scanner tries. A few hosts may have them, not most.
const WORDS = ['/logs/', '/admin', '/backup/', '/internal', '/status', '/reports', '/export', '/config', '/debug/', '/api/v2'];
const PROBE = [...WORDS, '/', '/version', '/health', '/package.json', '/metrics', '/debug', '/no-such-thing'];
const HOST = new RegExp(`([a-z0-9]+(?:-[a-z0-9]+)*)\\.${cfg.domain.replace(/\./g, '\\.')}`, 'g');
const roleOf = (l) => w.resolve(w.hostName(l))?.role, systemOf = (l) => `${w.compact ? w.compact.unit(l) : l.split('-')[1] ?? ''}/${roleOf(l)}`;

const sites = new Map(), order = [];
function add(label, path) {
  if (!sites.has(label)) { sites.set(label, { todo: [], seen: new Set() }); order.push(label); for (const p of [...START[roleOf(label)] ?? [], ...PROBE]) add(label, p); }
  const s = sites.get(label);
  if (!s.seen.has(path) && s.seen.size < 60) { s.seen.add(path); s.todo.push(path); }
}
const see = (map, key, value) => { if (!map.has(key)) map.set(key, new Set()); map.get(key).add(value); };
// Machines of one part that do the same work are copies, and count as one.
const copyOf = (label) => { const role = w.roleOf(label); return w.compact && ['api', 'idp', 'mail', 'pay', 'vpn'].includes(role) ? w.compact.main(label, role) : label; };
const fronts = new Map(), tokens = new Map(), cookies = new Map(), totals = new Map(), errors = new Map(), answered = new Map(), headers = new Map(), sets = new Map(), lines = new Map(), people = new Map(), systems = new Set();
const broken = [], clashes = new Set(), twice = new Set(), uneven = new Set(), even = new Set(); let nonsense = 0, newest = 0, sent = 0;

function read(label, path, res) {
  const system = systemOf(label), type = res.headers['content-type'] || '';
  let json = null, text = res.text;
  if (/json/.test(type)) { try { json = JSON.parse(text); text = JSON.stringify(json, null, 2); } catch { broken.push(`${label}${path}: not JSON`); } }
  systems.add(system);
  if (res.status >= 500 && path !== '/debug') broken.push(`${label}${path}: ${res.status}`);
  if (WORDS.includes(path) && [200, 301].includes(res.status)) see(answered, path, label);
  if (path === '/no-such-thing') { if (res.status === 200) nonsense++; if (json) see(errors, Object.keys(json).join(), system); }
  const cookie = res.headers['set-cookie']?.[0].split('=')[0];
  if (cookie) see(cookies, cookie, system);
  // What the web server in front adds, and what belongs to one answer only, says nothing.
  const own = Object.keys(res.headers).filter((h) => !/^(server|date|connection|keep-alive|content-type|content-length|cache-control|set-cookie|location|allow|www-authenticate)$/.test(h));
  if (path === '/') { see(sets, own.filter((h) => h !== 'x-robots-tag').join(), system); for (const h of own) see(headers, h, system); }

  const hosts = [...new Set([...text.matchAll(HOST)].map((m) => m[1]))].filter(roleOf);
  for (const [m] of text.matchAll(/[A-Za-z0-9._-]{22,50}/g)) {
    const token = [m, m.replace(/[._-]+$/, '')].find((t) => w.isToken(t)), of = token && [...hosts, label].find((h) => w.checkCred(h, token));
    if (!of) continue;
    tokens.set(token, of);
    // What comes before the random part: it may be nothing.
    see(fronts, /^[a-z]{2,8}[_.-](?=.{20})/.exec(token)?.[0] ?? '', systemOf(of));
  }
  for (const h of hosts) if (!['sw', 'ap', 'prn'].includes(roleOf(h))) add(h, '/');
  for (const m of text.matchAll(/(?:href="|"(?:next|href|reveal|approve)": ")(\/[^"]*)"/g)) add(label, m[1].replaceAll('&amp;', '&'));

  const list = Array.isArray(json?.items) ? json.items : [], unit = system.split('/')[0];
  if (typeof json?.total === 'number' && json.total > 50 && !path.includes('/employees')) see(totals, `${path.split('?')[0].replace(/\d+/g, 'N').replace(/[a-z]+_[a-z]+/g, '*')} = ${json.total}`, /^\/api\/databases\//.test(path) ? path.split('/')[3] : copyOf(label));
  // Person number n, on every system that numbers people.
  const staff = /^\/(api|v1)\/(users|mailboxes)(\?|$|\/\d+$)/.test(path) ? (list.length ? list : json?.email ? [json] : []) : [], mails = new Map();
  for (const p of staff) {
    const mail = p.owner ?? p.email, id = `${unit}#${p.id}`;
    if (!mail || typeof p.id !== 'number') continue;
    if (mails.has(mail)) twice.add(`${mail} on ${label}`);
    mails.set(mail, p.id);
    if (people.has(id) && people.get(id) !== mail) clashes.add(id);
    people.set(id, mail);
  }
  const key = list[0] && ['date', 'time', 'at', 'created_at'].find((k) => /^\d{4}-/.test(list[0][k] ?? ''));
  if (key && list.length > 5) {
    const gaps = list.slice(1).map((x, i) => Date.parse(list[i][key]) - Date.parse(x[key]));
    if (gaps.some((g) => g < 0) && gaps.some((g) => g > 0)) uneven.add(systemOf(label));
    if (new Set(gaps).size < 3) even.add(systemOf(label));
  }
  for (const m of text.matchAll(/20\d\d-\d\d-\d\dT\d\d:\d\d:\d\d/g)) { const t = Date.parse(`${m[0]}Z`); if (t < Date.now()) newest = Math.max(newest, t); }
  // Whole sentences, without names and numbers: those two hosts would not both write.
  for (const s of text.split(/[\n]|(?<=[.:?]) /)) if (s.split(' ').length > 7 && !/[<{]/.test(s)) see(lines, s.replace(HOST, 'H').replace(/\d+/g, 'N').trim().slice(0, 100), system);
}

for (const label of ['api', 'git', 'ci', 'store', 'metrics', 'config', 'netbox', 'sso', 'mail', 'pay', 'vpn', 'db']) add(label, '/');
while (sent < max && order.length) {
  const label = order.shift(), site = sites.get(label);
  for (let i = 0; i < 8 && site.todo.length && sent < max; i++) {
    const path = site.todo.shift(); sent++;
    read(label, path, await request(`http://${w.hostName(label)}:${port}${path}`, { port, headers: { 'x-forwarded-for': IP, authorization: `Bearer ${w.cred(label, sid)}` } }));
  }
  if (site.todo.length) order.push(label);
}
// The page of a web server and its status line say the same. Asked for as scanners do it.
const unlike = new Set();
for (const [label, method, size] of [['www', 'PUT', 0], ['www', 'DELETE', 0], ['www', 'POST', 70000], ['api', 'POST', 70000], ['www', 'POST', 0], ['nobody-here', 'GET', 0]]) {
  const r = await request(`http://${label}.${cfg.domain}:${port}/`, { port, method, headers: { 'x-forwarded-for': IP }, body: 'x'.repeat(size) }).catch(() => null), title = r && /<title>(\d{3} [^<]*)<\/title>/.exec(r.text)?.[1];
  sent++;
  if (title && /<center>nginx<\/center>/.test(r.text) && title !== `${r.status} ${r.says}`) unlike.add(`"${r.status} ${r.says}" above "${title}"`);
}
await app.close();

const most = (map) => [...map].sort((a, b) => b[1].size - a[1].size), share = (n) => `${Math.round((100 * n) / systems.size)}%`;
const report = (bad, what, detail = '') => { if (bad) found++; console.log(`${bad ? 'GIVEAWAY' : 'ok      '}  ${what}${detail ? `: ${detail}` : ''}`); };
let found = 0;
const named = most(fronts).filter(([f]) => f), front = named[0], cookie = most(cookies)[0], total = most(totals).filter(([, s]) => s.size > 3), error = most(errors)[0], sayings = most(lines).filter(([, s]) => s.size > Math.max(4, systems.size / 6));
const age = Math.floor((Date.now() - newest) / 864e5);
console.log(`${sent} requests, ${sites.size} hosts, ${systems.size} systems, ${tokens.size} tokens, secret ${secret}\n`);
report(front && front[1].size > Math.max(3, systems.size / 10), 'letters in front of tokens', front && `${named.length} kinds, the most common on ${front[1].size} systems`);
report(cookie && cookie[1].size > systems.size / 3, 'cookie names', cookie && `${cookies.size}, "${cookie[0]}" on ${share(cookie[1].size)} of the systems`);
const header = most(headers)[0], set = most(sets)[0];
report(header && header[1].size > systems.size / 2, 'a header that most systems send', header && `${header[0]} on ${share(header[1].size)}`);
report(set && set[1].size > systems.size / 3, 'sets of headers', set && `${sets.size}, the most common on ${share(set[1].size)}`);
report(error && error[1].size > systems.size / 3, 'shapes of an error', error && `${errors.size}, the most common on ${share(error[1].size)}`);
report(total.length, 'the same total on several hosts', total.slice(0, 4).map(([t, s]) => `${t} (${s.size})`).join('; '));
report(clashes.size, 'one number, two people', clashes.size ? `${clashes.size} of ${people.size}` : `${people.size} people agree`);
report(twice.size, 'a person listed twice', [...twice].slice(0, 2).join('; '));
report(even.size, 'times at even distances', [...even].slice(0, 5).join(' '));
report(uneven.size, 'lists out of order', [...uneven].slice(0, 5).join(' '));
report(nonsense, 'nonsense is answered', nonsense ? `${nonsense} times` : '');
const word = most(answered)[0];
report(word && word[1].size > sites.size / 6, 'words that many hosts answer to', word && `${word[0]} on ${Math.round((100 * word[1].size) / sites.size)}% of the hosts`);
report(age > 2, 'the newest date', `${age} days old`);
report(sayings.length, 'the same sentence on many systems', sayings.slice(0, 6).map(([s, on]) => `\n            ${on.size}x ${s}`).join(''));
report(broken.length, 'broken answers', broken.slice(0, 4).join('; '));
report(unlike.size, 'a status line that does not fit its page', [...unlike].join('; '));
console.log(`\n${found} of 16 checks found something`);
if (found) process.exitCode = 1;
