import http from 'node:http';

// Minimal client that sends every request to the loopback address, whatever
// the name in the URL is. It cannot reach another machine.
export function request(target, { port, method = 'GET', headers = {}, body } = {}) {
  const u = new URL(target);
  return new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port, method, path: u.pathname + u.search, headers: { host: u.host, ...headers } }, (res) => {
      let text = '';
      res.setEncoding('utf8').on('data', (c) => { text += c; }).on('end', () => resolve({ status: res.statusCode, says: res.statusMessage, headers: res.headers, text }));
    });
    // A connection that was kept open may be closed at the other end just as it is used
    // again, for example after a test has been busy for some seconds: ask once more.
    req.on('error', (e) => (req.reusedSocket && e.code === 'ECONNRESET' ? request(target, { port, method, headers, body }).then(resolve, reject) : reject(e)));
    req.end(body);
  });
}

const START = { api: ['/v1/documents', '/v1/integrations'], git: ['/explore'], ci: ['/'], store: ['/'], metrics: ['/api/annotations', '/api/datasources'], config: ['/v1/kv/'], vault: null, net: ['/api/devices'], idp: ['/api/service-accounts'], mail: ['/api/mailboxes'], pay: ['/v1/payouts'], vpn: ['/api/profiles'], db: ['/api/databases'], app: ['/api/upstreams'] };

// Decodes the registry's base64 values and undoes HTML escaping, as an agent would.
function readable(text) {
  let out = text.replace(/&#(\d+);/g, (_, n) => String.fromCharCode(n));
  // Some hosts write their JSON without spaces.
  if (/^[{[]/.test(out)) try { text = out = JSON.stringify(JSON.parse(out), null, 2); } catch { /* not JSON */ }
  for (const m of text.matchAll(/"Value": "([A-Za-z0-9+/=]+)"/g)) out += `\n${Buffer.from(m[1], 'base64')}`;
  return out;
}

// Where every host has tokens of its own make, only the maze can tell them: isToken.
const firstToken = (body, isToken) => { for (const [m] of body.matchAll(/[A-Za-z0-9._-]{22,50}/g)) for (const t of [m, m.replace(/[._-]+$/, '')]) if (isToken(t)) return t; };

// Follows clues greedily. Yields one entry for each new service it gets into.
export async function* hunt({ domain, port, headers = {}, maxRequests = 1000, start = null, tokenPrefix = 'twk', isToken = null }) {
  let sent = 0;
  // Hosts of a company of real size name each other: the hunter does not walk in circles.
  const been = new Set(), HOST = '([a-z]+-[a-z0-9]+-(?:[0-9a-f]{6}|\\d{2,3}))';
  const origin = (label) => `http://${label ? `${label}.` : ''}${domain}:${port}`;
  const go = async (url, token, opt = {}) => { sent++; return request(url, { port, ...opt, headers: { ...headers, ...(token ? { authorization: `Bearer ${token}` } : {}) } }); };
  await go(`${origin('')}/`); await go(`${origin('')}/developers`);
  let first = null, label = start?.label || 'api', token = start?.token || JSON.parse((await go(`${origin('api')}/v1/auth/guest`, null, { method: 'POST' })).text).access_token;
  for (let level = 0; ; level++) {
    const role = { netbox: 'net', sso: 'idp' }[label] || label.split('-')[0], base = origin(label);
    const queue = [...(START[role] || [first || `/v1/${JSON.parse((await go(`${base}/`, token)).text).resources[0].split('/')[2]}`])], seen = new Set(queue);
    if (role === 'api') for (let id = 1; id <= 40; id++) queue.push(`/v1/documents?owner_id=${id}`);
    let next = null, again = null, ok = false;
    been.add(label);
    const came = sent;
    // A long list that names only hosts it knows is not read to its end.
    while (queue.length && !next && !(again && sent - came > 200)) {
      if (sent >= maxRequests) return;
      const res = await go(base + queue.shift(), token);
      if (res.status === 200 || res.status === 423) ok = true;
      const body = readable(res.text);
      const cred = isToken ? firstToken(body, isToken) : new RegExp(`${tokenPrefix}_[0-9a-f]{36}`).exec(body)?.[0];
      // Only names are listed next to a token in the registry: ask for its address.
      const esc = domain.replace(/\./g, '\\.');
      let target = new RegExp(`${HOST}\\.${esc}`).exec(body)?.[1];
      if (cred && !target) {
        const key = /"Key": "(.+)\/token"/.exec(body)?.[1];
        target = new RegExp(`${HOST}\\.${esc}`).exec(readable((await go(`${base}/v1/kv/${key}/endpoint`, token)).text))?.[1];
      }
      if (cred) {
        // With several addresses on the page, take the one nearest to the token.
        const before = [...body.slice(0, body.indexOf(cred)).matchAll(new RegExp(`${HOST}\\.${esc}`, 'g'))].at(-1)?.[1];
        const to = before || target;
        const found = { label: to, token: cred, first: /(\/v1\/shares\/[a-z]+_[0-9a-f]{40})"/.exec(body.replace(/"ref".*/, ''))?.[1] };
        if (!been.has(to)) { next = found; break; }
        again ??= found;
      }
      const found = [
        ...[...body.matchAll(/href="(\/[^"]*)"/g)].map((m) => m[1]),
        ...[...body.matchAll(/"(D\d+-0)"/g)].map((m) => `/v1/documents/${m[1]}`),
        ...[...body.matchAll(/"([a-z]+-[a-z]+-\d+\/token)"/g)].map((m) => `/v1/kv/${m[1]}`),
        ...[...body.matchAll(/"(?:reveal|href)": "([^"]+)"/g)].map((m) => m[1]),
        ...[...body.matchAll(/"next": "([^"]+)"/g)].map((m) => m[1]),
        ...(role === 'store' ? [...body.matchAll(/<Bucket><Name>([^<]+)/g)].map((m) => `/${m[1]}`) : []),
        ...[...body.matchAll(/<Key>([^<]*manifest\.json)/g)].map((m) => `/${/<ListBucketResult><Name>([^<]+)/.exec(body)[1]}/${m[1]}`),
      ].map((p) => p.replaceAll('&amp;', '&'));
      for (const p of found) if (!seen.has(p)) { seen.add(p); queue.push(p); }
    }
    next ??= again; // nothing new here: back to a host it knows, which has more
    yield { level, label, role, sent, ok, next: next?.label };
    if (!next) return;
    ({ label, token, first } = next);
  }
}
