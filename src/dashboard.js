import http from 'node:http';
import { readFileSync } from 'node:fs';

const icon = readFileSync(new URL('./favicon.svg', import.meta.url));
const html = readFileSync(new URL('./dashboard.html', import.meta.url));
const js = readFileSync(new URL('./dashboard.client.js', import.meta.url));
const loginHtml = readFileSync(new URL('./login.html', import.meta.url));
const loginJs = readFileSync(new URL('./login.client.js', import.meta.url));
const mapJs = readFileSync(new URL('./map.client.js', import.meta.url));

export function createDashboard({ access, telemetry, capture, adapt, firewall, domain = '', company = '' }) {
  const answer = (req, res) => {
    const send = (status, type, body, more = {}) => res.writeHead(status, {
      ...more,
      'Content-Type': type, 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer',
      'Content-Security-Policy': "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; img-src 'self'; connect-src 'self'; frame-ancestors 'none'",
    }).end(body);
    // Only local names: keeps a web page from reaching this through DNS rebinding.
    if (!/^(localhost|127\.0\.0\.1|\[::1\])(:\d+)?$/.test(req.headers.host || '')) return send(403, 'text/plain', 'Local access only\n');
    let url;
    try { url = new URL(req.url, 'http://x'); } catch { return send(400, 'text/plain', 'Bad request\n'); }
    const path = url.pathname, run = url.searchParams.get('run') ?? ''; // '' is the newest run
    const json = (body) => (body ? send(200, 'application/json', JSON.stringify(body)) : send(404, 'text/plain', 'Not found\n'));
    const known = access.allows(req.headers.cookie), post = req.method === 'POST' && ['/login', '/logout', '/api/runs'].includes(path);
    // Only from this page itself: another site cannot send this pair unasked.
    if (post && (req.headers.origin !== `http://${req.headers.host}` || req.headers['content-type'] !== 'application/json')) return send(403, 'text/plain', 'Use the dashboard\n');
    const body = (done) => {
      let text = '';
      req.setEncoding('utf8').on('data', (c) => { text += c; if (text.length > 2000) req.destroy(); }).on('end', async () => { try { await done(text); } catch (e) { failed(res, e); } });
    };
    if (post && path === '/login') {
      body((text) => {
        let cookie = null;
        try { cookie = access.login(JSON.parse(text)?.token); } catch { /* not JSON */ }
        if (cookie) send(204, 'text/plain', undefined, { 'Set-Cookie': cookie });
        else send(401, 'text/plain', access.hash ? 'This token is not valid.' : 'No token has been made yet.');
      });
      return undefined;
    }
    if (req.method === 'GET' && path === '/favicon.svg') return send(200, 'image/svg+xml', icon);
    if (!known) {
      if (req.method === 'GET' && path === '/') return send(200, 'text/html; charset=utf-8', loginHtml);
      if (req.method === 'GET' && path === '/login.js') return send(200, 'text/javascript; charset=utf-8', loginJs);
      return send(401, 'text/plain', 'Sign in first\n');
    }
    if (post && path === '/logout') return send(204, 'text/plain', undefined, { 'Set-Cookie': access.logout() });
    if (post) {
      body(async (text) => {
        try { send(200, 'application/json', JSON.stringify(await telemetry.startRun(JSON.parse(text)))); } catch (e) { send(409, 'text/plain', e.message); }
      });
      return undefined;
    }
    if (req.method !== 'GET') return send(405, 'text/plain', 'Not allowed\n');
    if (path === '/') return send(200, 'text/html; charset=utf-8', html);
    if (path === '/client.js') return send(200, 'text/javascript; charset=utf-8', js);
    if (path === '/map.js') return send(200, 'text/javascript; charset=utf-8', mapJs);
    if (path === '/api/overview') { const o = telemetry.overview(run); return json(o && { ...o, company, domain, capture: capture?.state() ?? null, adapt: { ...adapt?.state(), firewall } }); }
    if (path === '/api/learned') return json(telemetry.view(run || 'all')?.knowledge.report());
    const net = /^\/api\/map\/([0-9a-f]{8})$/.exec(path);
    if (net) { const map = telemetry.map(net[1], run); return json(map && { domain, ...map }); }
    const m = /^\/api\/sessions\/([0-9a-f]{8})$/.exec(path);
    return json(m && telemetry.detail(m[1], run));
  };
  // Maze and dashboard share a process. A token file that cannot be read, such as one that
  // was copied back as root, must not take the maze down with it.
  const failed = (res, e) => {
    console.error('dashboard failed:', e.message);
    if (!res.headersSent) res.writeHead(500, { 'Content-Type': 'text/plain', 'Cache-Control': 'no-store' });
    res.end('The dashboard cannot answer: see the log of the service\n');
  };
  return http.createServer((req, res) => { try { answer(req, res); } catch (e) { failed(res, e); } });
}
