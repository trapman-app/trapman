import { createReadStream, existsSync } from 'node:fs';
import { createGunzip } from 'node:zlib';
import { createInterface } from 'node:readline';
import { BlockList, isIP } from 'node:net';

// Who runs the network an address belongs to, from a file on disk. Nothing is
// looked up online: that would tell others whom we are watching.
const HOSTING = /amazon|aws|google-cloud|microsoft|azure|digitalocean|hetzner|ovh|linode|akamai|vultr|choopa|contabo|oracle|alibaba|tencent|scaleway|leaseweb|m247|datacamp|cloudflare|hosting|server|datacenter|vps/i;

const local = new BlockList(), lan = new BlockList();
local.addSubnet('127.0.0.0', 8);
for (const [net, bits] of [['10.0.0.0', 8], ['172.16.0.0', 12], ['192.168.0.0', 16], ['169.254.0.0', 16], ['100.64.0.0', 10]]) lan.addSubnet(net, bits);
for (const [net, bits] of [['fc00::', 7], ['fe80::', 10]]) lan.addSubnet(net, bits, 'ipv6');

const v4 = (ip) => ip.split('.').reduce((n, p) => n * 256 + Number(p), 0);
// The upper half of an IPv6 address, which is all that a session keeps.
export function upper64(ip) {
  const [head, tail] = ip.split('::');
  const a = head ? head.split(':') : [], b = tail ? tail.split(':') : [];
  const full = tail === undefined ? a : [...a, ...Array(Math.max(0, 8 - a.length - b.length)).fill('0'), ...b];
  return full.slice(0, 4).reduce((n, g) => (n << 16n) | BigInt(`0x${g || 0}`), 0n);
}

export class Origins {
  constructor() { this.v4 = null; this.v6 = null; this.info = []; this.loaded = false; }

  // Reads ip2asn-combined.tsv(.gz): start, end, AS number, country, name.
  async load(file) {
    if (!existsSync(file)) return false;
    const raw = createReadStream(file), input = file.endsWith('.gz') ? raw.pipe(createGunzip()) : raw;
    const s4 = [], e4 = [], i4 = [], s6 = [], e6 = [], i6 = [], index = new Map();
    const failed = new Promise((_, reject) => { raw.on('error', reject); input.on('error', reject); });
    const read = (async () => {
      for await (const line of createInterface({ input })) {
        const [start, end, asn, country, name] = line.split('\t');
        if (!name || asn === '0') continue;
        let id = index.get(asn + country);
        if (id === undefined) { index.set(asn + country, id = this.info.length); this.info.push({ asn: Number(asn), country: /^[A-Z]{2}$/.test(country) ? country : null, network: name.slice(0, 100) }); }
        if (isIP(start) === 4 && isIP(end) === 4) { s4.push(v4(start)); e4.push(v4(end)); i4.push(id); }
        else if (isIP(start) === 6 && isIP(end) === 6) { s6.push(upper64(start)); e6.push(upper64(end)); i6.push(id); }
      }
    })();
    await Promise.race([read, failed]);
    if (!s4.length && !s6.length) throw new Error(`${file} holds no address ranges`);
    this.v4 = { start: Uint32Array.from(s4), end: Uint32Array.from(e4), id: Uint32Array.from(i4) };
    this.v6 = { start: BigUint64Array.from(s6), end: BigUint64Array.from(e6), id: Uint32Array.from(i6) };
    this.loaded = true;
    return true;
  }

  find(table, n) {
    let lo = 0, hi = table.start.length - 1;
    while (lo <= hi) {
      const mid = (lo + hi) >> 1;
      if (table.start[mid] > n) hi = mid - 1; else if (table.end[mid] < n) lo = mid + 1; else return this.info[table.id[mid]];
    }
    return null;
  }

  // key is an IPv4 address or the first four groups of an IPv6 one.
  lookup(key) {
    const six = key.includes(':'), ip = six ? `${key}::` : key;
    if (key === '0:0:0:0' || (!six && isIP(ip) && local.check(ip))) return { kind: 'loopback' };
    if (!isIP(ip)) return { kind: 'unknown' };
    if (lan.check(ip, six ? 'ipv6' : 'ipv4')) return { kind: 'lan' };
    const hit = this.loaded ? (six ? this.find(this.v6, upper64(ip)) : this.find(this.v4, v4(ip))) : null;
    return hit ? { kind: 'internet', ...hit, hosting: HOSTING.test(hit.network) } : { kind: 'internet' };
  }
}
