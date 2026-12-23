// Shared helpers. All dynamic text goes through textContent / text nodes, never innerHTML.

export const $ = (s, r = document) => r.querySelector(s);

export function el(tag, props = {}, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k === 'class') e.className = v;
    else if (k.startsWith('on') && typeof v === 'function') e.addEventListener(k.slice(2), v);
    else e.setAttribute(k, v === true ? '' : v);
  }
  for (const kid of kids.flat()) {
    if (kid === null || kid === undefined || kid === false) continue;
    e.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
  }
  return e;
}

const SVG_NS = 'http://www.w3.org/2000/svg';
export function svg(tag, attrs = {}, ...kids) {
  const e = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, v);
  for (const kid of kids.flat()) if (kid != null) e.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
  return e;
}

export const enc = new TextEncoder();
export const hex = (b) => [...b].map((x) => x.toString(16).padStart(2, '0')).join('');
export const unhex = (s) => Uint8Array.from(s.match(/../g) || [], (h) => parseInt(h, 16));
export const short = (h, a = 8, b = 6) => (h && h.length > a + b + 1 ? h.slice(0, a) + '…' + h.slice(-b) : h || '');
export const fmtTime = (u) => (u ? new Date(u * 1000).toLocaleString() : '');
export const fmtDate = (u) => (u ? new Date(u * 1000).toLocaleDateString() : '');

export async function sha256(bytes) {
  return new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
}
export async function sha256FileHex(file) {
  return hex(await sha256(await file.arrayBuffer()));
}

export async function api(path, { method = 'GET', key, body } = {}) {
  const headers = {};
  if (key) headers['X-API-Key'] = key;
  if (body) headers['Content-Type'] = 'application/json';
  const res = await fetch(path, { method, headers, body: body ? JSON.stringify(body) : undefined });
  let data = null;
  try { data = await res.json(); } catch { /* non-JSON error body */ }
  if (!res.ok) {
    const d = data && data.detail;
    const err = new Error(typeof d === 'string' ? d : 'Request failed (' + res.status + ')');
    err.status = res.status;
    throw err;
  }
  return data;
}

export function renderNav(active) {
  const primary = [['/', 'Home'], ['/verify', 'Verify'], ['/wallet', 'Offline check'], ['/evidence', 'Evidence'], ['/console', 'Issuer console']];
  const more = [['/attack', 'Attack lab'], ['/transparency', 'Transparency log'], ['/learn', 'How hashing works'], ['/about', 'About and sources'], ['/docs', 'API docs']];
  const logo = svg('svg', { viewBox: '0 0 24 24', 'aria-hidden': 'true' },
    svg('path', { d: 'M12 2 4 5v6c0 5 3.4 9.4 8 11 4.6-1.6 8-6 8-11V5l-8-3Z', fill: 'none', stroke: 'currentColor', 'stroke-width': '1.8', 'stroke-linejoin': 'round' }),
    svg('path', { d: 'm8.5 12 2.5 2.5 4.5-5', fill: 'none', stroke: 'currentColor', 'stroke-width': '1.8', 'stroke-linecap': 'round', 'stroke-linejoin': 'round' }));
  const link = ([h, t]) => el('a', { href: h, 'aria-current': h === active ? 'page' : null }, t);
  const menu = el('details', { class: 'more' }, el('summary', {}, 'More'), el('div', { class: 'menu' }, more.map(link)));
  const nav = el('nav', { 'aria-label': 'Main' }, primary.map(link), menu);
  $('#nav').append(el('div', { class: 'in' }, el('a', { class: 'brand', href: '/' }, logo, 'TrustSeal Campus'), nav));
  document.addEventListener('click', (e) => { if (!menu.contains(e.target)) menu.open = false; });
  document.addEventListener('keydown', (e) => { if (e.key === 'Escape') menu.open = false; });
}

// ---- independent checks that run in the visitor's browser -----------------

const DOMAIN = (() => { const d = enc.encode('trustseal-v1-batch-root'); const o = new Uint8Array(d.length + 1); o.set(d); return o; })();

export function signingPayload(batchId, timestamp, root) {
  const out = new Uint8Array(DOMAIN.length + 16 + root.length);
  out.set(DOMAIN);
  const dv = new DataView(out.buffer);
  dv.setBigUint64(DOMAIN.length, BigInt(batchId));
  dv.setBigUint64(DOMAIN.length + 8, BigInt(timestamp));
  out.set(root, DOMAIN.length + 16);
  return out;
}

async function prefixed(prefix, ...parts) {
  const len = parts.reduce((n, p) => n + p.length, 1);
  const b = new Uint8Array(len);
  b[0] = prefix;
  let o = 1;
  for (const p of parts) { b.set(p, o); o += p.length; }
  return sha256(b);
}

const b64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

export async function publicKeyFingerprint(pub) {
  const h = hex((await sha256(b64(pub.ed25519))).slice(0, 8));
  return h.match(/.{4}/g).join(' ');
}

/** Recompute the Merkle path and check the Ed25519 signature locally. */
export async function checkReceiptInBrowser(digest, receipt, pub) {
  let h = await prefixed(0, unhex(digest));
  const leaf = hex(h);
  const steps = [];
  for (const p of receipt.proof) {
    const sib = unhex(p.hash);
    h = p.side === 'R' ? await prefixed(1, h, sib) : await prefixed(1, sib, h);
    steps.push({ side: p.side, sibling: p.hash, result: hex(h) });
  }
  const computedRoot = hex(h);
  const merkleOk = computedRoot === receipt.root;
  let sigOk = null; // null = this browser cannot check it
  try {
    const key = await crypto.subtle.importKey('raw', b64(pub.ed25519), { name: 'Ed25519' }, false, ['verify']);
    sigOk = await crypto.subtle.verify({ name: 'Ed25519' }, key, b64(receipt.signature.ed25519),
      signingPayload(receipt.batch_id, receipt.timestamp, unhex(receipt.root)));
  } catch { sigOk = null; }
  return { leaf, steps, computedRoot, merkleOk, sigOk };
}

/** Draw the audit path: leaf -> combined with each neighbour -> signed root. */
export function proofDiagram(check, receipt) {
  const W = 620, cx = 310, bw = 220, bh = 46, gap = 34, sw = 130;
  const n = check.steps.length;
  const boxes = n + 2; // document, one node per step, signature
  const H = boxes * (bh + gap) - gap + 12;
  const out = svg('svg', { class: 'proof', viewBox: `0 0 ${W} ${H}`, role: 'img',
    'aria-label': 'Merkle proof from document fingerprint to signed batch root' });
  const box = (x, y, w, cls, title, sub) => {
    out.append(svg('rect', { x: x - w / 2, y, width: w, height: bh, class: cls }),
      svg('text', { x, y: y + 19, 'text-anchor': 'middle', class: 't' }, title),
      svg('text', { x, y: y + 36, 'text-anchor': 'middle', class: 'h' }, sub));
  };
  const down = (y) => out.append(svg('line', { x1: cx, y1: y + bh, x2: cx, y2: y + bh + gap }));
  let y = 6;
  box(cx, y, bw, n === 0 ? 'n-root' : 'n-leaf', n === 0 ? 'Document = batch root' : 'Your document', short(check.leaf, 10, 8));
  check.steps.forEach((s, i) => {
    down(y);
    y += bh + gap;
    const last = i === n - 1;
    box(cx, y, bw, last ? 'n-root' : 'n-mid', last ? 'Batch root' : 'Combined with neighbour ' + (i + 1), short(s.result, 10, 8));
    const sx = s.side === 'R' ? cx + bw / 2 + 14 + sw / 2 : cx - bw / 2 - 14 - sw / 2;
    out.append(svg('line', { x1: s.side === 'R' ? cx + bw / 2 : cx - bw / 2, y1: y + bh / 2, x2: s.side === 'R' ? cx + bw / 2 + 14 : cx - bw / 2 - 14, y2: y + bh / 2 }));
    box(sx, y + 4, sw, 'n-sib', 'neighbour', short(s.sibling, 6, 4));
  });
  down(y);
  y += bh + gap;
  box(cx, y, bw, check.sigOk === false ? 'n-sib' : 'n-root',
    check.sigOk === false ? 'Signature FAILED' : 'Signed by issuer', 'Ed25519 · batch #' + receipt.batch_id);
  return out;
}
