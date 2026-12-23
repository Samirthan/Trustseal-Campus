// Fully offline: this module makes no network requests at all.
import { $, el, renderNav, sha256FileHex, checkReceiptInBrowser, proofDiagram, publicKeyFingerprint, fmtTime } from '/static/common.js';

renderNav('/wallet');

let certFile = null, bundleFile = null;
const out = $('#out');

const isHex64 = (s) => typeof s === 'string' && /^[0-9a-f]{64}$/.test(s);
const isB64 = (s) => typeof s === 'string' && s.length > 0 && s.length < 20000 && /^[A-Za-z0-9+/]+={0,2}$/.test(s);

function validBundle(b) {
  const r = b && b.receipt, k = b && b.public_key;
  return !!(r && k && isHex64(r.sha256) && isHex64(r.root) && Array.isArray(r.proof) && r.proof.length < 64
    && r.proof.every((p) => p && isHex64(p.hash) && (p.side === 'L' || p.side === 'R'))
    && Number.isSafeInteger(r.batch_id) && r.batch_id >= 0 && Number.isSafeInteger(r.timestamp) && r.timestamp >= 0
    && r.signature && isB64(r.signature.ed25519) && isB64(k.ed25519));
}

function verdict(cls, icon, title, text) {
  return el('div', { class: 'verdict ' + cls }, el('div', { class: 'icon', 'aria-hidden': 'true' }, icon), el('div', {}, el('h3', {}, title), el('p', {}, text)));
}

async function run() {
  if (!certFile || !bundleFile) { out.replaceChildren(); return; }
  out.replaceChildren(el('p', { class: 'note' }, 'Checking…'));
  let bundle;
  try { bundle = JSON.parse(await bundleFile.text()); } catch { bundle = null; }
  if (!validBundle(bundle)) {
    out.replaceChildren(verdict('bad', '✕', 'Not a valid receipt file', 'Use the file the issuer console\'s "Receipt" button downloads.'));
    return;
  }
  const { receipt, public_key: pub } = bundle;
  const digest = await sha256FileHex(certFile);
  if (digest !== receipt.sha256) {
    out.replaceChildren(verdict('bad', '✕', 'This file does not match the receipt', 'The certificate is different from the one this receipt was issued for.'),
      el('dl', { class: 'facts' }, el('dt', {}, 'Receipt is for'), el('dd', {}, el('code', {}, receipt.sha256)), el('dt', {}, 'This file'), el('dd', {}, el('code', {}, digest))));
    return;
  }
  const chk = await checkReceiptInBrowser(digest, receipt, pub);
  const good = chk.merkleOk && chk.sigOk === true;
  const li = (cls, mark, text) => el('li', {}, el('span', { class: cls }, mark), el('span', {}, text));
  const fp = await publicKeyFingerprint(pub);
  const head = good ? verdict('ok', '✓', 'Matches the receipt', 'The file, the Merkle proof and the signature all agree, if you trust this key.')
    : chk.sigOk === null && chk.merkleOk ? verdict('warn', '!', 'Proof matches, signature not checked', 'Your browser cannot check Ed25519 signatures. Use the Verify page or the command-line tool.')
    : verdict('bad', '✕', 'Check failed', 'The proof or the signature does not verify. Do not trust this document.');
  out.replaceChildren(head,
    el('div', { class: 'banner' }, 'Key fingerprint: ', el('strong', { class: 'mono' }, fp), '. Compare it with the fingerprint your school publishes. If it differs, ignore this result.'),
    el('ul', { class: 'checks' },
      li(chk.merkleOk ? 'y' : 'n', chk.merkleOk ? '✓' : '✕', chk.merkleOk ? 'Merkle proof recomputed and matches the signed root' : 'Merkle proof does not match'),
      li(chk.sigOk === true ? 'y' : chk.sigOk === false ? 'n' : 's', chk.sigOk === true ? '✓' : chk.sigOk === false ? '✕' : '!', chk.sigOk === true ? 'Ed25519 signature verified' : chk.sigOk === false ? 'Signature did not verify' : 'Signature could not be checked in this browser'),
      li('s', 'i', 'Batch #' + receipt.batch_id + ', sealed ' + fmtTime(receipt.timestamp) + '. Revocation is not checked offline.')),
    proofDiagram(chk, receipt));
}

$('#cert').addEventListener('change', (e) => { certFile = e.target.files[0] || null; run(); });
$('#bundle').addEventListener('change', (e) => { bundleFile = e.target.files[0] || null; run(); });
