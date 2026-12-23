import { $, el, api, renderNav, sha256, hex, checkReceiptInBrowser } from '/static/common.js';

renderNav('/attack');

const flip = (h, i = 0) => h.slice(0, i) + ((parseInt(h[i], 16) ^ 1).toString(16)) + h.slice(i + 1);
const b64flip = (s) => { const b = Uint8Array.from(atob(s), (c) => c.charCodeAt(0)); b[0] ^= 1; return btoa(String.fromCharCode(...b)); };
const clone = (o) => JSON.parse(JSON.stringify(o));

let digest, receipt, pub;

const ATTACKS = [
  ['Edit one letter in the document', 'Changes the file, so its fingerprint changes completely.',
    async () => ({ d: hex(await sha256(new TextEncoder().encode('Grade: A+ (edited)'))), r: receipt, k: pub }),
    'The edited file has a different fingerprint, so the proof path leads to the wrong root.'],
  ['Flip one bit of the fingerprint', 'Claims the genuine proof belongs to a near-identical fingerprint.',
    async () => ({ d: flip(digest), r: receipt, k: pub }), 'Hashing makes near-misses useless: the path no longer reaches the signed root.'],
  ['Swap in a different Merkle root', 'Pretends the document belongs to a batch the attacker chose.',
    async () => { const r = clone(receipt); r.root = flip(r.root); return { d: digest, r, k: pub }; },
    'The recomputed root does not match the claimed one, and the signature covers the real root only.'],
  ['Tamper with a proof hash', 'Edits one sibling hash on the path.',
    async () => { const r = clone(receipt); if (r.proof.length) r.proof[0].hash = flip(r.proof[0].hash); else r.root = flip(r.root); return { d: digest, r, k: pub }; },
    'Any changed sibling changes every hash above it, so the root no longer matches.'],
  ['Forge the signature', 'Flips one bit in the Ed25519 signature.',
    async () => { const r = clone(receipt); r.signature.ed25519 = b64flip(r.signature.ed25519); return { d: digest, r, k: pub }; },
    'Without the issuer\'s secret key, a valid signature cannot be produced.'],
  ['Backdate the batch', 'Changes the batch timestamp to look older.',
    async () => { const r = clone(receipt); r.timestamp -= 86400 * 365; return { d: digest, r, k: pub }; },
    'The timestamp is part of the signed payload, so changing it breaks the signature.'],
];

function show(name, why, chk) {
  $('#outcome').hidden = false;
  $('#otitle').textContent = name;
  const caught = !(chk.merkleOk && chk.sigOk);
  $('#overdict').replaceChildren(el('div', { class: 'verdict ' + (caught ? 'ok' : 'bad') },
    el('div', { class: 'icon', 'aria-hidden': 'true' }, caught ? '✓' : '✕'),
    el('div', {}, el('h3', {}, caught ? 'Forgery rejected' : 'Forgery accepted (this would be a bug)'),
      el('p', {}, caught ? 'The attack failed, which is the correct result.' : 'Please report this.'))));
  const row = (ok, text) => el('li', {}, el('span', { class: ok ? 'y' : 'n' }, ok ? '✓' : '✕'), text);
  $('#osteps').replaceChildren(
    row(chk.merkleOk, chk.merkleOk ? 'Merkle proof reaches the claimed root' : 'Merkle proof does NOT reach the claimed root'),
    row(chk.sigOk === true, chk.sigOk === true ? 'Signature is valid' : 'Signature is NOT valid'));
  $('#owhy').textContent = 'Why: ' + why;
}

(async () => {
  try {
    const res = await fetch('/static/samples/certificate-genuine.svg');
    digest = hex(await sha256(new Uint8Array(await res.arrayBuffer())));
    const v = await api('/verify/' + digest);
    if (!v.receipt) throw new Error('not sealed');
    receipt = v.receipt; pub = await api('/public-key');
    const base = await checkReceiptInBrowser(digest, receipt, pub);
    $('#status').textContent = base.merkleOk && base.sigOk === true
      ? 'Baseline: the untouched sample passes both checks. Now try to break it.'
      : 'The genuine sample did not verify here. Start the server with TRUSTSEAL_DEMO=1.';
    for (const [name, blurb, make, why] of ATTACKS) {
      $('#attacks').append(el('div', { class: 'attack' }, el('div', {}, el('strong', {}, name), el('div', { class: 'note' }, blurb)),
        el('button', { type: 'button', onclick: async () => { const a = await make(); show(name, why, await checkReceiptInBrowser(a.d, a.r, a.k)); } }, 'Try it')));
    }
  } catch { $('#status').textContent = 'Demo data not available. Start the server with TRUSTSEAL_DEMO=1.'; }
})();
