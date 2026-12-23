import { $, el, renderNav, sha256, enc, hex } from '/static/common.js';
import { mountVerifier } from '/static/verifier.js';

renderNav('/');

mountVerifier({
  drop: $('#drop'), input: $('#file'), banner: $('#banner'), result: $('#result'), samples: $('#samplebtns'),
}, { compact: true }).start();

// Two fingerprints, one character apart. Differing hex digits are highlighted.
(async () => {
  const lines = ['Grade: B+', 'Grade: A+'];
  const hashes = await Promise.all(lines.map(async (t) => hex(await sha256(enc.encode(t)))));
  const row = (text, h, other) => el('div', { class: 'fprow' }, el('span', { class: 'fptext' }, '“' + text + '”'),
    el('code', {}, [...h.slice(0, 32)].map((c, i) => (c !== other[i] ? el('b', { class: 'd' }, c) : c)), '…'));
  $('#fp').append(row(lines[0], hashes[0], hashes[1]), row(lines[1], hashes[1], hashes[0]));
})();

// Measured results come from `python -m trustseal.evidence`; nothing here is typed in by hand.
(async () => {
  try {
    const r = await (await fetch('/static/evidence.json')).json();
    const t = r.tamper, lg = r.log, big = r.merkle[r.merkle.length - 1];
    const tile = (n, label) => el('a', { class: 'tile', href: '/evidence' }, el('b', {}, n), el('span', {}, label));
    $('#proofstrip').append(
      tile(`${t.edits_caught.toLocaleString()} / ${t.edits_tried.toLocaleString()}`, 'one-edit forgeries caught'),
      tile(String(t.false_rejections), 'genuine files wrongly rejected'),
      tile(`${lg.edit_detected} / ${lg.edit_trials}`, 'log tampering attempts detected'),
      tile(`${big.proof_bytes} bytes`, `proof size for ${big.documents.toLocaleString()} documents`));
    $('#proofstrip').hidden = false;
  } catch { /* the strip is optional */ }
})();
