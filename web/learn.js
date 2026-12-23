import { $, el, renderNav, sha256, enc } from '/static/common.js';

renderNav('/learn');

const makeGrid = (title) => {
  const cells = Array.from({ length: 256 }, () => el('div', { class: 'bit' }));
  return { cells, node: el('div', { class: 'bitcol card' }, el('h3', {}, title), el('div', { class: 'bits', 'aria-hidden': 'true' }, cells)) };
};
const ga = makeGrid('Original'), gb = makeGrid('Edited'), gd = makeGrid('Differences');
$('#grids').append(ga.node, gb.node, gd.node);

const bitsOf = (bytes) => { const out = []; for (const b of bytes) for (let i = 7; i >= 0; i--) out.push((b >> i) & 1); return out; };
const hex = (b) => [...b].map((x) => x.toString(16).padStart(2, '0')).join('');

async function update() {
  const A = await sha256(enc.encode($('#a').value));
  const B = await sha256(enc.encode($('#b').value));
  const ba = bitsOf(A), bb = bitsOf(B);
  let diff = 0;
  for (let i = 0; i < 256; i++) {
    ga.cells[i].className = 'bit' + (ba[i] ? ' on' : '');
    gb.cells[i].className = 'bit' + (bb[i] ? ' on' : '');
    const d = ba[i] !== bb[i];
    if (d) diff++;
    gd.cells[i].className = 'bit' + (d ? ' diff' : '');
  }
  $('#count').textContent = diff + ' of 256 bits differ';
  $('#pct').textContent = diff === 0 ? '(identical text, identical fingerprint)' : '(' + Math.round((diff / 256) * 100) + '%, about half is typical for any change)';
  $('#ha').textContent = hex(A);
  $('#hb').textContent = hex(B);
}
$('#a').addEventListener('input', update);
$('#b').addEventListener('input', update);
update();
