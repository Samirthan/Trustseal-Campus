import { $, el, svg, renderNav } from '/static/common.js';

renderNav('/evidence');

(async () => {
  let r;
  try { r = await (await fetch('/static/evidence.json')).json(); }
  catch { $('#meta').textContent = 'No evidence file yet. Run: python -m trustseal.evidence'; return; }
  const t = r.tamper, lg = r.log;
  $('#meta').textContent = `Generated ${r.generated_at} on ${r.machine}. Seed ${r.seed}; the run takes about ${Math.round(r.runtime_seconds)} seconds.`;

  const tile = (n, label) => el('div', { class: 'tile' }, el('b', {}, n), el('span', {}, label));
  $('#tiles').append(
    tile(`${t.edits_caught.toLocaleString()} / ${t.edits_tried.toLocaleString()}`, 'one-edit forgeries caught'),
    tile(String(t.false_rejections), 'genuine files wrongly rejected'),
    tile(`${lg.edit_detected} / ${lg.edit_trials}`, 'log edits detected'),
    tile(`${t.verify_ms_median} ms`, 'median server check, in process'));

  $('#t1').textContent = `${t.documents.toLocaleString()} random documents in ${t.batches} signed batches went through the real API. ${t.genuine_accepted.toLocaleString()} of ${t.documents.toLocaleString()} genuine files were accepted. Then each document was changed by one small edit, and checked again.`;
  for (const [k, v] of Object.entries(t.by_kind).sort()) $('#bykind').append(el('tr', {}, el('td', {}, k), el('td', {}, String(v.tried)), el('td', {}, String(v.caught))));

  for (const m of r.merkle) $('#scale').append(el('tr', {}, el('td', {}, m.documents.toLocaleString()), el('td', {}, String(m.proof_hashes)), el('td', {}, String(m.proof_bytes)), el('td', {}, String(m.proof_gen_ms_median)), el('td', {}, String(m.verify_us_median))));

  const W = 560, H = 190, left = 70, max = Math.max(...r.merkle.map((m) => m.proof_bytes)), bw = 62, gap = 28;
  const chart = svg('svg', { class: 'proof', viewBox: `0 0 ${W} ${H}`, role: 'img', 'aria-label': 'Proof size in bytes for each batch size' });
  r.merkle.forEach((m, i) => {
    const h = max ? Math.max(2, (m.proof_bytes / max) * 120) : 2, x = left + i * (bw + gap);
    chart.append(svg('rect', { x, y: 140 - h, width: bw, height: h, class: 'n-leaf' }),
      svg('text', { x: x + bw / 2, y: 134 - h, 'text-anchor': 'middle' }, m.proof_bytes + ' B'),
      svg('text', { x: x + bw / 2, y: 160, 'text-anchor': 'middle', class: 'h' }, m.documents.toLocaleString() + ' docs'));
  });
  $('#chart').append(chart);

  $('#logres').append(
    el('li', {}, `Editing one field of one entry (${lg.edit_trials} random trials over ${lg.entries} entries): detected ${lg.edit_detected} / ${lg.edit_trials}, and pointed at the exact entry in ${lg.edit_located_exactly}.`),
    el('li', {}, `Rewriting an entry and recomputing its hash: detected ${lg.rewrite_with_rehash_detected} / ${lg.rewrite_with_rehash_trials} when it is not the newest entry.`),
    el('li', {}, `Doing the same to the newest entry: detected ${lg.rewrite_last_entry_detected} / ${lg.rewrite_last_entry_trials}. The chain alone cannot see it.`));
})();
