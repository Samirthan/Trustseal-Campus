import { $, el, api, renderNav, sha256, enc, hex, short, fmtTime } from '/static/common.js';

renderNav('/transparency');

const GENESIS = '0'.repeat(64);

// Must match Python: json.dumps(body, sort_keys=True) over integers and hex strings.
async function entryHash(e) {
  const s = `{"batch_id": ${e.batch_id}, "index": ${e.index}, "prev": "${e.prev}", "root": "${e.root}", "timestamp": ${e.timestamp}}`;
  return hex(await sha256(enc.encode(s)));
}

async function boot() {
  const [{ entries }, batches] = await Promise.all([api('/log'), api('/batches')]);
  const counts = new Map(batches.map((b) => [b.id, b.count]));
  let prev = GENESIS, allGood = true;
  const rows = [];
  for (const e of entries) {
    const good = e.index === rows.length && e.prev === prev && (await entryHash(e)) === e.hash;
    allGood = allGood && good;
    prev = e.hash;
    rows.push({ e, good });
  }
  const head = entries.length ? entries[entries.length - 1].hash : GENESIS;
  const copyMsg = el('span', { class: 'note' });
  $('#summary').append(
    el('div', { class: 'verdict ' + (allGood ? 'ok' : 'bad') }, el('div', { class: 'icon', 'aria-hidden': 'true' }, allGood ? '✓' : '✕'),
      el('div', {}, el('h3', {}, allGood ? 'Chain verified in your browser' : 'Chain is broken'),
        el('p', {}, entries.length + ' entr' + (entries.length === 1 ? 'y' : 'ies') + ', each hashed together with the one before.'))),
    el('p', {}, 'Head hash: ', el('code', {}, head)),
    el('button', { onclick: async () => { try { await navigator.clipboard.writeText(head); copyMsg.textContent = ' Copied.'; } catch { copyMsg.textContent = ' Copy failed; select the text instead.'; } } }, 'Copy head hash'), copyMsg);
  $('#empty').textContent = entries.length ? '' : 'No batches sealed yet.';
  const chain = $('#chain');
  rows.forEach(({ e, good }, i) => {
    if (i) chain.append(el('div', { class: 'link', 'aria-hidden': 'true' }, '▲ prev hash', el('br'), '│'));
    chain.append(el('div', { class: 'block ' + (good ? 'good' : 'broken') },
      el('div', { class: 'top' }, el('span', {}, '#' + e.index + ' · batch ' + e.batch_id + (counts.has(e.batch_id) ? ' · ' + counts.get(e.batch_id) + ' doc(s)' : '')), el('span', {}, good ? '✓ valid' : '✕ broken')),
      el('div', { class: 'kv' }, el('span', {}, 'time'), el('span', {}, fmtTime(e.timestamp)),
        el('span', {}, 'root'), el('code', {}, short(e.root, 14, 10)),
        el('span', {}, 'prev'), el('code', {}, short(e.prev, 14, 10)),
        el('span', {}, 'hash'), el('code', {}, short(e.hash, 14, 10)))));
  });
}
boot().catch((e) => { $('#summary').append(el('p', { class: 'err' }, 'Could not load the log: ' + e.message)); });
