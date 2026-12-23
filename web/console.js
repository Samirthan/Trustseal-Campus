import { $, el, api, renderNav, sha256FileHex, short, fmtDate, fmtTime } from '/static/common.js';

renderNav('/console');

let key = '';
try { key = sessionStorage.getItem('ts-key') || ''; } catch { /* storage may be unavailable */ }
const store = (k, v) => { try { sessionStorage.setItem(k, v); } catch { /* ignore */ } };
let queue = []; // {name, digest, titleInput}

function badge(d) {
  const now = Date.now() / 1000;
  if (d.revoked) return el('span', { class: 'badge bad' }, 'revoked');
  if (d.batch_id === null) return el('span', { class: 'badge warn' }, 'pending seal');
  if (d.expires_at && now > d.expires_at) return el('span', { class: 'badge warn' }, 'expired');
  return el('span', { class: 'badge ok' }, 'sealed');
}

async function refresh() {
  const [s, list] = await Promise.all([api('/stats'), api('/issued', { key })]);
  const stat = (n, l) => el('div', { class: 'stat' }, el('b', {}, String(n)), el('span', {}, l));
  $('#stats').replaceChildren(stat(s.issued, 'issued'), stat(s.pending, 'waiting to seal'), stat(s.batches, 'batches'), stat(s.revoked, 'revoked'), stat(s.reports, 'community reports'));
  const body = $('#docs');
  body.replaceChildren();
  $('#docsmsg').textContent = list.docs.length ? '' : 'Nothing issued yet.';
  for (const d of list.docs) {
    const sealed = d.batch_id !== null;
    const actions = el('div', { class: 'actions' });
    if (sealed) {
      actions.append(el('button', { onclick: () => downloadReceipt(d) }, 'Receipt'),
        el('a', { class: 'btn', href: '/qr/' + d.sha256 + '.svg', target: '_blank', rel: 'noopener' }, 'QR'));
    }
    if (!d.revoked) actions.append(el('button', { class: 'danger', onclick: () => revoke(d) }, 'Revoke'));
    body.append(el('tr', {},
      el('td', {}, d.title || '(untitled)', d.reports ? el('span', { class: 'badge bad gap' }, d.reports + ' report(s)') : null),
      el('td', {}, d.doc_type), el('td', {}, badge(d), d.expires_at ? el('div', { class: 'note' }, 'until ' + fmtDate(d.expires_at)) : null),
      el('td', {}, el('code', {}, short(d.sha256, 8, 6))), el('td', {}, actions)));
  }
}

async function downloadReceipt(d) {
  const [r, pk] = await Promise.all([api('/verify/' + d.sha256), api('/public-key')]);
  const blob = new Blob([JSON.stringify({ receipt: r.receipt, public_key: pk }, null, 2)], { type: 'application/json' });
  const a = el('a', { href: URL.createObjectURL(blob), download: 'trustseal-receipt-' + d.sha256.slice(0, 8) + '.json' });
  document.body.append(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}

async function revoke(d) {
  if (!confirm('Revoke "' + (d.title || short(d.sha256)) + '"? Verifiers will see it as withdrawn. This cannot be undone.')) return;
  try { await api('/revoke', { method: 'POST', key, body: { sha256: d.sha256 } }); await refresh(); }
  catch (e) { $('#docsmsg').textContent = e.message; }
}

function drawQueue() {
  $('#queuewrap').hidden = queue.length === 0;
  const body = $('#queue');
  body.replaceChildren();
  queue.forEach((q, i) => body.append(el('tr', {}, el('td', {}, q.name), el('td', {}, q.titleInput),
    el('td', {}, el('code', {}, short(q.digest, 8, 6))),
    el('td', {}, el('button', { onclick: () => { queue.splice(i, 1); drawQueue(); } }, 'Remove')))));
}

async function addFiles(files) {
  for (const f of files) {
    const digest = await sha256FileHex(f);
    if (queue.some((q) => q.digest === digest)) continue;
    const title = f.name.replace(/\.[^.]+$/, '').slice(0, 200);
    queue.push({ name: f.name, digest, titleInput: el('input', { value: title, maxlength: 200, 'aria-label': 'Title for ' + f.name }) });
  }
  drawQueue();
}

async function register() {
  const issuer = $('#issuer').value.trim();
  if (!issuer) { $('#regmsg').textContent = 'Enter the issuing organisation first.'; return; }
  store('ts-issuer', issuer);
  const exp = $('#expiry').value ? Math.floor(new Date($('#expiry').value + 'T23:59:59').getTime() / 1000) : null;
  let ok = 0, dup = 0, fail = '';
  $('#register').disabled = true;
  for (const q of queue) {
    try {
      const r = await api('/issue', { method: 'POST', key, body: { sha256: q.digest, issuer, title: q.titleInput.value.trim(), doc_type: $('#dtype').value, expires_at: exp } });
      r.created ? ok++ : dup++;
    } catch (e) { fail = e.message; }
  }
  $('#register').disabled = false;
  $('#regmsg').textContent = ok + ' registered' + (dup ? ', ' + dup + ' already registered' : '') + (fail ? '. Error: ' + fail : '') + '. Now seal the batch.';
  queue = []; drawQueue();
  await refresh();
}

async function seal() {
  $('#sealmsg').textContent = '';
  try {
    const r = await api('/seal', { method: 'POST', key });
    $('#sealmsg').textContent = 'Sealed ' + r.count + ' document(s) in batch #' + r.batch_id + ' at ' + fmtTime(Date.now() / 1000) + '.';
    await refresh();
  } catch (e) { $('#sealmsg').textContent = e.status === 409 ? 'Nothing is waiting to be sealed.' : e.message; }
}

async function unlock() {
  $('#loginerr').textContent = '';
  key = $('#key').value || key;
  try {
    await api('/issued', { key });
    store('ts-key', key);
    $('#login').hidden = true; $('#app').hidden = false;
    try { $('#issuer').value = sessionStorage.getItem('ts-issuer') || ''; } catch { /* ignore */ }
    await refresh();
  } catch (e) { $('#loginerr').textContent = e.status === 401 ? 'That key is not valid.' : e.message; }
}

$('#unlock').addEventListener('click', unlock);
$('#key').addEventListener('keydown', (e) => e.key === 'Enter' && unlock());
$('#register').addEventListener('click', register);
$('#clear').addEventListener('click', () => { queue = []; drawQueue(); });
$('#seal').addEventListener('click', seal);
const drop = $('#drop'), files = $('#files');
drop.addEventListener('click', () => files.click());
drop.addEventListener('keydown', (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); files.click(); } });
files.addEventListener('change', () => addFiles(files.files));
drop.addEventListener('dragover', (e) => { e.preventDefault(); drop.classList.add('over'); });
drop.addEventListener('dragleave', () => drop.classList.remove('over'));
drop.addEventListener('drop', (e) => { e.preventDefault(); drop.classList.remove('over'); addFiles(e.dataTransfer.files); });
if (key) unlock();
