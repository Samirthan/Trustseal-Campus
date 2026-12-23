// The verifier widget, shared by the Home page (compact) and the Verify page (full).
import { el, api, sha256FileHex, fmtTime, fmtDate, short, checkReceiptInBrowser, proofDiagram } from '/static/common.js';

export const STATUS = {
  authentic: { cls: 'ok', icon: '✓', title: 'Authentic', text: 'This exact file was registered by its issuer and sealed in a signed batch.' },
  revoked: { cls: 'bad', icon: '✕', title: 'Revoked', text: 'The issuer has withdrawn this document. Do not rely on it.' },
  expired: { cls: 'warn', icon: '!', title: 'Expired', text: 'This document is genuine but is past its validity date.' },
  pending: { cls: 'warn', icon: '…', title: 'Issued, not yet sealed', text: 'The issuer has registered it but has not published the signed batch yet. Check again later.' },
  invalid: { cls: 'bad', icon: '✕', title: 'Record failed verification', text: 'A record exists but its proof or signature did not check out. Treat it as untrusted.' },
  unknown: { cls: 'bad', icon: '?', title: 'Not recognised', text: 'No issuer has registered this exact file. It may be altered, fake, or from an issuer that does not use TrustSeal.' },
  mismatch: { cls: 'bad', icon: '✕', title: 'Different file', text: 'This file is not the one the QR code or link points to.' },
};

export const SAMPLES = [
  ['certificate-genuine.svg', 'Genuine certificate', 'Genuine'],
  ['certificate-tampered.svg', 'Same certificate, grade edited', 'Grade edited'],
  ['scholarship-letter-revoked.svg', 'Revoked scholarship letter', 'Revoked'],
  ['library-card-expired.svg', 'Expired library card', 'Expired'],
  ['job-offer-unregistered.svg', 'Unregistered job offer', 'Fake job offer'],
];

export function verdictBox(key) {
  const s = STATUS[key];
  return el('div', { class: 'verdict ' + s.cls },
    el('div', { class: 'icon', 'aria-hidden': 'true' }, s.icon),
    el('div', {}, el('h3', {}, s.title), el('p', {}, s.text)));
}

/**
 * parts: { drop, input, banner, result, samples (container, optional), samplesCard (optional) }
 * options: { compact }
 */
export function mountVerifier(parts, options = {}) {
  const { drop, input, banner, result } = parts;
  const compact = !!options.compact;
  let expected = null; // fingerprint carried by a QR code or shared link
  let pub = null;

  const fact = (dl, k, v, mono) => {
    if (v === '' || v === null || v === undefined) return;
    dl.append(el('dt', {}, k), el('dd', {}, mono ? el('code', {}, v) : v));
  };

  async function render(r, digest, fromFile) {
    result.replaceChildren(verdictBox(r.status));
    const dl = el('dl', { class: 'facts' });
    fact(dl, 'Issuer', r.issuer);
    fact(dl, 'Document', [r.title, r.doc_type && '(' + r.doc_type + ')'].filter(Boolean).join(' '));
    if (!compact) { fact(dl, 'Issued', fmtTime(r.issued_at)); }
    fact(dl, 'Valid until', r.expires_at ? fmtDate(r.expires_at) : '');
    fact(dl, 'Fingerprint', compact ? short(digest, 16, 8) : digest, true);
    if (r.reports > 0) fact(dl, 'Community reports', r.reports + ' report(s) of this file as suspicious');
    const known = r.status !== 'unknown';
    if (known && !compact && r.status !== 'pending') {
      result.append(el('div', { class: 'row' }, el('div', {}, dl),
        el('div', {}, el('img', { class: 'qr', src: '/qr/' + digest + '.svg', alt: 'QR code that links back to this check' }),
          el('p', { class: 'note' }, 'QR code for this document. Print it on the certificate.'))));
    } else result.append(dl);
    if (!fromFile && known) result.append(el('p', { class: 'banner' }, 'You opened a link or QR code. Drop the actual file to confirm it is the same document.'));

    if (r.receipt) {
      const chk = await checkReceiptInBrowser(digest, r.receipt, pub);
      const li = (cls, mark, text) => el('li', {}, el('span', { class: cls }, mark), el('span', {}, text));
      const sigLine = chk.sigOk === true ? li('y', '✓', 'Ed25519 signature verified by your browser')
        : chk.sigOk === false ? li('n', '✕', 'Signature did not verify')
        : li('s', '!', 'Your browser cannot check Ed25519 signatures; the server checked it');
      const checks = el('ul', { class: 'checks' },
        li(chk.merkleOk ? 'y' : 'n', chk.merkleOk ? '✓' : '✕', chk.merkleOk ? 'Merkle proof recomputed and matches the signed root' : 'Merkle proof does not match the signed root'),
        sigLine, li('s', 'i', 'Batch #' + r.receipt.batch_id + ', sealed ' + fmtTime(r.receipt.timestamp)));
      const diagram = proofDiagram(chk, r.receipt);
      result.append(el('h2', { class: 'sub' }, 'Independent check in your browser'), checks,
        compact ? el('details', { class: 'proofbox' }, el('summary', {}, 'Show the proof path'), diagram) : diagram);
    }

    if (r.status === 'unknown') {
      const reason = el('select', { 'aria-label': 'Reason' },
        el('option', { value: 'fake' }, 'Looks fake'), el('option', { value: 'altered' }, 'Looks altered'),
        el('option', { value: 'scam' }, 'Part of a scam'), el('option', { value: 'other' }, 'Other'));
      const msg = el('span', { class: 'note' });
      const btn = el('button', { onclick: async () => {
        btn.disabled = true;
        try { await api('/report', { method: 'POST', body: { sha256: digest, reason: reason.value } }); msg.textContent = 'Thanks. Reported anonymously.'; }
        catch (e) { msg.textContent = e.message; btn.disabled = false; }
      } }, 'Report as suspicious');
      result.append(el('div', { class: 'card flat' }, el('strong', {}, 'Help your campus'),
        el('p', { class: 'note' }, 'Reports are anonymous and contain only the fingerprint and your reason.'), el('div', { class: 'actions' }, reason, btn, msg)));
    }
  }

  async function lookup(digest, fromFile) {
    result.replaceChildren(el('p', { class: 'note' }, 'Checking…'));
    try {
      if (!pub) pub = await api('/public-key');
      await render(await api('/verify/' + digest), digest, fromFile);
    } catch (e) {
      result.replaceChildren(el('p', { class: 'err' }, 'Could not check: ' + e.message));
    }
  }

  async function onFile(file) {
    const digest = await sha256FileHex(file);
    if (expected && digest !== expected) {
      result.replaceChildren(verdictBox('mismatch'),
        el('dl', { class: 'facts' }, el('dt', {}, 'Expected'), el('dd', {}, el('code', {}, expected)), el('dt', {}, 'This file'), el('dd', {}, el('code', {}, digest))));
      return;
    }
    banner.replaceChildren();
    await lookup(digest, true);
  }

  drop.addEventListener('click', () => input.click());
  drop.addEventListener('keydown', (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); input.click(); } });
  input.addEventListener('change', () => input.files[0] && onFile(input.files[0]));
  drop.addEventListener('dragover', (e) => { e.preventDefault(); drop.classList.add('over'); });
  drop.addEventListener('dragleave', () => drop.classList.remove('over'));
  drop.addEventListener('drop', (e) => { e.preventDefault(); drop.classList.remove('over'); if (e.dataTransfer.files[0]) onFile(e.dataTransfer.files[0]); });

  async function setupSamples() {
    if (!parts.samples) return;
    try { if (!(await fetch('/static/samples/' + SAMPLES[0][0], { method: 'HEAD' })).ok) return; } catch { return; }
    for (const [file, label, shortLabel] of SAMPLES) {
      const btn = el('button', { class: compact ? 'chip' : '', onclick: async () => {
        expected = null; banner.replaceChildren();
        const blob = await (await fetch('/static/samples/' + file)).blob();
        await onFile(new File([blob], file));
        if (!compact) result.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
      } }, compact ? shortLabel : label);
      parts.samples.append(compact ? btn : el('div', { class: 'actions sample' }, btn,
        el('a', { class: 'btn', href: '/static/samples/' + file, download: file }, 'save')));
    }
    if (parts.samplesCard) parts.samplesCard.hidden = false;
  }

  async function start() {
    setupSamples();
    try { pub = await api('/public-key'); } catch { /* looked up on first check */ }
    const h = new URLSearchParams(location.search).get('h');
    if (h && /^[0-9a-f]{64}$/.test(h)) {
      expected = h;
      banner.append(el('div', { class: 'banner' }, 'Checking the document linked from a QR code or shared link…'));
      await lookup(h, false);
    }
  }
  return { start, get publicKey() { return pub; } };
}
