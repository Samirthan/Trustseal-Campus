import { $, el, api, renderNav, publicKeyFingerprint } from '/static/common.js';
import { mountVerifier } from '/static/verifier.js';

renderNav('/verify');

const v = mountVerifier({
  drop: $('#drop'), input: $('#file'), banner: $('#banner'), result: $('#result'),
  samples: $('#samplebtns'), samplesCard: $('#samples'),
});
v.start();

(async () => {
  try {
    const [s, p] = await Promise.all([api('/stats'), api('/public-key')]);
    const stat = (n, label) => el('div', { class: 'stat' }, el('b', {}, String(n)), el('span', {}, label));
    $('#stats').append(stat(s.sealed, 'documents sealed'), stat(s.batches, 'signed batches'), stat(s.revoked, 'revoked'),
      stat(s.reports, 'community reports'), stat(s.log.valid ? 'OK' : 'BROKEN', 'transparency log'));
    $('#foot').append(el('p', {}, 'Issuer key fingerprint: ', el('code', {}, await publicKeyFingerprint(p)),
      '. Compare it with the one your school publishes. Demo build, not independently audited.'));
  } catch { /* stats are optional */ }
})();
