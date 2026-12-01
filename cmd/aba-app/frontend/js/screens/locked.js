// The locked view: what anyone may see when the app runs without
// administrator rights. One button, which asks for an administrator's
// password (UAC on Windows) to open ABA properly.
import { h, $, fill } from '../dom.js';
import { glyph as line } from '../glyphs.js';
import { t, goT } from '../i18n.js';

export function createLocked(app) {
  const el = $('#locked');
  const title = h('h1'), text = h('p.lk-text'), facts = h('ul.lk-facts'), err = h('p.hint', { role: 'alert' });
  const open = h('button.btn.primary#openAba', { type: 'button' }, line('shield'), h('span', t('locked.open')));
  open.addEventListener('click', async () => {
    open.disabled = true; err.textContent = '';
    const msg = await app.bridge.openElevated();
    open.disabled = false; err.textContent = msg || '';
  });
  const cube = h('span.lk-cube', { 'aria-hidden': 'true' });
  el.append(h('div.lk-card', h('div.lk-mark', h('span.mark.big'), cube), title, text, open, err, facts));

  function update(l, alertId) {
    // (opened for an alert that waits for no answer: a notice, or a catch
    // ABA already dealt with; this view can't read which, so it says neither.
    // Without the status yet, it's a catch until the status says otherwise.)
    const frozen = !!(l && l.somethingFrozen), waiting = frozen || (l ? l.openAlerts > 0 : !!alertId), told = !!alertId && !waiting;
    el.dataset.state = l ? l.state : 'unknown';
    cube.hidden = !frozen;
    title.textContent = frozen ? t('state.frozen') : waiting ? t('locked.caught') : told ? t('locked.notice')
      : l && (l.state === 'stopped' || l.state === 'attention') ? t('state.' + l.state) : t('locked.protecting');
    text.textContent = waiting ? t('locked.decide') : told ? t('locked.seeIt') : l && l.isolated ? t('locked.isolated') : t('locked.onlyAdmin');
    const rows = [];
    if (l) {
      rows.push([l.baitsHealthy === l.baits, t('locked.baitsInPlace', { healthy: l.baitsHealthy, n: l.baits })]);
      for (const c of l.health.slice(0, 3)) rows.push([c.ok, goT(c.name)]);
    }
    fill(facts, rows.map(([ok, w]) => h('li', { class: ok ? '' : 'bad' }, line(ok ? 'check' : 'warn'), h('span', w))));
  }
  return { el, update };
}
