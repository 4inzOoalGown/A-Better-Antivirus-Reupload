// Baits: every bait on the web, seen from above; pick one to see how it's
// doing, what touched it, and (for the ones with text) what's inside.
import { h, $, fill, ago, day, dayKind, bytes, baseName, cap } from '../dom.js';
import { tile, line, baitColor, COLORS } from '../icons.js';
import { enter, button, dialog, toast, confirmDialog, words } from '../ui.js';
import { MAX_BAITS } from '../gfx.js';
import { t, tx, goT, goN } from '../i18n.js';

// "today", "yesterday", "on Nov 19": when, inside a sentence
const when = v => t('bait.when', { kind: dayKind(v), date: day(v) });
const KIND = { decoy: 'eye', file: 'hook', canary: 'bell' };

export function createBaits(app) {
  const el = $('#baits');
  const sub = h('p'), detail = h('div.panel.b-detail'), health = h('div.panel.b-health'), others = h('div.b-others');
  const addBtn = button(t('screen.catalog'), { icon: 'plus', cls: 'sm ice', onClick: async () => app.go('catalog') });
  el.append(enter(h('div.hd', h('h1', t('nav.baits')), sub, h('div.hd-btns', addBtn)), 'left', .1), enter(detail, 'right', .3), enter(health, 'up', .42), others);

  let B = null, last = '', sel = '';
  function update(b) {
    if (!b) return;
    const k = JSON.stringify(b); if (k === last) return; last = k; B = b;
    if (!b.items.some(i => i.id === sel)) { const touched = b.items.find(i => i.touchedBy.length); sel = (touched || b.items[0] || {}).id || ''; }
    draw();
  }
  function select(id) { if (!B || !B.items.some(i => i.id === id)) { sel = id; return; } sel = id; draw(); }

  async function inside(it) {
    const r = await app.bridge.act('bait-show', it.id);
    if (!r.ok) { toast(words(r, '', t('bait.cantShow')), 'bad'); return; }
    const fs = (r.details && Array.isArray(r.details.files)) ? r.details.files : [];
    dialog(t('bait.inside', { label: goT(it.label) }), [
      h('p.dlg-note', t('bait.insideNote')),
      fs.length ? fs.map(f => h('div.bf', h('div.bf-h', h('b.mono.sel', baseName(f.path) || f.path), h('span', bytes(f.size))), f.binary ? h('p.bf-bin', t('bait.notText')) : h('pre.well.sel', { tabindex: '0' }, f.text || ''))) : h('p', words(r, '', t('bait.nothing'))),
    ], { wide: true });
  }

  function draw() {
    const b = B; app.selectBait(sel);
    fill(sub, b.total === 0 ? t('bait.none') : [...tx('bait.planted', { n: h('b', String(b.total)) }), ' ', b.healthy === b.total ? t('bait.allHealthy') : t('bait.needLook', { n: b.total - b.healthy })]);

    const it = b.items.find(i => i.id === sel);
    detail.hidden = !it;
    if (it) {
      const tb = it.touchedBy, lastT = tb[0];
      const st = it.health === 'ok' ? [t('bait.armed'), 'ok'] : it.health === 'missing' ? [t('bait.missing'), 'bad'] : [t('state.attention'), 'warn'];
      const kind = KIND[it.kind] ? it.kind : 'file', kic = KIND[kind];
      // The heartbeat line has no data yet (absent: heartbeatTrace): the state and when it was checked.
      fill(detail,
        h('div.bd-top', tile(it.icon, baitColor(it.icon), 't-xl', { live: true }), h('div', h('strong', goT(it.label)), h('span', it.description ? goT(it.description) : it.name))),
        h('div.bd-health', { data: { s: st[1] } }, h('span.bd-dot'), h('div', h('b', st[0]), h('span', it.healthNote ? goN(it.healthNote) : it.lastCheck ? t('bait.checked', { ago: ago(it.lastCheck) }) : t('bait.notChecked')))),
        h('div.bd-facts',
          h('div', tile('snow', COLORS.ice, 't-sm'), h('p', h('b', t('bait.touched', { n: tb.length })),
            lastT ? tx(tb.length > 1 ? 'bait.lastBy' : 'bait.by', { who: h('button.lnk', { type: 'button', on: { click: () => app.openAlert(lastT.alertId) } }, lastT.program || t('bait.aProgram')), when: when(lastT.time) }) : t('bait.untouched'))),
          h('div', tile(kic, COLORS.ice, 't-sm'), h('p', h('b', it.custom ? t('bait.own') : t('bait.kind.' + kind)), it.custom ? t('bait.ownSub') : t('bait.kindSub.' + kind))),
          h('div', tile('doc', COLORS.ice, 't-sm'), h('p', h('b', t('bait.files', { n: it.files.length })), it.createdAt ? t('bait.plantedWhen', { when: when(it.createdAt) }) : ''))),
        h('div.bd-btns', { class: it.hasText ? 'three' : '' }, it.hasText ? button(t('bait.seeInside'), { cls: 'sm', onClick: () => inside(it) }) : null,
          replantBtn(it), removeBtn(it)));
    }

    // baits beyond what the web has room for
    const extra = b.items.slice(MAX_BAITS);
    others.hidden = !extra.length;
    fill(others, extra.map(x => h('button.chip', { type: 'button', class: x.id === sel ? 'on' : '', on: { click: () => select(x.id) } }, goT(x.label))));

    const all = b.healthy === b.total;
    fill(health,
      h('div.bh-ring', { data: { s: all ? 'ok' : 'warn' } }, ring(b.total ? b.healthy / b.total : 0), h('b', String(b.total))),
      h('div.bh-txt', h('strong', b.total === 0 ? t('bait.nothingPlanted') : all ? t('bait.allInPlace', { n: b.total }) : t('bait.someInPlace', { healthy: b.healthy, n: b.total })),
        h('span', !b.serviceRunning ? t('bait.noService') : b.lastCheck ? t(all ? 'bait.checkPassed' : 'bait.checkRan', { ago: ago(b.lastCheck) }) : t('bait.notChecked'))),
      h('div.bh-checks', b.checks.slice(0, 4).map(c => h('span', { class: c.ok ? '' : 'bad', title: c.detail || null }, line(c.ok ? 'check' : 'warn'), goT(c.name)))),
      h('div.bh-btns', button(t('bait.refresh'), { cls: 'sm', onClick: () => app.reload('baits') }),
        b.total ? button(t('bait.newNames'), { icon: 'tag', cls: 'sm ghost', title: t('bait.newNamesTitle'), onClick: rename }) : null));
  }
  async function remove(it) {
    await confirmDialog(t('bait.removeQ', { label: goT(it.label) }), it.custom ? [t('bait.removeOwn1'), t('bait.removeOwn2')] : [t('bait.remove1'), t('bait.remove2')],
      { yes: t('bait.removeIt'), icon: it.icon, color: baitColor(it.icon), doIt: async () => { const r = await app.bridge.act('bait-remove', it.id); if (r.ok) { toast(words(r, t('bait.removed', { label: goT(it.label) }), ''), 'ok'); sel = ''; await app.reload('baits'); } return r; } });
  }
  const removeBtn = it => button(t('bait.remove'), { icon: 'trash', cls: 'sm ghost', title: t('bait.removeTitle'), onClick: () => remove(it) });
  // "Replant": the same bait again, with fresh fake content (Act bait-replant).
  // Only one whose files are all ABA's, as ABA left them (it.replantWhy says why not).
  function replantBtn(it) {
    const b = button(t('bait.replant'), { icon: 'refresh', cls: 'sm', title: it.replant ? t('bait.replantTitle') : it.replantWhy ? goT(it.replantWhy) : t('bait.cantReplant'), onClick: () => { replant(it); } }); // (the question shows it working)
    if (!it.replant) b.disabled = true;
    return b;
  }
  async function replant(it) {
    await confirmDialog(t('bait.replantQ', { label: goT(it.label) }), [t('bait.replant1'), lastTouched(it) ? t('bait.replant2caught') : t('bait.replant2')],
    { yes: t('bait.replantIt'), icon: it.icon, color: baitColor(it.icon), doIt: async () => { const r = await app.bridge.act('bait-replant', it.id); if (r.ok) { toast(words({ ...r, message: r.message ? cap(r.message) + '.' : '' }, t('bait.replanted', { label: goT(it.label) }), ''), 'ok'); await app.reload('baits'); } return r; } });
  }
  const lastTouched = it => it.touchedBy.some(t => t.outcome !== 'noted' && t.outcome !== 'trusted');
  async function rename() {
    await confirmDialog(t('bait.renameQ'), [t('bait.rename1'), t('bait.rename2')],
      { yes: t('bait.renameIt'), icon: 'tag', color: COLORS.teal, doIt: async () => { const r = await app.bridge.act('bait-rename'); if (r.ok) { toast(words(r, t('bait.renamed'), ''), 'ok'); await app.reload('baits'); } return r; } });
  }
  function ring(frac) {
    const NS = 'http://www.w3.org/2000/svg'; const svg = document.createElementNS(NS, 'svg'); svg.setAttribute('viewBox', '0 0 80 80');
    for (const [cls, len] of [['r0', null], ['r1', frac]]) { const c = document.createElementNS(NS, 'circle'); c.setAttribute('cx', 40); c.setAttribute('cy', 40); c.setAttribute('r', 32); c.setAttribute('class', cls); if (len !== null) { c.setAttribute('pathLength', 100); c.setAttribute('stroke-dasharray', `${Math.round(len * 100)} 100`); } svg.append(c); }
    return svg;
  }

  return { el, update, select, get selected() { return sel; } };
}
