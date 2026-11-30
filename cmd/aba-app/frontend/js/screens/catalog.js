// Add a bait: every bait ABA knows, as a shop window by kind (`aba bait
// catalog`), each with what it is, why it's opt-in, and whether it fits this
// PC. "Add" plants it (`aba bait add`), "Remove" takes it away; "Your own
// file" makes any file a bait (`aba bait add --file`).
import { h, $, fill } from '../dom.js';
import { tile, line, baitColor, COLORS } from '../icons.js';
import { enter, button, toast, confirmDialog, field, words } from '../ui.js';
import { ex, unix } from '../os.js';
import { t, tx, has, goT, goN, num } from '../i18n.js';

const CAT_ICON = { Files: ['doc', COLORS.teal], Browsers: ['chrome', COLORS.amber], Wallets: ['wallet', COLORS.green], Apps: ['discord', COLORS.ice], Credentials: ['key', COLORS.ink], Custom: ['folder', COLORS.teal] };
const KIND = { decoy: 'eye', file: 'hook', canary: 'bird' };
const catName = n => has('cat.' + n) ? t('cat.' + n) : goT(n);

// The page's own check of a path for "Your own file" (ABA checks it again).
export function filePathProblem(v) {
  if (!v) return t('path.typeFile');
  if (unix()) return unixFileProblem(v);
  if (v.length > 260) return t('path.tooLong');
  if (/^\\\\/.test(v)) return t('path.notNetwork');
  if (!/^[A-Za-z]:\\./.test(v)) return t('path.withDrive');
  if (/[\u0000-\u001f*?"<>|]/.test(v.slice(2))) return t('path.noWild');
  if (/(^|\\)\.\.(\\|$)/.test(v)) return t('path.noDots');
  if (/\\$/.test(v)) return t('path.endName');
  if (/^[A-Za-z]:\\(windows|program files|program files \(x86\)|programdata)(\\|$)/i.test(v)) return t('path.notSystem');
  return '';
}

function unixFileProblem(v) {
  if (v.length > 1024) return t('path.tooLong');
  if (!v.startsWith('/')) return t('path.withSlash', { example: ex.baitFile() });
  if (/[\u0000-\u001f*?\\]/.test(v)) return t('path.noWildUnix');
  if (/(^|\/)\.\.?(\/|$)/.test(v) || v.includes('//')) return t('path.noDotsUnix');
  if (v.endsWith('/')) return t('path.endName');
  if (/^\/(bin|boot|dev|etc|lib\w*|proc|run|sbin|sys|usr|var|opt|snap|srv|root|tmp|system|library|applications|private|volumes)(\/|$)/i.test(v)) return t('path.notSystemUnix');
  return '';
}

export function createCatalog(app) {
  const el = $('#catalog');
  const sub = h('p'), cats = h('div.cat-tabs', { role: 'tablist', 'aria-label': t('cat.label') }), grid = h('div.cat-grid', { role: 'list' });
  const back = h('button.back.lnk', { type: 'button', on: { click: () => app.go('baits') } }, line('back'), t('cat.back'));
  el.append(enter(h('div.hd.cat-hd', back, h('h1', t('screen.catalog')), sub), 'left', .1), enter(cats, 'left', .2), enter(grid, 'up', .28));

  let C = null, last = '', cat = 'All', lastPlanted = '';
  const own = field(t('cat.theFile'), { placeholder: ex.baitFile(), mono: true, max: unix() ? 1024 : 260, check: filePathProblem, onEnter: () => addOwn() });
  function update(c) {
    if (!c) return;
    const key = JSON.stringify(c); if (key === last) return; last = key; C = c; draw();
  }
  function draw() {
    const c = C;
    const planted = c.items.filter(i => i.planted).length, fits = c.items.filter(i => !i.planted && i.available).length;
    fill(sub, ...tx('cat.planted', { n: h('b', num(planted)), total: num(c.items.length) }), ' ', fits ? t('cat.fit', { n: fits }) : t('cat.allFit'));
    const names = ['All', ...c.categories, 'Custom'];
    fill(cats, names.map(n => {
      const [ic, col] = n === 'All' ? ['hook', COLORS.green] : CAT_ICON[n] || ['doc', COLORS.teal];
      const count = n === 'All' ? c.items.length : n === 'Custom' ? null : c.items.filter(i => i.category === n).length;
      return h('button', { type: 'button', role: 'tab', 'aria-selected': n === cat ? 'true' : 'false', class: n === cat ? 'on' : '', tabindex: n === cat ? '0' : '-1', data: { cat: n }, on: { click: () => { cat = n; draw(); app.replay('catalog', '.cat-grid'); }, keydown: tabKeys } },
        tile(ic, col, 't-sm'), h('span', n === 'Custom' ? t('cat.ownFile') : n === 'All' ? t('cat.All') : catName(n)), count !== null ? h('em', String(count)) : null);
    }));
    if (cat === 'Custom') { fill(grid, ownCard()); return; }
    const items = c.items.filter(i => cat === 'All' || i.category === cat);
    // what can be added first (recommended first), then what's planted, then what doesn't fit here
    // (the one just planted stays where it was looked at: first, with its link to the web)
    const rank = i => i.id === lastPlanted ? -1 : i.planted ? 2 : i.available ? (i.recommended ? 0 : 1) : 3;
    fill(grid, items.slice().sort((a, b) => rank(a) - rank(b)).map((it, n) => card(it, n)), cat === 'All' ? ownCard() : null);
  }
  function tabKeys(e) {
    const d = { ArrowLeft: -1, ArrowRight: 1 }[e.key]; if (!d) return; e.preventDefault();
    const bs = [...cats.children]; const i = bs.indexOf(e.currentTarget); const n = bs[(i + d + bs.length) % bs.length]; n.focus(); n.click();
  }
  function card(it, n) {
    const kind = KIND[it.kind] ? it.kind : 'file', kic = KIND[kind];
    const state = it.planted ? h('span.cc-st.on', h('i'), it.health === 'missing' ? t('cat.plantedMissing') : it.health === 'error' ? t('cat.plantedLook') : t('cat.onWeb'))
      : !it.available ? h('span.cc-st.no', t('cat.noFit')) : it.recommended ? h('span.cc-st.rec', line('star'), t('btn.recommended')) : null;
    const btn = it.planted ? button(t('bait.remove'), { icon: 'trash', cls: 'sm ghost', onClick: () => remove(it) })
      : it.available ? button(t('cat.add'), { icon: 'plus', cls: 'sm primary', onClick: b => add(it, b) }) : null;
    return h('div.cc', { role: 'listitem', class: (it.planted ? 'planted ' : '') + (!it.available && !it.planted ? 'na ' : '') + (it.id === lastPlanted ? 'born' : ''), data: { bait: it.id, health: it.health || '' }, vars: { '--k': Math.min(n, 12) } },
      h('div.cc-top', tile(it.icon, baitColor(it.icon), 't-xl', { live: it.planted || it.id === lastPlanted }), state),
      h('b.cc-l', goT(it.label)), h('p.cc-d', it.description ? goT(it.description) : it.name),
      h('p.cc-k', line(kic), t('bait.kind.' + kind), h('span', ' · ', it.name)),
      it.caveat ? h('p.cc-n.warn', line('warn'), goN(it.caveat)) : null,
      it.synced ? h('p.cc-n.ice', line('cloud'), goN(it.synced)) : null,
      !it.available && !it.planted && it.reason ? h('p.cc-n.dim', line('ask'), t('cat.notHere'), ' ', goN(it.reason)) : null,
      h('div.cc-f', it.planted && it.id === lastPlanted ? h('button.lnk', { type: 'button', on: { click: () => app.go('baits', { bait: it.id }) } }, t('cat.seeOnWeb'), line('chev')) : null, btn));
  }
  function ownCard() {
    return h('div.cc.own', { role: 'listitem' },
      h('div.cc-top', tile('folder', COLORS.teal, 't-xl', { live: true }), h('span.cc-st', t('cat.own'))),
      h('b.cc-l', t('cat.ownFile')), h('p.cc-d', t('cat.ownText')),
      own.el, h('div.cc-f', button(t('cat.makeBait'), { icon: 'plus', cls: 'sm primary', onClick: addOwn })));
  }

  async function add(it) {
    const r = await app.bridge.act('bait-add', it.id);
    if (!r.ok) { toast(words(r, '', t('cat.cantPlant', { label: goT(it.label) })), 'bad'); return; }
    lastPlanted = it.id; grid.scrollTop = 0;
    toast(words(r, t('cat.plantedToast', { label: goT(it.label) }), ''), 'ok');
    await app.reload('catalog', true); await app.reload('baits', true); await app.refresh();
  }
  async function addOwn() {
    if (!own.ok()) return;
    const r = await app.bridge.act('bait-add-file', '', own.value);
    if (!r.ok) { own.error(words(r, '', t('cat.cantMake'))); return; }
    own.clear(); toast(words(r, t('cat.isBait'), ''), 'ok');
    await app.reload('baits', true); await app.refresh(); app.go('baits');
  }
  async function remove(it) {
    await confirmDialog(t('bait.removeQ', { label: goT(it.label) }), [t('cat.remove1')],
      { yes: t('bait.removeIt'), icon: it.icon, color: baitColor(it.icon), doIt: async () => { const r = await app.bridge.act('bait-remove', it.id); if (r.ok) { toast(words(r, t('bait.removed', { label: goT(it.label) }), ''), 'ok'); await app.reload('catalog', true); await app.reload('baits', true); await app.refresh(); } return r; } });
  }

  return { el, update, show: c => { cat = c || 'All'; if (C) draw(); }, get planted() { return lastPlanted; } };
}
