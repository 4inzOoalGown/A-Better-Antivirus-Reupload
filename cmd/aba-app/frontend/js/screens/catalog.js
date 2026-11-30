// Add a bait: every bait ABA knows, as a shop window by kind (`aba bait
// catalog`), each with what it is, why it's opt-in, and whether it fits this
// PC. "Add" plants it (`aba bait add`), "Remove" takes it away; "Your own
// file" makes any file a bait (`aba bait add --file`).
import { h, $, fill } from '../dom.js';
import { tile, line, baitColor, COLORS } from '../icons.js';
import { enter, button, toast, confirmDialog, field } from '../ui.js';
import { PC, ex, unix } from '../os.js';

const CAT_ICON = { Files: ['doc', COLORS.teal], Browsers: ['chrome', COLORS.amber], Wallets: ['wallet', COLORS.green], Apps: ['discord', COLORS.ice], Credentials: ['key', COLORS.ink], Custom: ['folder', COLORS.teal] };
const KIND = { decoy: ['eye', 'Looks real'], file: ['hook', 'Only thieves open it'], canary: ['bird', 'Tells on whoever uses it'] };

// The page's own check of a path for "Your own file" (ABA checks it again).
export function filePathProblem(v) {
  if (!v) return 'Type the file’s full path.';
  if (unix()) return unixFileProblem(v);
  if (v.length > 260) return 'That path is too long.';
  if (/^\\\\/.test(v)) return PC('A file on this PC, not on the network.');
  if (!/^[A-Za-z]:\\./.test(v)) return 'A full path, starting with the drive: C:\\…';
  if (/[\u0000-\u001f*?"<>|]/.test(v.slice(2))) return 'No wildcards, quotes or < > | in it.';
  if (/(^|\\)\.\.(\\|$)/.test(v)) return 'No “..” in it.';
  if (/\\$/.test(v)) return 'End it with the file’s name.';
  if (/^[A-Za-z]:\\(windows|program files|program files \(x86\)|programdata)(\\|$)/i.test(v)) return 'Not in Windows’ or programs’ own folders: somewhere of yours.';
  return '';
}

function unixFileProblem(v) {
  if (v.length > 1024) return 'That path is too long.';
  if (!v.startsWith('/')) return 'A full path, starting with /: ' + ex.baitFile();
  if (/[\u0000-\u001f*?\\]/.test(v)) return 'No wildcards or \\ in it.';
  if (/(^|\/)\.\.?(\/|$)/.test(v) || v.includes('//')) return 'No “..” or “//” in it.';
  if (v.endsWith('/')) return 'End it with the file’s name.';
  if (/^\/(bin|boot|dev|etc|lib\w*|proc|run|sbin|sys|usr|var|opt|snap|srv|root|tmp|system|library|applications|private|volumes)(\/|$)/i.test(v)) return 'Not in the system’s or programs’ own folders: somewhere in your home folder.';
  return '';
}

export function createCatalog(app) {
  const el = $('#catalog');
  const sub = h('p'), cats = h('div.cat-tabs', { role: 'tablist', 'aria-label': 'Kinds of bait' }), grid = h('div.cat-grid', { role: 'list' });
  const back = h('button.back.lnk', { type: 'button', on: { click: () => app.go('baits') } }, line('back'), 'Back to the web');
  el.append(enter(h('div.hd.cat-hd', back, h('h1', 'Add a bait'), sub), 'left', .1), enter(cats, 'left', .2), enter(grid, 'up', .28));

  let C = null, last = '', cat = 'All', lastPlanted = '';
  const own = field('The file', { placeholder: ex.baitFile(), mono: true, max: unix() ? 1024 : 260, check: filePathProblem, onEnter: () => addOwn() });
  function update(c) {
    if (!c) return;
    const key = JSON.stringify(c); if (key === last) return; last = key; C = c; draw();
  }
  function draw() {
    const c = C;
    const planted = c.items.filter(i => i.planted).length, fits = c.items.filter(i => !i.planted && i.available).length;
    fill(sub, h('b', String(planted)), ' of ', String(c.items.length), ' planted. ', fits ? PC(`${fits} more fit this PC.`) : PC('Every one that fits this PC is planted.'));
    const names = ['All', ...c.categories, 'Custom'];
    fill(cats, names.map(n => {
      const [ic, col] = n === 'All' ? ['hook', COLORS.green] : CAT_ICON[n] || ['doc', COLORS.teal];
      const count = n === 'All' ? c.items.length : n === 'Custom' ? null : c.items.filter(i => i.category === n).length;
      return h('button', { type: 'button', role: 'tab', 'aria-selected': n === cat ? 'true' : 'false', class: n === cat ? 'on' : '', tabindex: n === cat ? '0' : '-1', data: { cat: n }, on: { click: () => { cat = n; draw(); app.replay('catalog', '.cat-grid'); }, keydown: tabKeys } },
        tile(ic, col, 't-sm'), h('span', n === 'Custom' ? 'Your own file' : n), count !== null ? h('em', String(count)) : null);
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
    const [kic, kt] = KIND[it.kind] || KIND.file;
    const state = it.planted ? h('span.cc-st.on', h('i'), it.health === 'missing' ? 'Planted, missing' : it.health === 'error' ? 'Planted, needs a look' : 'On the web')
      : !it.available ? h('span.cc-st.no', 'Doesn’t fit here') : it.recommended ? h('span.cc-st.rec', line('star'), 'Recommended') : null;
    const btn = it.planted ? button('Remove', { icon: 'trash', cls: 'sm ghost', onClick: () => remove(it) })
      : it.available ? button('Add', { icon: 'plus', cls: 'sm primary', onClick: b => add(it, b) }) : null;
    return h('div.cc', { role: 'listitem', class: (it.planted ? 'planted ' : '') + (!it.available && !it.planted ? 'na ' : '') + (it.id === lastPlanted ? 'born' : ''), data: { bait: it.id, health: it.health || '' }, vars: { '--k': Math.min(n, 12) } },
      h('div.cc-top', tile(it.icon, baitColor(it.icon), 't-xl', { live: it.planted || it.id === lastPlanted }), state),
      h('b.cc-l', it.label), h('p.cc-d', it.description || it.name),
      h('p.cc-k', line(kic), kt, h('span', ' · ', it.name)),
      it.caveat ? h('p.cc-n.warn', line('warn'), it.caveat) : null,
      it.synced ? h('p.cc-n.ice', line('cloud'), it.synced) : null,
      !it.available && !it.planted && it.reason ? h('p.cc-n.dim', line('ask'), 'Not here: ', it.reason) : null,
      h('div.cc-f', it.planted && it.id === lastPlanted ? h('button.lnk', { type: 'button', on: { click: () => app.go('baits', { bait: it.id }) } }, 'See it on the web', line('chev')) : null, btn));
  }
  function ownCard() {
    return h('div.cc.own', { role: 'listitem' },
      h('div.cc-top', tile('folder', COLORS.teal, 't-xl', { live: true }), h('span.cc-st', 'Your own')),
      h('b.cc-l', 'Your own file'), h('p.cc-d', 'Make any file a bait: a name a thief would go for. If it isn’t there, ABA makes it, with fake passwords inside.'),
      own.el, h('div.cc-f', button('Make it a bait', { icon: 'plus', cls: 'sm primary', onClick: addOwn })));
  }

  async function add(it) {
    const r = await app.bridge.act('bait-add', it.id);
    if (!r.ok) { toast(r.message || `Couldn't plant ${it.label}.`, 'bad'); return; }
    lastPlanted = it.id; grid.scrollTop = 0;
    toast(r.message || `Planted ${it.label}. It’s on the web now.`, 'ok');
    await app.reload('catalog', true); await app.reload('baits', true); await app.refresh();
  }
  async function addOwn() {
    if (!own.ok()) return;
    const r = await app.bridge.act('bait-add-file', '', own.value);
    if (!r.ok) { own.error(r.message || "ABA couldn't make it a bait."); return; }
    own.clear(); toast(r.message || 'It’s a bait now.', 'ok');
    await app.reload('baits', true); await app.refresh(); app.go('baits');
  }
  async function remove(it) {
    await confirmDialog(`Remove ${it.label}?`, ['ABA takes the fake files of this bait away. You can plant it again any time.'],
      { yes: 'Remove it', icon: it.icon, color: baitColor(it.icon), doIt: async () => { const r = await app.bridge.act('bait-remove', it.id); if (r.ok) { toast(r.message || `Removed ${it.label}.`, 'ok'); await app.reload('catalog', true); await app.reload('baits', true); await app.refresh(); } return r; } });
  }

  return { el, update, show: c => { cat = c || 'All'; if (C) draw(); }, get planted() { return lastPlanted; } };
}
