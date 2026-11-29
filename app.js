/*
 * Selection Race — a two-player target race with no backend.
 *
 * Storage: everything lives in this browser's localStorage. Nothing is ever
 * written to the repository or to any server we run.
 * Sync:    when both players are online, browsers talk directly over WebRTC
 *          (PeerJS's free public broker is only used to introduce them).
 *          Every message must carry the race's secret key, which lives only in
 *          the invite link's #fragment (never sent to any web server).
 * Fallback: copy/paste sync code and backup file, both merge safely.
 */
'use strict';
(() => {
  const STORE = 'selrace:v1';
  const LIMITS = { title: 140, name: 24, targets: 1500, done: 4000, msg: 1_500_000 };
  const SUBJECTS = [
    { id: 'phy', label: 'Physics', color: '#2F8F83' },
    { id: 'chem', label: 'Chemistry', color: '#C9A227' },
    { id: 'bot', label: 'Botany', color: '#5E9E3A' },
    { id: 'zoo', label: 'Zoology', color: '#B4235A' },
    { id: 'test', label: 'Mock test', color: '#3A3833' },
    { id: 'rev', label: 'Revision', color: '#8F8778' },
    { id: 'other', label: 'Other', color: '#A39E92' },
  ];
  const SUBJ = Object.fromEntries(SUBJECTS.map(s => [s.id, s]));
  const OTHER = { a: 'b', b: 'a' };

  /* ---------------- DOM helpers (user text only via textContent) ---------------- */
  const $ = (s, r = document) => r.querySelector(s);
  function el(tag, attrs, ...kids) {
    const n = document.createElement(tag);
    if (attrs) for (const [k, v] of Object.entries(attrs)) {
      if (v == null || v === false) continue;
      if (k === 'class') n.className = v;
      else if (k === 'text') n.textContent = v;
      else if (k === 'style') Object.assign(n.style, v);
      else if (k.startsWith('on')) n.addEventListener(k.slice(2), v);
      else n.setAttribute(k, v === true ? '' : v);
    }
    for (const k of kids.flat()) if (k != null && k !== false) n.append(k instanceof Node ? k : document.createTextNode(String(k)));
    return n;
  }
  const SVGNS = 'http://www.w3.org/2000/svg';
  function svg(tag, attrs, ...kids) {
    const n = document.createElementNS(SVGNS, tag);
    for (const [k, v] of Object.entries(attrs || {})) n.setAttribute(k, v);
    kids.forEach(k => n.append(k));
    return n;
  }
  // Static icon paths (trusted constants, never user data)
  const ICONS = {
    check: ['M5 12.5l4.5 4.5L19 7.5'],
    plus: ['M12 5v14', 'M5 12h14'],
    close: ['M6 6l12 12', 'M18 6L6 18'],
    flag: ['M6 21V4', 'M6 4h10.5l-2 4 2 4H6'],
    trophy: ['M8 21h8', 'M12 17v4', 'M7 4h10v5a5 5 0 0 1-10 0z', 'M17 6h3a3 3 0 0 1-3 4', 'M7 6H4a3 3 0 0 0 3 4'],
    lock: ['M6 11h12v9H6z', 'M8.5 11V8a3.5 3.5 0 0 1 7 0v3'],
    copy: ['M9 9h11v11H9z', 'M5 15H4V4h11v1'],
    share: ['M12 3v13', 'M7 8l5-5 5 5', 'M5 13v7h14v-7'],
    link: ['M10 14a4 4 0 0 0 5.7 0l3-3a4 4 0 0 0-5.7-5.7l-1 1', 'M14 10a4 4 0 0 0-5.7 0l-3 3a4 4 0 0 0 5.7 5.7l1-1'],
  };
  const icon = name => svg('svg', { viewBox: '0 0 24 24', 'aria-hidden': 'true' }, ...ICONS[name].map(d => svg('path', { d })));

  /* ---------------- Random / crypto ---------------- */
  const ALPHA = 'abcdefghijkmnpqrstuvwxyz23456789'; // 32 chars → unbiased from bytes
  function randId(n = 10) {
    const b = crypto.getRandomValues(new Uint8Array(n));
    return Array.from(b, x => ALPHA[x % 32]).join('');
  }
  async function sha256hex(text) {
    const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
    return Array.from(new Uint8Array(buf), b => b.toString(16).padStart(2, '0')).join('');
  }
  function safeEq(a, b) {
    if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
    let r = 0;
    for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i);
    return r === 0;
  }
  function b64urlEncode(str) {
    const bytes = new TextEncoder().encode(str);
    let bin = '';
    for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }
  function b64urlDecode(s) {
    const bin = atob(s.replace(/-/g, '+').replace(/_/g, '/'));
    return new TextDecoder().decode(Uint8Array.from(bin, c => c.charCodeAt(0)));
  }

  /* ---------------- State, validation, merge ---------------- */
  const isId = v => typeof v === 'string' && /^[a-z0-9]{6,32}$/.test(v);
  const isKey = v => typeof v === 'string' && /^[a-z0-9]{16,64}$/.test(v);
  const str = (v, max) => typeof v === 'string' ? v.replace(/[\u0000-\u001f\u007f\u2028\u2029]/g, ' ').replace(/\s+/g, ' ').trim().slice(0, max) : '';
  const num = v => (typeof v === 'number' && Number.isFinite(v) && v > 0 && v < 4e12) ? Math.floor(v) : 0;
  const emptyDoc = () => ({ targets: {}, players: {}, done: { a: {}, b: {} } });

  function sanitizeDoc(d) {
    if (!d || typeof d !== 'object') return null;
    const out = emptyDoc();
    let n = 0;
    if (d.targets && typeof d.targets === 'object') {
      for (const [id, t] of Object.entries(d.targets)) {
        if (n >= LIMITS.targets) break;
        if (!isId(id) || !t || typeof t !== 'object') continue;
        const deleted = t.deleted === true;
        const title = deleted ? '' : str(t.title, LIMITS.title);
        if (!deleted && !title) continue;
        out.targets[id] = { id, title, subject: SUBJ[t.subject] ? t.subject : 'other', order: num(t.order), by: t.by === 'b' ? 'b' : 'a', u: num(t.u), deleted };
        n++;
      }
    }
    if (d.players && typeof d.players === 'object') {
      for (const s of ['a', 'b']) {
        const p = d.players[s];
        if (p && typeof p === 'object') { const name = str(p.name, LIMITS.name); if (name) out.players[s] = { name, u: num(p.u) }; }
      }
    }
    if (d.done && typeof d.done === 'object') {
      for (const s of ['a', 'b']) {
        const m = d.done[s];
        if (!m || typeof m !== 'object') continue;
        let k = 0;
        for (const [tid, e] of Object.entries(m)) {
          if (k++ >= LIMITS.done) break;
          if (!isId(tid) || !e || typeof e !== 'object') continue;
          out.done[s][tid] = { on: e.on === true, at: num(e.at), u: num(e.u) };
        }
      }
    }
    return out;
  }

  // Last-writer-wins per target / per player / per tick. Returns list of events.
  function mergeDoc(base, inc) {
    const events = [];
    let count = Object.keys(base.targets).length;
    for (const [id, t] of Object.entries(inc.targets)) {
      const cur = base.targets[id];
      if (!cur) { if (count >= LIMITS.targets) continue; count++; base.targets[id] = t; events.push({ type: 'target' }); }
      else if (t.u > cur.u) { base.targets[id] = t; events.push({ type: 'target' }); }
    }
    for (const s of ['a', 'b']) {
      const p = inc.players[s];
      if (p && (!base.players[s] || p.u > base.players[s].u)) { base.players[s] = p; events.push({ type: 'player', slot: s }); }
      for (const [tid, e] of Object.entries(inc.done[s])) {
        const cur = base.done[s][tid];
        if (!cur || e.u > cur.u) {
          base.done[s][tid] = e;
          events.push({ type: 'done', slot: s, tid, on: e.on, fresh: e.on && (!cur || !cur.on) });
        }
      }
    }
    return events;
  }

  function load() {
    try {
      const raw = localStorage.getItem(STORE);
      if (raw) {
        const p = JSON.parse(raw);
        const me = p.me && (p.me.slot === 'a' || p.me.slot === 'b') && str(p.me.name, LIMITS.name) ? { slot: p.me.slot, name: str(p.me.name, LIMITS.name) } : null;
        const room = p.room && isId(p.room.id) && isKey(p.room.key) ? { id: p.room.id, key: p.room.key } : null;
        return { me, room, doc: sanitizeDoc(p.doc) || emptyDoc(), prefs: { freeOrder: !!(p.prefs && p.prefs.freeOrder) } };
      }
    } catch (e) { /* corrupted → fresh */ }
    return { me: null, room: null, doc: emptyDoc(), prefs: { freeOrder: false } };
  }
  let S = load();
  function save() {
    try { localStorage.setItem(STORE, JSON.stringify(S)); }
    catch (e) { toast('Could not save on this device — storage is full or blocked'); }
  }
  let clock = 0;
  const stamp = () => (clock = Math.max(Date.now(), clock + 1));

  /* ---------------- Derived ---------------- */
  const list = () => Object.values(S.doc.targets).filter(t => !t.deleted).sort((x, y) => x.order - y.order || (x.id < y.id ? -1 : 1));
  const isDone = (s, id) => !!(S.doc.done[s][id] && S.doc.done[s][id].on);
  const curIndex = (s, L) => { const i = L.findIndex(t => !isDone(s, t.id)); return i < 0 ? L.length : i; };
  const doneCount = (s, L) => L.reduce((n, t) => n + (isDone(s, t.id) ? 1 : 0), 0);
  const nameOf = s => (S.doc.players[s] && S.doc.players[s].name) || (S.me && S.me.slot === s ? S.me.name : '');
  const initial = name => (name || '?').trim().charAt(0).toUpperCase() || '?';
  function todayCount(s) {
    const d = new Date(); d.setHours(0, 0, 0, 0);
    const t0 = d.getTime(), live = new Set(list().map(t => t.id));
    return Object.entries(S.doc.done[s]).filter(([id, e]) => e.on && e.at >= t0 && live.has(id)).length;
  }
  const fmtTime = ts => new Date(ts).toLocaleString(undefined, { day: 'numeric', month: 'short', hour: 'numeric', minute: '2-digit' });

  /* ---------------- Actions ---------------- */
  function commit(opts = {}) { save(); render(opts); Sync.broadcast(); }

  function addTargets(titles, subject) {
    const base = stamp();
    let added = 0;
    const room = LIMITS.targets - Object.keys(S.doc.targets).length;
    titles.slice(0, Math.max(0, room)).forEach((title, i) => {
      const id = randId(10);
      S.doc.targets[id] = { id, title, subject, order: base + i, by: S.me.slot, u: stamp(), deleted: false };
      added++;
    });
    if (added < titles.length) toast(`Limit reached — added ${added}`);
    return added;
  }
  function canTick(t, L) {
    const s = S.me.slot;
    if (isDone(s, t.id)) return false;
    return S.prefs.freeOrder || L.indexOf(t) === curIndex(s, L);
  }
  function canUndo(t, L) {
    const s = S.me.slot;
    if (!isDone(s, t.id)) return false;
    if (S.prefs.freeOrder) return true;
    const i = L.indexOf(t);
    return L.slice(i + 1).every(x => !isDone(s, x.id));
  }
  function setDone(id, on) {
    const s = S.me.slot;
    S.doc.done[s][id] = { on, at: on ? Date.now() : 0, u: stamp() };
  }

  /* ---------------- Rendering ---------------- */
  function render(opts = {}) {
    if (!S.me || !S.room) { showOnboarding(); return; }
    $('#onboard').hidden = true;
    $('#app').hidden = false;
    document.body.className = 'slot-' + S.me.slot;
    renderScore();
    renderInvite();
    renderPath(opts);
    Sync.paintStatus();
  }

  function renderScore() {
    const L = list(), total = L.length, me = S.me.slot, pa = OTHER[me];
    const mine = doneCount(me, L), theirs = doneCount(pa, L);
    const card = (slot, cls, tag) => {
      const name = nameOf(slot);
      const n = slot === me ? mine : theirs;
      const pct = total ? Math.round((n / total) * 100) : 0;
      const joined = !!name;
      const lead = joined && total && n > (slot === me ? theirs : mine);
      return el('article', { class: `score-card ${cls}` },
        el('div', { class: 'score-head' },
          el('div', { class: 'avatar' + (joined ? '' : ' ghost'), text: joined ? initial(name) : '?' }),
          el('div', { class: 'score-who' },
            el('div', { class: 'score-name', text: joined ? name : 'Waiting…' }),
            el('div', { class: 'score-tag' }, tag, lead ? el('span', { class: 'crown', text: 'Leads' }) : null))),
        el('div', { class: 'score-num' }, el('b', { text: String(n) }), el('span', { text: `/ ${total}` })),
        el('div', { class: 'bar', role: 'progressbar', 'aria-valuemin': '0', 'aria-valuemax': '100', 'aria-valuenow': String(pct), 'aria-label': `${joined ? name : 'Partner'} progress` },
          el('i', { style: { width: pct + '%' } })),
        el('div', { class: 'score-foot' }, el('span', { text: `${pct}%` }), el('span', { class: 'chip-today', text: `+${todayCount(slot)} today` })));
    };
    $('#scoreboard').replaceChildren(card(me, 'is-me', 'You'), card(pa, 'is-pa', 'Partner'));

    const line = $('#leadLine');
    line.replaceChildren();
    if (total && nameOf(pa)) {
      const diff = mine - theirs;
      if (diff === 0) line.append(el('span', { text: mine === total ? 'Both finished — what a race.' : 'Neck and neck. Next target decides it.' }));
      else {
        const leader = diff > 0 ? me : pa;
        const varName = leader === me ? '--me1' : '--pa1';
        const dot = el('span', { class: 'lead-dot' }); dot.style.background = `var(${varName})`;
        const who = leader === me ? 'You are' : `${nameOf(pa)} is`;
        line.append(dot, el('span', { text: `${who} ${Math.abs(diff)} level${Math.abs(diff) > 1 ? 's' : ''} ahead` }));
      }
    }
    $('#pathMeta').textContent = total ? `${total} level${total > 1 ? 's' : ''} · ${S.prefs.freeOrder ? 'free order' : 'clear in order'}` : 'Add targets to build the road';
  }

  function inviteLink() {
    return `${location.origin}${location.pathname}#join=${S.room.id}.${S.room.key}`;
  }
  function renderInvite() {
    const slot = $('#inviteSlot');
    slot.replaceChildren();
    if (nameOf(OTHER[S.me.slot])) return;
    if (S.me.slot === 'b') {
      slot.append(el('div', { class: 'card invite' },
        el('h3', { text: 'Connecting to your partner…' }),
        el('p', { text: 'Their road appears here as soon as both of you have the app open. If it doesn’t connect, ask them for a sync code and paste it in Settings → Manual sync.' }),
        el('div', { class: 'row' }, el('button', { class: 'btn btn-soft', type: 'button', onclick: openSettings }, el('span', { text: 'Open manual sync' })))));
      return;
    }
    slot.append(el('div', { class: 'card invite' },
      el('h3', { text: 'Invite your race partner' }),
      el('p', { text: 'Send this private link. When it opens on their phone, you’ll both race on the same road. Keep the link between you two.' }),
      el('div', { class: 'row' },
        el('button', { class: 'btn btn-me', type: 'button', onclick: copyInvite }, icon('copy'), el('span', { text: 'Copy link' })),
        navigator.share ? el('button', { class: 'btn btn-soft', type: 'button', onclick: shareInvite }, icon('share'), el('span', { text: 'Share' })) : null)));
  }
  async function copyText(text, ok) {
    try { await navigator.clipboard.writeText(text); toast(ok); }
    catch (e) { window.prompt('Copy this:', text); }
  }
  const copyInvite = () => copyText(inviteLink(), 'Invite link copied');
  function shareInvite() {
    navigator.share({ title: 'Selection Race', text: `Race me to selection — ${S.me.name}`, url: inviteLink() }).catch(() => {});
  }

  const PATTERN = [0.4, 0.85, 0.4, -0.4, -0.85, -0.4];
  let lastScrollTo = null;
  function renderPath(opts) {
    const wrap = $('#path');
    const L = list();
    wrap.replaceChildren();
    if (!L.length) {
      wrap.style.height = '';
      wrap.append(el('div', { class: 'card empty' },
        el('div', { class: 'empty-art' }, icon('flag')),
        el('h3', { text: 'Build your road' }),
        el('p', { text: 'Add chapters, mock tests or revision goals. Each one becomes a level. Whoever clears more, leads.' }),
        el('button', { class: 'btn btn-ink', type: 'button', onclick: openAdd }, icon('plus'), el('span', { text: 'Add first targets' }))));
      return;
    }
    const W = wrap.clientWidth || 360;
    const amp = Math.min(150, W / 2 - 60);
    const top = 96, gap = 128;
    const pts = L.map((_, i) => ({ x: W / 2 + PATTERN[i % 6] * amp, y: top + i * gap }));
    const finish = { x: W / 2, y: top + L.length * gap + 10 };
    const startPt = { x: pts[0].x, y: 26 };
    const all = [startPt, ...pts, finish];
    const H = finish.y + 80;
    wrap.style.height = H + 'px';

    const seg = (arr) => arr.reduce((d, p, i) => {
      if (!i) return `M${p.x},${p.y}`;
      const q = arr[i - 1], dy = (p.y - q.y) / 2;
      return `${d} C${q.x},${q.y + dy} ${p.x},${p.y - dy} ${p.x},${p.y}`;
    }, '');
    const me = S.me.slot, pa = OTHER[me];
    const myCur = curIndex(me, L), paCur = curIndex(pa, L);
    const fullD = seg(all);
    const road = svg('svg', { class: 'road', viewBox: `0 0 ${W} ${H}`, preserveAspectRatio: 'none' });
    const grad = svg('linearGradient', { id: 'meGrad', x1: '0', y1: '0', x2: '0', y2: '1' },
      svg('stop', { offset: '0', 'stop-color': getComputedStyle(document.body).getPropertyValue('--me1').trim() || '#2FB58C' }),
      svg('stop', { offset: '1', 'stop-color': getComputedStyle(document.body).getPropertyValue('--me2').trim() || '#0B6E5B' }));
    road.append(svg('defs', {}, grad));
    const sh = svg('path', { class: 'r-shadow', d: fullD, transform: 'translate(0,5)' });
    road.append(sh, svg('path', { class: 'r-base', d: fullD }));
    const progressPts = all.slice(0, Math.min(myCur, L.length) + 1 + (myCur >= L.length ? 1 : 0));
    if (myCur > 0 && progressPts.length > 1) road.append(svg('path', { class: 'r-me', d: seg(progressPts), stroke: 'url(#meGrad)' }));
    road.append(svg('path', { class: 'r-dash', d: fullD }));
    wrap.append(road);

    wrap.append(el('div', { class: 'start-pill', text: 'START', style: { left: startPt.x + 'px', top: startPt.y + 'px' } }));

    L.forEach((t, i) => {
      const p = pts[i];
      const mine = isDone(me, t.id), theirs = isDone(pa, t.id);
      const current = !mine && (S.prefs.freeOrder ? i === myCur : i === myCur);
      const locked = !mine && !current && !S.prefs.freeOrder;
      const cls = 'node' + (mine ? ' is-done' : current ? ' is-current' : '');
      const node = el('button', {
        class: cls, type: 'button', 'data-i': String(i),
        'aria-label': `Level ${i + 1}: ${t.title}${mine ? ', completed by you' : ''}${theirs ? `, completed by ${nameOf(pa) || 'partner'}` : ''}`,
        style: { left: p.x + 'px', top: p.y + 'px' },
        onclick: () => openNode(t.id),
      }, mine ? icon('check') : String(i + 1));
      if (theirs) node.append(el('span', { class: 'pa-badge', title: `${nameOf(pa) || 'Partner'} cleared this` }, icon('check')));
      wrap.append(node);

      const side = p.x > W / 2 ? 'left' : 'right';
      const space = side === 'right' ? W - (p.x + 34 + 16) : p.x - 34 - 16;
      const label = el('button', {
        class: `label ${side}${locked ? ' locked' : ''}`, type: 'button', tabindex: '-1',
        style: { top: p.y + 'px', maxWidth: Math.max(110, space) + 'px', [side === 'right' ? 'left' : 'right']: (side === 'right' ? p.x + 34 + 16 : W - p.x + 34 + 16) + 'px' },
        onclick: () => openNode(t.id),
      },
        el('div', { class: 'label-title', text: t.title }),
        el('div', { class: 'label-sub', style: { '--sd': SUBJ[t.subject].color } }, el('span', { class: 'subj-dot' }), el('span', { text: SUBJ[t.subject].label })));
      label.querySelector('.label-sub').style.setProperty('--sd', SUBJ[t.subject].color);
      wrap.append(label);
    });

    const won = myCur >= L.length;
    wrap.append(el('div', { class: 'node finish' + (won ? ' won' : ''), style: { left: finish.x + 'px', top: finish.y + 'px' }, 'aria-label': 'Finish' }, icon('trophy')));

    // Player pins
    const pinAt = (idx) => (idx >= L.length ? { x: finish.x, y: finish.y - 42 } : { x: pts[idx].x, y: pts[idx].y - 34 });
    const addPin = (slot, idx, cls, dx) => {
      const name = nameOf(slot);
      if (!name) return null;
      const p = pinAt(idx);
      const pin = el('div', { class: `pin ${cls}`, style: { left: (p.x + dx) + 'px', top: (p.y - 54) + 'px' } }, el('div', { class: 'pin-face', text: initial(name) }));
      pin.title = name;
      wrap.append(pin);
      return pin;
    };
    const same = myCur === paCur && nameOf(pa);
    addPin(pa, paCur, 'pa', same ? 22 : 0);
    const myPin = addPin(me, myCur, 'me', same ? -22 : 0);

    if (opts.scroll !== false && myPin && lastScrollTo !== myCur) {
      lastScrollTo = myCur;
      requestAnimationFrame(() => {
        const target = myCur >= L.length ? wrap.querySelector('.finish') : wrap.querySelector(`.node[data-i="${myCur}"]`);
        if (target && opts.scroll !== 'none') target.scrollIntoView({ behavior: opts.instant ? 'auto' : 'smooth', block: 'center' });
      });
    }
  }

  /* ---------------- Sheet (modal) ---------------- */
  let sheetReturn = null;
  function openSheet(build) {
    sheetReturn = document.activeElement;
    const body = $('#sheetBody');
    body.replaceChildren(...[].concat(build()).filter(Boolean));
    $('#sheet').hidden = false;
    document.body.style.overflow = 'hidden';
    const f = body.querySelector('[autofocus]') || body.querySelector('input, textarea, button');
    if (f) setTimeout(() => f.focus({ preventScroll: true }), 30);
  }
  function closeSheet() {
    $('#sheet').hidden = true;
    document.body.style.overflow = '';
    if (sheetReturn && sheetReturn.focus) sheetReturn.focus({ preventScroll: true });
  }
  const sheetHead = (title, sub) => [
    el('div', { class: 'sheet-head' },
      el('h2', { id: 'sheetTitle', text: title }),
      el('button', { class: 'close-btn', type: 'button', 'aria-label': 'Close', onclick: closeSheet }, icon('close'))),
    sub ? el('p', { class: 'sub', text: sub }) : null,
  ];
  function subjectChips(selected, onPick) {
    const wrap = el('div', { class: 'chips', role: 'group', 'aria-label': 'Subject' });
    SUBJECTS.forEach(s => {
      const dot = el('span', { class: 'subj-dot' }); dot.style.setProperty('--sd', s.color);
      const b = el('button', { class: 'chip', type: 'button', 'aria-pressed': String(s.id === selected), onclick: () => {
        wrap.querySelectorAll('.chip').forEach(c => c.setAttribute('aria-pressed', 'false'));
        b.setAttribute('aria-pressed', 'true'); onPick(s.id);
      } }, dot, s.label);
      wrap.append(b);
    });
    return wrap;
  }

  function openAdd() {
    let subject = 'phy', bulk = false;
    openSheet(() => {
      const single = el('input', { class: 'input', type: 'text', maxlength: String(LIMITS.title), placeholder: 'e.g. Rotational Motion — PYQs', autofocus: true, enterkeyhint: 'done' });
      const many = el('textarea', { class: 'textarea', placeholder: 'One target per line\nCurrent Electricity — NCERT\nChemical Bonding — 60 MCQs\nHuman Physiology — revision\nFull mock test #3' });
      const singleF = el('label', { class: 'field' }, el('span', { text: 'Target' }), single);
      const manyF = el('label', { class: 'field', hidden: true }, el('span', { text: 'Targets' }), many, el('span', { class: 'hint', text: 'Each line becomes its own level, in this order.' }));
      const segBtns = ['One', 'Many'].map((t, i) => el('button', { type: 'button', 'aria-pressed': String(i === 0), onclick: () => {
        bulk = i === 1; segBtns.forEach((b, j) => b.setAttribute('aria-pressed', String(j === i)));
        singleF.hidden = bulk; manyF.hidden = !bulk; (bulk ? many : single).focus();
      } }, t));
      const submit = () => {
        const raw = bulk ? many.value.split('\n') : [single.value];
        const titles = raw.map(x => str(x.replace(/^\s*[-*•\d.)]+\s*/, ''), LIMITS.title)).filter(Boolean);
        if (!titles.length) { toast('Write at least one target'); return; }
        const n = addTargets(titles, subject);
        closeSheet();
        commit({ scroll: 'none' });
        if (n) toast(`${n} level${n > 1 ? 's' : ''} added to the road`);
      };
      single.addEventListener('keydown', e => { if (e.key === 'Enter') { e.preventDefault(); submit(); } });
      return [
        ...sheetHead('Add targets', 'New levels are added at the end of the road for both of you.'),
        el('div', { class: 'seg' }, segBtns),
        singleF, manyF,
        el('div', { class: 'field' }, el('span', { text: 'Subject' }), subjectChips(subject, s => (subject = s))),
        el('button', { class: 'btn btn-ink btn-block', type: 'button', onclick: submit }, icon('plus'), el('span', { text: 'Add to road' })),
      ];
    });
  }

  function openNode(id) {
    const L = list();
    const t = S.doc.targets[id];
    if (!t || t.deleted) return;
    const i = L.indexOf(t), me = S.me.slot, pa = OTHER[me];
    const who = (slot, cls, label) => {
      const e = S.doc.done[slot][id], on = !!(e && e.on);
      return el('div', { class: `who ${cls}` },
        el('div', { class: 'avatar' + (nameOf(slot) ? '' : ' ghost'), text: initial(nameOf(slot)) }),
        el('div', {}, el('div', { class: 'who-name', text: label }), el('div', { class: 'who-state', text: on ? `Cleared · ${fmtTime(e.at)}` : 'Not yet' })),
        el('div', { class: 'who-check' + (on ? ' on' : '') }, icon('check')));
    };
    openSheet(() => {
      const actions = [];
      if (canTick(t, L)) {
        actions.push(el('button', { class: 'btn btn-me btn-block', type: 'button', onclick: () => complete(t.id) }, icon('check'), el('span', { text: 'Mark as cleared' })));
      } else if (isDone(me, id)) {
        if (canUndo(t, L)) actions.push(el('button', { class: 'btn btn-soft btn-block', type: 'button', onclick: () => { setDone(id, false); closeSheet(); lastScrollTo = null; commit(); toast('Undone'); } }, el('span', { text: 'Undo — not done yet' })));
      } else {
        actions.push(el('p', { class: 'note', text: `Locked. Clear level ${curIndex(me, L) + 1} first — or turn on free order in settings.` }));
      }
      return [
        el('div', { class: 'score-tag', text: `Level ${i + 1} · ${SUBJ[t.subject].label}` }),
        ...sheetHead(t.title),
        el('div', { class: 'who-list' }, who(me, 'me', 'You'), who(pa, 'pa', nameOf(pa) || 'Partner')),
        el('div', { class: 'stack' }, actions),
        el('div', { class: 'subtle-actions' },
          el('button', { class: 'btn btn-soft btn-sm', type: 'button', onclick: () => openEdit(id) }, el('span', { text: 'Edit' })),
          el('button', { class: 'btn btn-danger btn-sm', type: 'button', onclick: () => confirmSheet('Delete this level?', `“${t.title}” will be removed for both of you.`, 'Delete', () => {
            S.doc.targets[id] = { ...t, title: '', deleted: true, u: stamp() };
            commit({ scroll: 'none' }); toast('Level deleted');
          }) }, el('span', { text: 'Delete' }))),
      ];
    });
  }

  function complete(id) {
    const L0 = list(), me = S.me.slot, pa = OTHER[me];
    const before = doneCount(me, L0) - doneCount(pa, L0);
    setDone(id, true);
    closeSheet();
    commit();
    const L = list(), after = doneCount(me, L) - doneCount(pa, L);
    burst();
    if (doneCount(me, L) === L.length) toast('Road complete. Selection mode: ON.');
    else if (nameOf(pa) && before <= 0 && after > 0) toast('You took the lead!');
    else toast(`Level ${L.findIndex(t => t.id === id) + 1} cleared`);
  }

  function openEdit(id) {
    const t = S.doc.targets[id];
    if (!t) return;
    let subject = t.subject;
    openSheet(() => {
      const input = el('input', { class: 'input', type: 'text', maxlength: String(LIMITS.title), autofocus: true });
      input.value = t.title;
      const saveIt = () => {
        const title = str(input.value, LIMITS.title);
        if (!title) { toast('Title can’t be empty'); return; }
        S.doc.targets[id] = { ...t, title, subject, u: stamp() };
        closeSheet(); commit({ scroll: 'none' }); toast('Saved');
      };
      input.addEventListener('keydown', e => { if (e.key === 'Enter') { e.preventDefault(); saveIt(); } });
      return [
        ...sheetHead('Edit level'),
        el('label', { class: 'field' }, el('span', { text: 'Target' }), input),
        el('div', { class: 'field' }, el('span', { text: 'Subject' }), subjectChips(subject, s => (subject = s))),
        el('button', { class: 'btn btn-ink btn-block', type: 'button', onclick: saveIt }, el('span', { text: 'Save' })),
      ];
    });
  }

  function confirmSheet(title, text, okLabel, onOk, extra) {
    openSheet(() => [
      ...sheetHead(title, text),
      extra || null,
      el('div', { class: 'stack' },
        el('button', { class: 'btn btn-ink btn-block', type: 'button', onclick: () => { closeSheet(); onOk(); } }, el('span', { text: okLabel })),
        el('button', { class: 'btn btn-soft btn-block', type: 'button', onclick: closeSheet }, el('span', { text: 'Cancel' }))),
    ]);
  }

  /* ---------------- Settings ---------------- */
  function openSettings() {
    openSheet(() => {
      const nameIn = el('input', { class: 'input', type: 'text', maxlength: String(LIMITS.name) });
      nameIn.value = S.me.name;
      const sw = el('button', { class: 'switch', type: 'button', role: 'switch', 'aria-checked': String(S.prefs.freeOrder), 'aria-label': 'Free order', onclick: () => {
        S.prefs.freeOrder = !S.prefs.freeOrder; sw.setAttribute('aria-checked', String(S.prefs.freeOrder)); save(); render({ scroll: 'none' });
      } });
      const pasteBox = el('textarea', { class: 'textarea mono', placeholder: 'Paste your partner’s sync code here', style: { minHeight: '90px' } });
      const fileIn = el('input', { type: 'file', accept: 'application/json,.json', hidden: true, onchange: () => importFile(fileIn.files[0]) });
      return [
        ...sheetHead('Settings'),
        el('div', { class: 'set-group' },
          el('h3', { text: 'Your name' }),
          el('div', { class: 'row' }, nameIn,
            el('button', { class: 'btn btn-ink btn-sm', type: 'button', onclick: () => {
              const n = str(nameIn.value, LIMITS.name); if (!n) return;
              S.me.name = n; S.doc.players[S.me.slot] = { name: n, u: stamp() }; commit({ scroll: 'none' }); toast('Name updated');
            } }, el('span', { text: 'Save' })))),
        el('div', { class: 'set-group' },
          el('h3', { text: 'Invite link' }),
          el('p', { text: 'Private link to this race. Anyone with it can join as your partner — share it only with them.' }),
          el('div', { class: 'row' },
            el('button', { class: 'btn btn-soft btn-sm', type: 'button', onclick: copyInvite }, icon('link'), el('span', { text: 'Copy invite link' })),
            navigator.share ? el('button', { class: 'btn btn-soft btn-sm', type: 'button', onclick: shareInvite }, icon('share'), el('span', { text: 'Share' })) : null)),
        el('div', { class: 'set-group' },
          el('div', { class: 'toggle-row' },
            el('div', {}, el('h3', { text: 'Free order' }), el('p', { style: { margin: 0 }, text: 'Clear levels in any order instead of one by one.' })),
            sw)),
        el('div', { class: 'set-group' },
          el('h3', { text: 'Manual sync' }),
          el('p', { text: 'Live sync works when both of you have the app open. If it can’t connect, send your sync code over WhatsApp and paste theirs here.' }),
          el('div', { class: 'stack' },
            el('button', { class: 'btn btn-soft btn-sm', type: 'button', onclick: () => copyText(syncCode(), 'Sync code copied') }, icon('copy'), el('span', { text: 'Copy my sync code' })),
            pasteBox,
            el('button', { class: 'btn btn-ink btn-sm', type: 'button', onclick: () => { if (applySyncCode(pasteBox.value)) pasteBox.value = ''; } }, el('span', { text: 'Merge pasted code' })))),
        el('div', { class: 'set-group' },
          el('h3', { text: 'Backup' }),
          el('p', { text: 'Your data lives only on this device. Download a backup now and then.' }),
          el('div', { class: 'row' },
            el('button', { class: 'btn btn-soft btn-sm', type: 'button', onclick: exportFile }, el('span', { text: 'Download backup' })),
            el('button', { class: 'btn btn-soft btn-sm', type: 'button', onclick: () => fileIn.click() }, el('span', { text: 'Restore backup' })),
            fileIn)),
        el('div', { class: 'set-group' },
          el('h3', { text: 'Leave race' }),
          el('p', { text: 'Removes this race from this device. Your partner keeps their copy.' }),
          el('button', { class: 'btn btn-danger btn-sm', type: 'button', onclick: () => confirmSheet('Leave this race?', 'All levels and progress will be erased from this device.', 'Leave and erase', () => {
            Sync.stop(); try { localStorage.removeItem(STORE); } catch (e) {} S = load(); lastScrollTo = null; render();
          }) }, el('span', { text: 'Leave this race' }))),
        el('p', { class: 'hint', style: { textAlign: 'center', marginTop: '6px' }, text: `Race ID ${S.room.id} · you are player ${S.me.slot.toUpperCase()}` }),
      ];
    });
  }

  function syncCode() { return 'SR1.' + b64urlEncode(JSON.stringify({ r: S.room.id, d: S.doc })); }
  function applySyncCode(text) {
    try {
      const raw = String(text || '').trim();
      if (!raw.startsWith('SR1.') || raw.length > LIMITS.msg * 1.4) throw 0;
      const obj = JSON.parse(b64urlDecode(raw.slice(4)));
      if (!obj || obj.r !== S.room.id) { toast('That code is from a different race'); return false; }
      const d = sanitizeDoc(obj.d);
      if (!d) throw 0;
      const ev = mergeDoc(S.doc, d);
      save(); render({ scroll: 'none' }); Sync.broadcast();
      toast(ev.length ? 'Merged — you’re in sync' : 'Already up to date');
      return true;
    } catch (e) { toast('That doesn’t look like a valid sync code'); return false; }
  }
  function exportFile() {
    const blob = new Blob([JSON.stringify({ app: 'selection-race', v: 1, exportedAt: new Date().toISOString(), me: S.me, room: S.room, doc: S.doc, prefs: S.prefs }, null, 2)], { type: 'application/json' });
    const a = el('a', { href: URL.createObjectURL(blob), download: `selection-race-backup-${new Date().toISOString().slice(0, 10)}.json` });
    document.body.append(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 2000);
  }
  function importFile(file) {
    if (!file) return;
    if (file.size > LIMITS.msg) { toast('File is too large'); return; }
    file.text().then(txt => {
      const o = JSON.parse(txt);
      if (!o || o.app !== 'selection-race') throw 0;
      const d = sanitizeDoc(o.doc);
      if (!d) throw 0;
      if (o.room && o.room.id === S.room.id) {
        mergeDoc(S.doc, d); save(); render({ scroll: 'none' }); Sync.broadcast(); closeSheet(); toast('Backup merged');
      } else if (o.room && isId(o.room.id) && isKey(o.room.key) && o.me && (o.me.slot === 'a' || o.me.slot === 'b')) {
        confirmSheet('Restore a different race?', 'This backup is from another race. It will replace the race on this device.', 'Replace', () => {
          Sync.stop();
          S = { me: { slot: o.me.slot, name: str(o.me.name, LIMITS.name) || 'Me' }, room: { id: o.room.id, key: o.room.key }, doc: d, prefs: { freeOrder: !!(o.prefs && o.prefs.freeOrder) } };
          save(); lastScrollTo = null; render(); Sync.start(); toast('Backup restored');
        });
      } else throw 0;
    }).catch(() => toast('Could not read that backup file'));
  }

  /* ---------------- Onboarding & join links ---------------- */
  function parseJoin() {
    const m = /^#join=([a-z0-9]{6,32})\.([a-z0-9]{16,64})$/.exec(location.hash);
    return m ? { id: m[1], key: m[2] } : null;
  }
  function clearHash() { try { history.replaceState(null, '', location.pathname + location.search); } catch (e) {} }
  let pendingJoin = null;

  function showOnboarding() {
    Sync.stop();
    $('#app').hidden = true;
    document.body.className = pendingJoin ? 'slot-b' : 'slot-a';
    const root = $('#onboard');
    root.hidden = false;
    const name = el('input', { class: 'input', type: 'text', maxlength: String(LIMITS.name), placeholder: 'Your first name', autocomplete: 'given-name', enterkeyhint: 'go' });
    const go = () => {
      const n = str(name.value, LIMITS.name);
      if (!n) { name.focus(); toast('Enter your name to begin'); return; }
      if (pendingJoin) {
        S = { me: { slot: 'b', name: n }, room: pendingJoin, doc: emptyDoc(), prefs: { freeOrder: false } };
      } else {
        S = { me: { slot: 'a', name: n }, room: { id: randId(10), key: randId(24) }, doc: emptyDoc(), prefs: { freeOrder: false } };
      }
      S.doc.players[S.me.slot] = { name: n, u: stamp() };
      pendingJoin = null;
      save(); render(); Sync.start();
      toast(S.me.slot === 'b' ? 'Joined. Connecting to your partner…' : 'Race created. Now invite your partner.');
    };
    name.addEventListener('keydown', e => { if (e.key === 'Enter') go(); });
    const road = svg('svg', { class: 'ob-road', viewBox: '0 0 300 120', preserveAspectRatio: 'none' }, svg('path', { d: 'M40 78 C 70 78, 80 46, 110 46 S 160 74, 190 74 S 240 40, 270 40' }));
    root.replaceChildren(el('div', { class: 'onboard-card' },
      el('div', { class: 'ob-art', 'aria-hidden': 'true' }, road, el('span', { class: 'dot d1' }), el('span', { class: 'dot d2' }), el('span', { class: 'dot d3' }), el('span', { class: 'dot d4' })),
      el('h1', { text: pendingJoin ? 'You’ve been challenged.' : 'Race to selection, together.' }),
      el('p', { class: 'lede', text: pendingJoin
        ? 'Your partner invited you to a private race. Clear targets level by level — the road shows who’s ahead.'
        : 'Set your targets, clear them level by level, and watch who’s ahead. Just two of you, no sign-up, no server.' }),
      el('label', { class: 'field' }, el('span', { text: 'Your name' }), name),
      el('button', { class: 'btn ' + (pendingJoin ? 'btn-me' : 'btn-ink') + ' btn-block', type: 'button', onclick: go }, el('span', { text: pendingJoin ? 'Join the race' : 'Start a new race' })),
      el('p', { class: 'fine', text: 'Progress is saved on this device only.' })));
    setTimeout(() => name.focus(), 50);
  }

  function handleJoinLink() {
    const j = parseJoin();
    if (!j) return;
    clearHash();
    if (S.room && S.room.id === j.id) { if (!safeEq(S.room.key, j.key)) toast('Invite link doesn’t match this race'); return; }
    if (!S.me || !S.room) { pendingJoin = j; return; }
    if (S.me.slot === 'a' && !nameOf('b') && !list().length) {
      // Fresh, empty race → just switch over silently
      S = { me: { slot: 'b', name: S.me.name }, room: j, doc: emptyDoc(), prefs: S.prefs };
      S.doc.players.b = { name: S.me.name, u: stamp() };
      save(); return;
    }
    setTimeout(() => confirmSheet('Join the new race?', 'You opened an invite to a different race. Your current race will be downloaded as a backup, then replaced on this device.', 'Back up & join', () => {
      exportFile();
      Sync.stop();
      const name = S.me.name;
      S = { me: { slot: 'b', name }, room: j, doc: emptyDoc(), prefs: { freeOrder: false } };
      S.doc.players.b = { name, u: stamp() };
      lastScrollTo = null; save(); render(); Sync.start();
    }), 300);
  }

  /* ---------------- Live sync over WebRTC (PeerJS) ---------------- */
  const STATUS = {
    off: 'Solo', connecting: 'Connecting…', waiting: 'Partner away', live: 'Live',
    offline: 'Offline', dup: 'Open elsewhere', nolib: 'Manual sync',
  };
  const Sync = {
    peer: null, conns: new Set(), status: 'off', retryT: 0, restartT: 0, gen: 0, otherId: '',
    set(s) { this.status = s; this.paintStatus(); },
    paintStatus() {
      const pill = $('#statusPill'); if (!pill) return;
      let s = this.status;
      if (s === 'waiting' && S.me && !nameOf(OTHER[S.me.slot])) s = 'waiting';
      pill.dataset.s = s;
      pill.querySelector('.status-text').textContent = STATUS[s] || s;
      pill.title = s === 'live' ? 'Connected directly to your partner' : s === 'waiting' ? 'Changes will sync when your partner opens the app' : '';
    },
    live() { for (const c of this.conns) if (c.open && c._authed) return true; return false; },
    async start() {
      this.stop();
      if (!S.me || !S.room) return;
      if (typeof window.Peer !== 'function' || !window.crypto || !crypto.subtle) { this.set('nolib'); return; }
      const gen = ++this.gen;
      const myId = 'sr-' + (await sha256hex(`selection-race|${S.room.id}|${S.me.slot}`)).slice(0, 32);
      this.otherId = 'sr-' + (await sha256hex(`selection-race|${S.room.id}|${OTHER[S.me.slot]}`)).slice(0, 32);
      if (gen !== this.gen) return;
      this.set('connecting');
      let peer;
      try { peer = new window.Peer(myId, { debug: 0 }); } catch (e) { this.set('offline'); this.restartLater(15000); return; }
      this.peer = peer;
      peer.on('open', () => { if (this.peer !== peer) return; this.set(this.live() ? 'live' : 'waiting'); this.dial(); });
      peer.on('connection', c => { if (this.peer === peer) this.attach(c); });
      peer.on('disconnected', () => { if (this.peer === peer && !peer.destroyed) setTimeout(() => { try { if (this.peer === peer && !peer.destroyed) peer.reconnect(); } catch (e) {} }, 4000); });
      peer.on('error', err => {
        if (this.peer !== peer) return;
        const t = err && err.type;
        if (t === 'peer-unavailable') { this.scheduleDial(); }
        else if (t === 'unavailable-id') { this.set('dup'); this.restartLater(20000); }
        else if (t === 'network' || t === 'server-error' || t === 'socket-error' || t === 'socket-closed' || t === 'browser-incompatible') { if (!this.live()) this.set('offline'); this.restartLater(12000); }
        else this.scheduleDial();
      });
    },
    stop() {
      this.gen++;
      clearTimeout(this.retryT); clearTimeout(this.restartT);
      for (const c of this.conns) { try { c.close(); } catch (e) {} }
      this.conns.clear();
      if (this.peer) { try { this.peer.destroy(); } catch (e) {} }
      this.peer = null;
      this.set('off');
    },
    restartLater(ms) { clearTimeout(this.restartT); this.restartT = setTimeout(() => this.start(), ms); },
    scheduleDial() { clearTimeout(this.retryT); this.retryT = setTimeout(() => this.dial(), document.hidden ? 30000 : 8000); },
    dial() {
      const p = this.peer;
      if (!p || p.destroyed || p.disconnected || this.live()) return;
      try { this.attach(p.connect(this.otherId, { reliable: true, serialization: 'json' })); } catch (e) {}
      this.scheduleDial();
    },
    attach(c) {
      if (!c) return;
      this.conns.add(c);
      c._authed = false;
      c.on('open', () => { try { c.send({ t: 'hello', v: 1, key: S.room.key, slot: S.me.slot, doc: S.doc }); } catch (e) {} });
      c.on('data', m => this.onData(c, m));
      const drop = () => {
        this.conns.delete(c);
        if (!this.live() && this.peer) { this.set(this.peer.open ? 'waiting' : 'connecting'); this.scheduleDial(); }
      };
      c.on('close', drop);
      c.on('error', drop);
      // Unauthenticated connections are dropped quickly
      setTimeout(() => { if (!c._authed) { try { c.close(); } catch (e) {} } }, 20000);
    },
    onData(c, m) {
      if (!m || typeof m !== 'object') return;
      try { if (JSON.stringify(m).length > LIMITS.msg) { c.close(); return; } } catch (e) { c.close(); return; }
      if (m.t === 'hello') {
        if (!safeEq(m.key, S.room.key) || m.slot !== OTHER[S.me.slot]) { try { c.close(); } catch (e) {} return; }
        const wasLive = this.live();
        c._authed = true;
        // Keep a single live channel
        for (const o of this.conns) if (o !== c && o._authed) { try { o.close(); } catch (e) {} }
        this.set('live');
        if (!wasLive) toast(`${nameOf(OTHER[S.me.slot]) || 'Partner'} is online — synced`);
      }
      if (!c._authed) return;
      if (m.t === 'hello' || m.t === 'doc') {
        const d = sanitizeDoc(m.doc);
        if (!d) return;
        const ev = mergeDoc(S.doc, d);
        if (!ev.length) { if (m.t === 'hello') render({ scroll: 'none' }); return; }
        save();
        render({ scroll: 'none' });
        const pa = OTHER[S.me.slot];
        const ticks = ev.filter(e => e.type === 'done' && e.slot === pa && e.fresh && S.doc.targets[e.tid] && !S.doc.targets[e.tid].deleted);
        if (m.t === 'doc' && ticks.length) {
          const t = S.doc.targets[ticks[ticks.length - 1].tid];
          toast(`${nameOf(pa) || 'Partner'} cleared “${t.title.slice(0, 40)}”`);
        } else if (m.t === 'doc' && ev.some(e => e.type === 'target')) toast(`${nameOf(pa) || 'Partner'} updated the road`);
      }
    },
    broadcast() {
      for (const c of this.conns) if (c.open && c._authed) { try { c.send({ t: 'doc', doc: S.doc }); } catch (e) {} }
    },
  };

  /* ---------------- Toast & confetti ---------------- */
  let toastT = 0;
  function toast(msg) {
    const t = $('#toast');
    t.textContent = msg;
    t.classList.add('show');
    clearTimeout(toastT);
    toastT = setTimeout(() => t.classList.remove('show'), 2600);
  }
  function burst() {
    if (matchMedia('(prefers-reduced-motion: reduce)').matches) return;
    const cv = $('#confetti'), ctx = cv.getContext('2d');
    const dpr = Math.min(2, window.devicePixelRatio || 1);
    cv.width = innerWidth * dpr; cv.height = innerHeight * dpr; ctx.scale(dpr, dpr);
    const cs = getComputedStyle(document.body);
    const colors = [cs.getPropertyValue('--me1'), cs.getPropertyValue('--me2'), '#C9A227', cs.getPropertyValue('--ink')].map(c => c.trim() || '#2FB58C');
    const parts = Array.from({ length: 90 }, () => ({
      x: innerWidth / 2, y: innerHeight * 0.45, vx: (Math.random() - 0.5) * 13, vy: -Math.random() * 13 - 4,
      s: 5 + Math.random() * 6, r: Math.random() * 6, vr: (Math.random() - 0.5) * 0.35, c: colors[(Math.random() * colors.length) | 0], life: 1,
    }));
    let frame = 0;
    const tick = () => {
      ctx.clearRect(0, 0, innerWidth, innerHeight);
      parts.forEach(p => {
        p.vy += 0.38; p.vx *= 0.985; p.x += p.vx; p.y += p.vy; p.r += p.vr; p.life -= 0.009;
        ctx.save(); ctx.globalAlpha = Math.max(0, p.life); ctx.translate(p.x, p.y); ctx.rotate(p.r);
        ctx.fillStyle = p.c; ctx.fillRect(-p.s / 2, -p.s / 4, p.s, p.s / 2); ctx.restore();
      });
      if (++frame < 130) requestAnimationFrame(tick); else ctx.clearRect(0, 0, innerWidth, innerHeight);
    };
    tick();
  }

  /* ---------------- Boot ---------------- */
  $('#addBtn').addEventListener('click', openAdd);
  $('#settingsBtn').addEventListener('click', openSettings);
  $('#statusPill').addEventListener('click', () => {
    const s = Sync.status;
    if (s !== 'live') Sync.start();
    toast(s === 'live' ? 'Live — changes appear instantly on both phones'
      : s === 'nolib' ? 'Live sync unavailable — use the sync code in Settings'
      : 'Trying to connect… your partner needs the app open too');
  });
  $('#sheet').addEventListener('click', e => { if (e.target.hasAttribute('data-close')) closeSheet(); });
  document.addEventListener('keydown', e => { if (e.key === 'Escape' && !$('#sheet').hidden) closeSheet(); });
  window.addEventListener('scroll', () => $('.topbar').classList.toggle('scrolled', scrollY > 4), { passive: true });
  let rT = 0, lastW = innerWidth;
  window.addEventListener('resize', () => { clearTimeout(rT); rT = setTimeout(() => { if (innerWidth !== lastW && S.me) { lastW = innerWidth; renderPath({ scroll: 'none' }); } }, 150); });
  document.addEventListener('visibilitychange', () => { if (!document.hidden && S.me && S.room && !Sync.live()) Sync.start(); });
  window.addEventListener('hashchange', () => { if (parseJoin()) { handleJoinLink(); render(); if (S.me && S.room) Sync.start(); } });
  // Another tab changed storage → reload state
  window.addEventListener('storage', e => { if (e.key === STORE) { S = load(); render({ scroll: 'none' }); } });

  handleJoinLink();
  render({ instant: true });
  if (S.me && S.room) Sync.start();
})();
