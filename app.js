/*
 * Selection Race — a two-player target race with no backend.
 *
 * Storage:  everything lives in this browser's localStorage (persistent storage
 *           is requested so the browser doesn't evict it). Nothing is written
 *           to the repository or to any server we run.
 * Offline:  sw.js caches the app shell; the app opens and works without internet.
 * Sync:     when both players are online, the browsers talk directly over
 *           WebRTC (DTLS-encrypted). PeerJS's public broker only introduces
 *           them, and only ever sees a hash. Each side proves it knows the
 *           race key with an HMAC challenge — the key itself never travels.
 * Fallback: copy/paste sync code and backup file, both merge safely.
 */
'use strict';
(() => {
  const STORE = 'selrace:v1';
  const LIMITS = { title: 140, name: 24, targets: 1500, done: 4000, msg: 2_000_000, photo: 60_000 };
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
  const ROAD_TOP = 110, ROAD_GAP = 164, WINDOW_PAD = 1000;

  /* ---------------- DOM helpers (user text only via textContent) ---------------- */
  const $ = (s, r = document) => r.querySelector(s);
  function el(tag, attrs, ...kids) {
    const n = document.createElement(tag);
    if (attrs) for (const [k, v] of Object.entries(attrs)) {
      if (v == null || v === false) continue;
      if (k === 'class') n.className = v;
      else if (k === 'text') n.textContent = v;
      else if (k === 'style') { for (const [sk, sv] of Object.entries(v)) sk.startsWith('--') ? n.style.setProperty(sk, sv) : (n.style[sk] = sv); }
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
    copy: ['M9 9h11v11H9z', 'M5 15H4V4h11v1'],
    share: ['M12 3v13', 'M7 8l5-5 5 5', 'M5 13v7h14v-7'],
    link: ['M10 14a4 4 0 0 0 5.7 0l3-3a4 4 0 0 0-5.7-5.7l-1 1', 'M14 10a4 4 0 0 0-5.7 0l-3 3a4 4 0 0 0 5.7 5.7l1-1'],
    camera: ['M4 8h3l2-3h6l2 3h3v11H4z', 'M12 16.5a3.5 3.5 0 1 0 0-7 3.5 3.5 0 0 0 0 7z'],
    sun: ['M12 16a4 4 0 1 0 0-8 4 4 0 0 0 0 8z', 'M12 2v2', 'M12 20v2', 'M4.9 4.9l1.4 1.4', 'M17.7 17.7l1.4 1.4', 'M2 12h2', 'M20 12h2', 'M4.9 19.1l1.4-1.4', 'M17.7 6.3l1.4-1.4'],
    moon: ['M20 14.5A8 8 0 1 1 9.5 4a6.5 6.5 0 0 0 10.5 10.5z'],
    up: ['M12 19V5', 'M5 12l7-7 7 7'],
    download: ['M12 4v12', 'M7 11l5 5 5-5', 'M5 20h14'],
  };
  const icon = name => svg('svg', { viewBox: '0 0 24 24', 'aria-hidden': 'true' }, ...ICONS[name].map(d => svg('path', { d })));

  /* ---------------- Random / crypto ---------------- */
  const ALPHA = 'abcdefghijkmnpqrstuvwxyz23456789'; // 32 chars → unbiased from bytes
  function randId(n = 10) {
    const b = crypto.getRandomValues(new Uint8Array(n));
    return Array.from(b, x => ALPHA[x % 32]).join('');
  }
  const hex = buf => Array.from(new Uint8Array(buf), b => b.toString(16).padStart(2, '0')).join('');
  async function sha256hex(text) { return hex(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text))); }
  async function hmacHex(key, msg) {
    const k = await crypto.subtle.importKey('raw', new TextEncoder().encode(key), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
    return hex(await crypto.subtle.sign('HMAC', k, new TextEncoder().encode(msg)));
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
  const isPhoto = v => typeof v === 'string' && v.length <= LIMITS.photo && /^data:image\/(jpeg|png|webp);base64,[A-Za-z0-9+/]+={0,2}$/.test(v);
  const str = (v, max) => typeof v === 'string' ? v.replace(/[\u0000-\u001f\u007f\u2028\u2029]/g, ' ').replace(/\s+/g, ' ').trim().slice(0, max) : '';
  const num = v => (typeof v === 'number' && Number.isFinite(v) && v > 0 && v < 4e12) ? Math.floor(v) : 0;
  const emptyDoc = () => ({ targets: {}, players: {}, done: { a: {}, b: {} } });

  function sanitizePlayer(p) {
    if (!p || typeof p !== 'object') return null;
    const name = str(p.name, LIMITS.name);
    if (!name) return null;
    const out = { name, u: num(p.u) };
    if (isPhoto(p.photo)) out.photo = p.photo;
    return out;
  }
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
      for (const s of ['a', 'b']) { const p = sanitizePlayer(d.players[s]); if (p) out.players[s] = p; }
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

  function defaults() { return { me: null, room: null, doc: emptyDoc(), prefs: { freeOrder: false, theme: 'system' }, seen: {} }; }
  function load() {
    try {
      const raw = localStorage.getItem(STORE);
      if (raw) {
        const p = JSON.parse(raw);
        const me = p.me && (p.me.slot === 'a' || p.me.slot === 'b') && str(p.me.name, LIMITS.name) ? { slot: p.me.slot, name: str(p.me.name, LIMITS.name) } : null;
        const room = p.room && isId(p.room.id) && isKey(p.room.key) ? { id: p.room.id, key: p.room.key } : null;
        const prefs = p.prefs || {};
        const seen = {};
        if (p.seen && typeof p.seen === 'object') for (const s of ['a', 'b']) if (num(p.seen[s])) seen[s] = num(p.seen[s]);
        return {
          me, room, doc: sanitizeDoc(p.doc) || emptyDoc(), seen,
          prefs: { freeOrder: !!prefs.freeOrder, theme: ['light', 'dark'].includes(prefs.theme) ? prefs.theme : 'system' },
        };
      }
    } catch (e) { /* corrupted → fresh */ }
    return defaults();
  }
  let S = load();
  function save() {
    try { localStorage.setItem(STORE, JSON.stringify(S)); }
    catch (e) { toast('Could not save on this device — storage is full or blocked'); }
  }
  let clock = 0;
  const stamp = () => (clock = Math.max(Date.now(), clock + 1));

  // Ask the browser to keep our data even when the device is low on space.
  function requestPersistence() {
    try { if (navigator.storage && navigator.storage.persist) navigator.storage.persisted().then(p => p || navigator.storage.persist()).catch(() => {}); } catch (e) {}
  }

  /* ---------------- Derived ---------------- */
  let listCache = null;
  const invalidate = () => { listCache = null; };
  const list = () => listCache || (listCache = Object.values(S.doc.targets).filter(t => !t.deleted).sort((x, y) => x.order - y.order || (x.id < y.id ? -1 : 1)));
  const isDone = (s, id) => !!(S.doc.done[s][id] && S.doc.done[s][id].on);
  const curIndex = (s, L) => { const i = L.findIndex(t => !isDone(s, t.id)); return i < 0 ? L.length : i; };
  const doneCount = (s, L) => L.reduce((n, t) => n + (isDone(s, t.id) ? 1 : 0), 0);
  const player = s => S.doc.players[s] || (S.me && S.me.slot === s ? { name: S.me.name } : null);
  const nameOf = s => (player(s) && player(s).name) || '';
  const photoOf = s => (player(s) && player(s).photo) || '';
  const initial = name => (name || '?').trim().charAt(0).toUpperCase() || '?';
  const role = s => (S.me && s === S.me.slot ? 'c-me' : 'c-pa');
  function todayCount(s) {
    const d = new Date(); d.setHours(0, 0, 0, 0);
    const t0 = d.getTime(), live = new Set(list().map(t => t.id));
    return Object.entries(S.doc.done[s]).filter(([id, e]) => e.on && e.at >= t0 && live.has(id)).length;
  }
  function clears(s) {
    const L = list(), idx = new Map(L.map((t, i) => [t.id, i]));
    return Object.entries(S.doc.done[s]).filter(([id, e]) => e.on && idx.has(id))
      .map(([id, e]) => ({ t: S.doc.targets[id], i: idx.get(id), at: e.at })).sort((x, y) => y.at - x.at);
  }
  const fmtFull = ts => new Date(ts).toLocaleString(undefined, { weekday: 'short', day: 'numeric', month: 'short', year: 'numeric', hour: 'numeric', minute: '2-digit' });
  const fmtShort = ts => new Date(ts).toLocaleString(undefined, { day: 'numeric', month: 'short', hour: 'numeric', minute: '2-digit' });
  function ago(ts) {
    const m = Math.round((Date.now() - ts) / 60000);
    if (m < 1) return 'just now';
    if (m < 60) return `${m} min ago`;
    const h = Math.round(m / 60);
    if (h < 24) return `${h}h ago`;
    const d = Math.round(h / 24);
    return d < 7 ? `${d}d ago` : fmtShort(ts);
  }
  const isOnline = s => s !== S.me.slot && Sync.live();
  function presenceText(s) {
    if (s === S.me.slot) return 'This is you';
    if (!nameOf(s)) return 'Not joined yet';
    if (isOnline(s)) return 'Online now';
    return S.seen[s] ? `Last seen ${ago(S.seen[s])}` : 'Offline';
  }

  /* ---------------- Avatar ---------------- */
  function avatar(s, extra = '') {
    const name = nameOf(s), photo = photoOf(s);
    const a = el('div', { class: `avatar ${role(s)} ${extra}${name ? '' : ' ghost'}` });
    if (photo) a.append(el('img', { src: photo, alt: '', draggable: 'false' }));
    else a.textContent = name ? initial(name) : '?';
    return a;
  }

  /* ---------------- Theme ---------------- */
  const darkQuery = matchMedia('(prefers-color-scheme: dark)');
  const effectiveTheme = () => (S.prefs.theme === 'system' ? (darkQuery.matches ? 'dark' : 'light') : S.prefs.theme);
  function applyTheme() {
    const root = document.documentElement;
    if (S.prefs.theme === 'system') root.removeAttribute('data-theme'); else root.setAttribute('data-theme', S.prefs.theme);
    const dark = effectiveTheme() === 'dark';
    const meta = document.querySelector('meta[name="theme-color"]');
    if (meta) meta.setAttribute('content', dark ? '#12120F' : '#F4F1EA');
    const btn = $('#themeBtn');
    if (btn) { btn.replaceChildren(icon(dark ? 'sun' : 'moon')); btn.setAttribute('aria-label', dark ? 'Switch to light mode' : 'Switch to dark mode'); }
  }
  function setTheme(t) { S.prefs.theme = t; save(); applyTheme(); if (S.me && list().length) renderPath({ scroll: 'none' }); }

  /* ---------------- Actions ---------------- */
  function commit(opts = {}) { invalidate(); save(); render(opts); Sync.broadcast(); }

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
  function setDone(id, on) { S.doc.done[S.me.slot][id] = { on, at: on ? Date.now() : 0, u: stamp() }; }
  function setProfile(name, photo) {
    S.me.name = name;
    const p = { name, u: stamp() };
    if (photo) p.photo = photo;
    S.doc.players[S.me.slot] = p;
  }

  /* ---------------- Photo processing (shrinks to a small square JPEG) ---------------- */
  async function photoFromFile(file) {
    if (!file || !/^image\//.test(file.type)) throw new Error('not an image');
    if (file.size > 25 * 1024 * 1024) throw new Error('too big');
    let src;
    if (window.createImageBitmap) {
      try { src = await createImageBitmap(file); } catch (e) { src = null; }
    }
    if (!src) {
      const dataUrl = await new Promise((res, rej) => { const r = new FileReader(); r.onload = () => res(r.result); r.onerror = rej; r.readAsDataURL(file); });
      src = await new Promise((res, rej) => { const im = new Image(); im.onload = () => res(im); im.onerror = rej; im.src = dataUrl; });
    }
    const w = src.width, h = src.height, side = Math.min(w, h);
    const size = 160, cv = document.createElement('canvas');
    cv.width = size; cv.height = size;
    const ctx = cv.getContext('2d');
    ctx.fillStyle = '#ffffff'; ctx.fillRect(0, 0, size, size);
    ctx.drawImage(src, (w - side) / 2, (h - side) / 2, side, side, 0, 0, size, size);
    for (const q of [0.82, 0.7, 0.55]) {
      const url = cv.toDataURL('image/jpeg', q);
      if (isPhoto(url)) return url;
    }
    throw new Error('could not compress');
  }
  // Reusable photo + name editor
  function profileEditor(initName, initPhoto) {
    let photo = initPhoto || '';
    const nameIn = el('input', { class: 'input', type: 'text', maxlength: String(LIMITS.name), placeholder: 'Your first name', autocomplete: 'given-name', enterkeyhint: 'done' });
    nameIn.value = initName || '';
    const fileIn = el('input', { type: 'file', accept: 'image/*', hidden: true });
    const pick = el('button', { class: 'photo-pick', type: 'button', 'aria-label': 'Choose profile photo', onclick: () => fileIn.click() });
    const removeBtn = el('button', { class: 'linkish', type: 'button', text: 'Remove photo', onclick: () => { photo = ''; paint(); } });
    function paint() {
      pick.replaceChildren();
      pick.classList.toggle('has', !!photo);
      pick.append(photo ? el('img', { src: photo, alt: '' }) : icon('camera'), el('span', { class: 'cam' }, icon(photo ? 'camera' : 'plus')));
      removeBtn.hidden = !photo;
    }
    fileIn.addEventListener('change', async () => {
      const f = fileIn.files && fileIn.files[0];
      fileIn.value = '';
      if (!f) return;
      try { photo = await photoFromFile(f); paint(); } catch (e) { toast('Could not use that photo — try another'); }
    });
    paint();
    const node = el('div', { class: 'profile-edit' }, pick, fileIn,
      el('div', { class: 'grow' }, el('span', { class: 'hint', text: 'YOUR NAME' }), nameIn, removeBtn));
    return { node, nameIn, get photo() { return photo; } };
  }

  /* ---------------- Rendering ---------------- */
  function render(opts = {}) {
    applyTheme();
    if (!S.me || !S.room) { showOnboarding(); return; }
    $('#onboard').hidden = true;
    $('#app').hidden = false;
    document.body.className = 'slot-' + S.me.slot;
    renderScore();
    renderInvite();
    renderPath(opts);
    renderJump();
    Sync.paintStatus();
  }

  function renderScore() {
    const L = list(), total = L.length, me = S.me.slot, pa = OTHER[me];
    const mine = doneCount(me, L), theirs = doneCount(pa, L);
    const card = (slot) => {
      const name = nameOf(slot);
      const n = slot === me ? mine : theirs;
      const pct = total ? Math.round((n / total) * 100) : 0;
      const lead = name && total && n > (slot === me ? theirs : mine);
      const tag = slot === me ? 'You' : (isOnline(slot) ? 'Online' : 'Partner');
      return el('button', { class: `score-card ${role(slot)}`, type: 'button', onclick: () => openPlayer(slot), 'aria-label': `${name || 'Partner'} — details` },
        el('div', { class: 'score-head' },
          avatar(slot),
          el('div', { class: 'score-who' },
            el('div', { class: 'score-name', text: name || 'Waiting…' }),
            el('div', { class: 'score-tag' },
              slot !== me && name ? el('span', { class: 'online-dot' + (isOnline(slot) ? ' on' : '') }) : null,
              tag, lead ? el('span', { class: 'crown', text: 'Leads' }) : null))),
        el('div', { class: 'score-num' }, el('b', { text: String(n) }), el('span', { text: `/ ${total}` })),
        el('div', { class: 'bar', role: 'progressbar', 'aria-valuemin': '0', 'aria-valuemax': '100', 'aria-valuenow': String(pct) },
          el('i', { style: { width: pct + '%' } })),
        el('div', { class: 'score-foot' }, el('span', { text: `${pct}%` }), el('span', { class: 'chip-today', text: `+${todayCount(slot)} today` })));
    };
    $('#scoreboard').replaceChildren(card(me), card(pa));

    const line = $('#leadLine');
    line.replaceChildren();
    if (total && nameOf(pa)) {
      const diff = mine - theirs;
      if (diff === 0) line.append(el('span', { text: mine === total ? 'Both finished — what a race.' : 'Neck and neck. Next target decides it.' }));
      else {
        const leader = diff > 0 ? me : pa;
        const who = leader === me ? 'You are' : `${nameOf(pa)} is`;
        line.append(el('span', { class: `lead-dot ${role(leader)}` }), el('span', { text: `${who} ${Math.abs(diff)} level${Math.abs(diff) > 1 ? 's' : ''} ahead` }));
      }
    }
    $('#pathMeta').textContent = total ? `${total} level${total > 1 ? 's' : ''} · ${S.prefs.freeOrder ? 'free order' : 'clear in order'}` : 'Add targets to build the road';
  }

  function inviteLink() { return `${location.origin}${location.pathname}#join=${S.room.id}.${S.room.key}`; }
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
  function shareInvite() { navigator.share({ title: 'Selection Race', text: `Race me to selection — ${S.me.name}`, url: inviteLink() }).catch(() => {}); }

  /* ---------------- The road (virtualised for hundreds of levels) ---------------- */
  const PATTERN = [0.4, 0.85, 0.4, -0.4, -0.85, -0.4];
  const Road = { built: false, svg: null, deco: null, layer: null, pinLayer: null, pins: {}, pts: [], finish: null, W: 0, range: null, lastMe: null };

  function ensureRoad() {
    const wrap = $('#path');
    if (Road.built && Road.layer && wrap.contains(Road.layer)) return wrap;
    wrap.replaceChildren();
    Road.svg = svg('svg', { class: 'road', 'aria-hidden': 'true' });
    Road.deco = el('div');
    Road.layer = el('div');
    Road.pinLayer = el('div');
    Road.pins = {};
    wrap.append(Road.svg, Road.deco, Road.layer, Road.pinLayer);
    Road.built = true;
    return wrap;
  }

  function renderPath(opts = {}) {
    const L = list();
    const wrap = $('#path');
    if (!L.length) {
      Road.built = false; Road.pts = [];
      wrap.style.height = '';
      wrap.replaceChildren(el('div', { class: 'card empty' },
        el('div', { class: 'empty-art' }, icon('flag')),
        el('h3', { text: 'Build your road' }),
        el('p', { text: 'Add chapters, mock tests or revision goals. Each one becomes a level. Whoever clears more, leads.' }),
        el('button', { class: 'btn btn-ink', type: 'button', onclick: openAdd }, icon('plus'), el('span', { text: 'Add first targets' }))));
      return;
    }
    ensureRoad();
    const W = wrap.clientWidth || 360;
    const amp = Math.min(150, W / 2 - 60);
    Road.W = W;
    Road.pts = L.map((_, i) => ({ x: W / 2 + PATTERN[i % 6] * amp, y: ROAD_TOP + i * ROAD_GAP }));
    Road.finish = { x: W / 2, y: ROAD_TOP + L.length * ROAD_GAP + 10 };
    const startPt = { x: Road.pts[0].x, y: 26 };
    const all = [startPt, ...Road.pts, Road.finish];
    const H = Road.finish.y + 90;
    wrap.style.height = H + 'px';

    const seg = arr => arr.reduce((d, p, i) => {
      if (!i) return `M${p.x.toFixed(1)},${p.y}`;
      const q = arr[i - 1], dy = (p.y - q.y) / 2;
      return `${d} C${q.x.toFixed(1)},${q.y + dy} ${p.x.toFixed(1)},${p.y - dy} ${p.x.toFixed(1)},${p.y}`;
    }, '');
    const me = S.me.slot, pa = OTHER[me];
    const myCur = curIndex(me, L), paCur = curIndex(pa, L);
    const fullD = seg(all);
    const cs = getComputedStyle(document.body);
    Road.svg.setAttribute('width', W); Road.svg.setAttribute('height', H); Road.svg.setAttribute('viewBox', `0 0 ${W} ${H}`);
    const grad = svg('linearGradient', { id: 'meGrad', x1: '0', y1: '0', x2: '0', y2: '1' },
      svg('stop', { offset: '0', 'stop-color': cs.getPropertyValue('--me1').trim() || '#2FB58C' }),
      svg('stop', { offset: '1', 'stop-color': cs.getPropertyValue('--me2').trim() || '#0B6E5B' }));
    const kids = [svg('defs', {}, grad), svg('path', { class: 'r-shadow', d: fullD, transform: 'translate(0,5)' }), svg('path', { class: 'r-base', d: fullD })];
    const progressPts = all.slice(0, Math.min(myCur, L.length) + 1 + (myCur >= L.length ? 1 : 0));
    if (myCur > 0 && progressPts.length > 1) kids.push(svg('path', { class: 'r-me', d: seg(progressPts), stroke: 'url(#meGrad)' }));
    kids.push(svg('path', { class: 'r-dash', d: fullD }));
    Road.svg.replaceChildren(...kids);

    const won = myCur >= L.length;
    Road.deco.replaceChildren(
      el('div', { class: 'start-pill', text: 'START', style: { left: startPt.x + 'px', top: startPt.y + 'px' } }),
      el('div', { class: 'node finish' + (won ? ' won' : ''), style: { left: Road.finish.x + 'px', top: Road.finish.y + 'px' }, 'aria-label': 'Finish' }, icon('trophy')));

    Road.range = null;
    paintWindow();
    placePins();

    if (opts.scroll !== 'none' && Road.lastMe !== myCur) {
      Road.lastMe = myCur;
      requestAnimationFrame(() => scrollToLevel(myCur, !opts.instant));
    }
  }

  function levelY(i) { return i >= Road.pts.length ? Road.finish.y : Road.pts[i].y; }
  function scrollToLevel(i, smooth = true) {
    const wrap = $('#path');
    if (!Road.pts.length) return;
    const y = wrap.getBoundingClientRect().top + scrollY + levelY(i) - innerHeight * 0.52;
    scrollTo({ top: Math.max(0, y), behavior: smooth ? 'smooth' : 'auto' });
  }

  function paintWindow() {
    if (!Road.built || !Road.pts.length) return;
    const L = list();
    const wrap = $('#path');
    const top = wrap.getBoundingClientRect().top;
    const y0 = -top - WINDOW_PAD, y1 = -top + innerHeight + WINDOW_PAD;
    const i0 = Math.max(0, Math.floor((y0 - ROAD_TOP) / ROAD_GAP));
    const i1 = Math.min(L.length - 1, Math.ceil((y1 - ROAD_TOP) / ROAD_GAP));
    if (Road.range && Road.range[0] === i0 && Road.range[1] === i1) return;
    Road.range = [i0, i1];
    const me = S.me.slot, pa = OTHER[me], myCur = curIndex(me, L), W = Road.W;
    const frag = document.createDocumentFragment();
    for (let i = i0; i <= i1; i++) {
      const t = L[i], p = Road.pts[i];
      if (!t || !p) continue;
      const mine = isDone(me, t.id), theirs = isDone(pa, t.id);
      const current = !mine && i === myCur;
      const locked = !mine && !current && !S.prefs.freeOrder;
      const cls = 'node' + (mine ? ' is-done' : current ? ' is-current' : '') + (i + 1 >= 100 ? ' n3' : '');
      const node = el('button', {
        class: cls, type: 'button', 'data-i': String(i),
        'aria-label': `Level ${i + 1}: ${t.title}${mine ? ', cleared by you' : ''}${theirs ? `, cleared by ${nameOf(pa) || 'partner'}` : ''}`,
        style: { left: p.x + 'px', top: p.y + 'px' },
        onclick: () => openNode(t.id),
      }, mine ? icon('check') : String(i + 1));
      if (theirs) node.append(el('span', { class: 'pa-badge', title: `${nameOf(pa) || 'Partner'} cleared this` }, icon('check')));
      frag.append(node);

      const side = p.x > W / 2 ? 'left' : 'right';
      const space = side === 'right' ? W - (p.x + 34 + 16) : p.x - 34 - 16;
      const pos = side === 'right' ? { left: (p.x + 50) + 'px' } : { right: (W - p.x + 50) + 'px' };
      frag.append(el('button', {
        class: `label ${side}${locked ? ' locked' : ''}`, type: 'button', tabindex: '-1',
        style: { top: p.y + 'px', maxWidth: Math.max(110, space) + 'px', ...pos },
        onclick: () => openNode(t.id),
      },
        el('div', { class: 'label-title', text: t.title }),
        el('div', { class: 'label-sub', style: { '--sd': SUBJ[t.subject].color } }, el('span', { class: 'subj-dot' }), el('span', { text: SUBJ[t.subject].label }))));
    }
    Road.layer.replaceChildren(frag);
  }

  // Location pins (persistent elements so they glide when someone moves)
  function placePins() {
    if (!Road.built || !Road.pts.length) return;
    const L = list(), me = S.me.slot, pa = OTHER[me];
    const myCur = curIndex(me, L), paCur = curIndex(pa, L);
    const same = myCur === paCur && nameOf(pa);
    placePin(pa, paCur, same ? 30 : 0);
    placePin(me, myCur, same ? -30 : 0);
  }
  function placePin(slot, idx, dx) {
    const name = nameOf(slot);
    let pin = Road.pins[slot];
    if (!name) { if (pin) { pin.remove(); delete Road.pins[slot]; } return; }
    const isMe = slot === S.me.slot;
    if (!pin) {
      pin = el('div', { class: 'pin' });
      Road.pins[slot] = pin;
      Road.pinLayer.append(pin);
    }
    pin.className = `pin ${isMe ? 'me' : 'pa'} ${role(slot)}`;
    const face = el('div', { class: 'pin-face' });
    if (photoOf(slot)) face.append(el('img', { src: photoOf(slot), alt: '', draggable: 'false' })); else face.textContent = initial(name);
    pin.replaceChildren(el('button', { class: 'pin-btn', type: 'button', 'aria-label': `${isMe ? 'You' : name} — where ${isMe ? 'you are' : 'they are'} now`, onclick: () => openPlayer(slot) },
      el('span', { class: 'pin-name' },
        !isMe ? el('span', { class: 'online-dot' + (isOnline(slot) ? ' on' : '') }) : null,
        el('span', { text: isMe ? `${name} (you)` : name })),
      el('div', { class: 'pin-head' }, face)));
    const p = idx >= Road.pts.length ? { x: Road.finish.x, y: Road.finish.y - 42 } : { x: Road.pts[idx].x, y: Road.pts[idx].y - 34 };
    pin.style.left = (p.x + dx) + 'px';
    pin.style.top = (p.y + 2) + 'px';
  }

  function renderJump() {
    const nav = $('#jump');
    const L = list();
    if (L.length < 4) { nav.hidden = true; return; }
    nav.hidden = false;
    const me = S.me.slot, pa = OTHER[me];
    const btn = (slot, label) => el('button', { type: 'button', 'aria-label': label, title: label, onclick: () => scrollToLevel(curIndex(slot, list())) },
      avatar(slot), slot !== me ? el('span', { class: 'online-dot' + (isOnline(slot) ? ' on' : '') }) : null);
    nav.replaceChildren(...[
      el('button', { class: 'icon-btn', type: 'button', 'aria-label': 'Back to top', onclick: () => scrollTo({ top: 0, behavior: 'smooth' }) }, icon('up')),
      nameOf(pa) ? btn(pa, `Go to ${nameOf(pa)}`) : null,
      btn(me, 'Go to me')].filter(Boolean));
  }

  /* ---------------- Sheet (modal) ---------------- */
  let sheetReturn = null;
  function openSheet(build) {
    sheetReturn = document.activeElement;
    const body = $('#sheetBody');
    body.replaceChildren(...[].concat(build()).filter(Boolean));
    $('#sheet').hidden = false;
    document.body.style.overflow = 'hidden';
    const f = body.querySelector('[autofocus]') || body.querySelector('button, input, textarea');
    if (f) setTimeout(() => f.focus({ preventScroll: true }), 30);
  }
  function closeSheet() {
    $('#sheet').hidden = true;
    document.body.style.overflow = '';
    if (sheetReturn && sheetReturn.focus && document.contains(sheetReturn)) sheetReturn.focus({ preventScroll: true });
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
      const b = el('button', { class: 'chip', type: 'button', 'aria-pressed': String(s.id === selected), onclick: () => {
        wrap.querySelectorAll('.chip').forEach(c => c.setAttribute('aria-pressed', 'false'));
        b.setAttribute('aria-pressed', 'true'); onPick(s.id);
      } }, el('span', { class: 'subj-dot', style: { '--sd': s.color } }), s.label);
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
      const manyF = el('label', { class: 'field', hidden: true }, el('span', { text: 'Targets' }), many, el('span', { class: 'hint', text: 'Each line becomes its own level, in this order. Paste hundreds at once if you like.' }));
      const segBtns = ['One', 'Many'].map((t, i) => el('button', { type: 'button', 'aria-pressed': String(i === 0), onclick: () => {
        bulk = i === 1; segBtns.forEach((b, j) => b.setAttribute('aria-pressed', String(j === i)));
        singleF.hidden = bulk; manyF.hidden = !bulk; (bulk ? many : single).focus();
      } }, t));
      const submit = () => {
        const raw = bulk ? many.value.split('\n') : [single.value];
        const titles = raw.map(x => str(x.replace(/^\s*(?:[-*•]|\d+[.)])\s*/, ''), LIMITS.title)).filter(Boolean);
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
    const who = (slot, label) => {
      const e = S.doc.done[slot][id], on = !!(e && e.on);
      return el('div', { class: `who ${role(slot)}` },
        avatar(slot),
        el('div', {}, el('div', { class: 'who-name', text: label }), el('div', { class: 'who-state', text: on ? `Cleared · ${fmtFull(e.at)}` : 'Not yet' })),
        el('div', { class: 'who-check' + (on ? ' on' : '') }, icon('check')));
    };
    openSheet(() => {
      const actions = [];
      if (canTick(t, L)) {
        actions.push(el('button', { class: 'btn btn-me btn-block', type: 'button', onclick: () => complete(t.id) }, icon('check'), el('span', { text: 'Mark as cleared' })));
      } else if (isDone(me, id)) {
        if (canUndo(t, L)) actions.push(el('button', { class: 'btn btn-soft btn-block', type: 'button', onclick: () => { setDone(id, false); closeSheet(); Road.lastMe = null; commit(); toast('Undone'); } }, el('span', { text: 'Undo — not done yet' })));
      } else {
        actions.push(el('p', { class: 'note', text: `Locked. Clear level ${curIndex(me, L) + 1} first — or turn on free order in settings.` }));
      }
      return [
        el('div', { class: 'score-tag', text: `Level ${i + 1} · ${SUBJ[t.subject].label}` }),
        ...sheetHead(t.title),
        el('div', { class: 'who-list' }, who(me, 'You'), who(pa, nameOf(pa) || 'Partner')),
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

  // Where a player is, when they got there, and their recent clears.
  function openPlayer(slot) {
    const L = list(), name = nameOf(slot), isMe = slot === S.me.slot;
    if (!name) { if (!isMe) openSettings(); return; }
    const cur = curIndex(slot, L), done = doneCount(slot, L), hist = clears(slot);
    const lastAt = hist.length ? hist[0].at : 0;
    const here = cur >= L.length ? null : L[cur];
    openSheet(() => [
      el('div', { class: 'sheet-head' }, el('span'), el('button', { class: 'close-btn', type: 'button', 'aria-label': 'Close', onclick: closeSheet }, icon('close'))),
      el('div', { class: `player-top ${role(slot)}` }, avatar(slot, 'xl'),
        el('div', { class: 'ptxt' }, el('h2', { id: 'sheetTitle', text: isMe ? `${name} (you)` : name }),
          el('div', { class: 'presence' }, !isMe ? el('span', { class: 'online-dot' + (isOnline(slot) ? ' on' : '') }) : null, presenceText(slot)))),
      el('div', { class: 'stats' },
        el('div', { class: 'stat' }, el('b', { text: L.length ? (cur >= L.length ? 'Done' : String(cur + 1)) : '—' }), el('span', { text: 'On level' })),
        el('div', { class: 'stat' }, el('b', { text: `${done}` }), el('span', { text: `Cleared / ${L.length}` })),
        el('div', { class: 'stat' }, el('b', { text: `+${todayCount(slot)}` }), el('span', { text: 'Today' }))),
      L.length ? el('button', { class: `where ${role(slot)}`, type: 'button', onclick: () => { closeSheet(); scrollToLevel(cur); } },
        el('small', { text: cur >= L.length ? 'Finished the road' : `Now at level ${cur + 1}` }),
        el('strong', { text: here ? here.title : 'Every target cleared' }),
        el('em', { text: lastAt ? `Reached here on ${fmtFull(lastAt)}` : 'At the start — no level cleared yet' })) : null,
      hist.length ? el('div', { class: 'h3', text: 'Recent clears' }) : null,
      hist.length ? el('ul', { class: `history ${role(slot)}` }, hist.slice(0, 8).map(h => el('li', {},
        el('span', { class: 'h-lvl', text: String(h.i + 1) }),
        el('div', {}, el('div', { class: 'h-title', text: h.t.title }), el('div', { class: 'h-time', text: fmtFull(h.at) }))))) : null,
      isMe ? el('button', { class: 'btn btn-soft btn-block', style: { marginTop: '16px' }, type: 'button', onclick: openProfile }, el('span', { text: 'Edit photo & name' })) : null,
    ]);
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
    else toast(`Level ${L.findIndex(t => t.id === id) + 1} cleared · ${fmtShort(Date.now())}`);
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

  function openProfile() {
    openSheet(() => {
      const ed = profileEditor(S.me.name, photoOf(S.me.slot));
      const saveIt = () => {
        const n = str(ed.nameIn.value, LIMITS.name);
        if (!n) { ed.nameIn.focus(); toast('Enter your name'); return; }
        setProfile(n, ed.photo); closeSheet(); commit({ scroll: 'none' }); toast('Profile updated');
      };
      ed.nameIn.addEventListener('keydown', e => { if (e.key === 'Enter') saveIt(); });
      return [...sheetHead('Your profile', 'Your partner sees this photo and name on the road.'), ed.node,
        el('button', { class: 'btn btn-ink btn-block', type: 'button', onclick: saveIt }, el('span', { text: 'Save profile' }))];
    });
  }

  function confirmSheet(title, text, okLabel, onOk) {
    openSheet(() => [
      ...sheetHead(title, text),
      el('div', { class: 'stack' },
        el('button', { class: 'btn btn-ink btn-block', type: 'button', onclick: () => { closeSheet(); onOk(); } }, el('span', { text: okLabel })),
        el('button', { class: 'btn btn-soft btn-block', type: 'button', onclick: closeSheet }, el('span', { text: 'Cancel' }))),
    ]);
  }

  /* ---------------- Install (PWA) ---------------- */
  let installEvt = null;
  window.addEventListener('beforeinstallprompt', e => { e.preventDefault(); installEvt = e; });
  window.addEventListener('appinstalled', () => { installEvt = null; toast('Installed — find Selection Race on your home screen'); });
  const isStandalone = () => matchMedia('(display-mode: standalone)').matches || navigator.standalone === true;
  const isIOS = () => /iphone|ipad|ipod/i.test(navigator.userAgent) || (navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1);
  function installGroup() {
    if (isStandalone()) return el('div', { class: 'set-group' }, el('h3', { text: 'App installed' }), el('p', { style: { margin: 0 }, text: 'You’re using the installed app. It works offline too.' }));
    const body = [el('h3', { text: 'Install the app' })];
    if (installEvt) {
      body.push(el('p', { text: 'Adds Selection Race to your home screen. Opens full-screen and works offline.' }),
        el('button', { class: 'btn btn-me btn-sm', type: 'button', onclick: async () => {
          const e = installEvt; installEvt = null;
          try { e.prompt(); await e.userChoice; } catch (err) {}
          closeSheet();
        } }, icon('download'), el('span', { text: 'Install app' })));
    } else if (isIOS()) {
      body.push(el('p', { style: { margin: 0 }, text: 'In Safari: tap the Share button, then “Add to Home Screen”. On iPhone the home-screen app keeps separate data from Safari — install first, then create or join the race inside the app (or move it over with a backup).' }));
    } else {
      body.push(el('p', { style: { margin: 0 }, text: 'Open your browser menu (⋮) and choose “Install app” or “Add to Home screen”.' }));
    }
    return el('div', { class: 'set-group' }, body);
  }

  /* ---------------- Settings ---------------- */
  function openSettings() {
    openSheet(() => {
      const sw = el('button', { class: 'switch', type: 'button', role: 'switch', 'aria-checked': String(S.prefs.freeOrder), 'aria-label': 'Free order', onclick: () => {
        S.prefs.freeOrder = !S.prefs.freeOrder; sw.setAttribute('aria-checked', String(S.prefs.freeOrder)); save(); render({ scroll: 'none' });
      } });
      const themeBtns = [['system', 'Auto'], ['light', 'Light'], ['dark', 'Dark']].map(([v, label]) => el('button', { type: 'button', 'data-v': v, 'aria-pressed': String(S.prefs.theme === v), onclick: () => {
        setTheme(v); themeBtns.forEach(b => b.setAttribute('aria-pressed', String(b.dataset.v === v)));
      } }, label));
      const pasteBox = el('textarea', { class: 'textarea mono', placeholder: 'Paste your partner’s sync code here', style: { minHeight: '90px' } });
      const fileIn = el('input', { type: 'file', accept: 'application/json,.json', hidden: true, onchange: () => importFile(fileIn.files[0]) });
      return [
        ...sheetHead('Settings'),
        el('div', { class: 'set-group' },
          el('div', { class: 'toggle-row' },
            el('div', { class: 'row', style: { flexWrap: 'nowrap', minWidth: '0' } }, avatar(S.me.slot),
              el('div', { style: { minWidth: '0' } }, el('h3', { text: S.me.name }), el('p', { style: { margin: '0' }, text: 'Photo & name your partner sees' }))),
            el('button', { class: 'btn btn-soft btn-sm', type: 'button', onclick: openProfile }, el('span', { text: 'Edit' })))),
        el('div', { class: 'set-group' }, el('h3', { text: 'Appearance' }), el('p', { text: 'Auto follows your phone’s setting.' }), el('div', { class: 'seg' }, themeBtns)),
        installGroup(),
        el('div', { class: 'set-group' },
          el('h3', { text: 'Invite link' }),
          el('p', { text: 'Private link to this race. Anyone with it can join as your partner — share it only with them.' }),
          el('div', { class: 'row' },
            el('button', { class: 'btn btn-soft btn-sm', type: 'button', onclick: copyInvite }, icon('link'), el('span', { text: 'Copy invite link' })),
            navigator.share ? el('button', { class: 'btn btn-soft btn-sm', type: 'button', onclick: shareInvite }, icon('share'), el('span', { text: 'Share' })) : null)),
        el('div', { class: 'set-group' },
          el('div', { class: 'toggle-row' },
            el('div', {}, el('h3', { text: 'Free order' }), el('p', { style: { margin: '0' }, text: 'Clear levels in any order instead of one by one.' })),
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
          el('p', { text: 'Your data stays on this phone even after closing the app. Download a backup now and then in case you clear browser data or change phones.' }),
          el('div', { class: 'row' },
            el('button', { class: 'btn btn-soft btn-sm', type: 'button', onclick: exportFile }, el('span', { text: 'Download backup' })),
            el('button', { class: 'btn btn-soft btn-sm', type: 'button', onclick: () => fileIn.click() }, el('span', { text: 'Restore backup' })),
            fileIn)),
        el('div', { class: 'set-group' },
          el('h3', { text: 'Leave race' }),
          el('p', { text: 'Removes this race from this device. Your partner keeps their copy.' }),
          el('button', { class: 'btn btn-danger btn-sm', type: 'button', onclick: () => confirmSheet('Leave this race?', 'All levels and progress will be erased from this device.', 'Leave and erase', () => {
            Sync.stop(); try { localStorage.removeItem(STORE); } catch (e) {}
            const theme = S.prefs.theme; S = defaults(); S.prefs.theme = theme; save(); invalidate(); Road.lastMe = null; render();
          }) }, el('span', { text: 'Leave this race' }))),
        el('p', { class: 'hint', style: { textAlign: 'center', marginTop: '6px' }, text: `Race ${S.room.id} · player ${S.me.slot.toUpperCase()}` }),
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
      invalidate(); save(); render({ scroll: 'none' }); Sync.broadcast();
      toast(ev.length ? 'Merged — you’re in sync' : 'Already up to date');
      return true;
    } catch (e) { toast('That doesn’t look like a valid sync code'); return false; }
  }
  function exportFile() {
    const blob = new Blob([JSON.stringify({ app: 'selection-race', v: 2, exportedAt: new Date().toISOString(), me: S.me, room: S.room, doc: S.doc, prefs: S.prefs }, null, 2)], { type: 'application/json' });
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
        mergeDoc(S.doc, d); invalidate(); save(); render({ scroll: 'none' }); Sync.broadcast(); closeSheet(); toast('Backup merged');
      } else if (o.room && isId(o.room.id) && isKey(o.room.key) && o.me && (o.me.slot === 'a' || o.me.slot === 'b')) {
        confirmSheet('Restore a different race?', 'This backup is from another race. It will replace the race on this device.', 'Replace', () => {
          Sync.stop();
          S = { me: { slot: o.me.slot, name: str(o.me.name, LIMITS.name) || 'Me' }, room: { id: o.room.id, key: o.room.key }, doc: d, seen: {},
            prefs: { freeOrder: !!(o.prefs && o.prefs.freeOrder), theme: S.prefs.theme } };
          invalidate(); save(); Road.lastMe = null; render(); Sync.start(); toast('Backup restored');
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
    $('#jump').hidden = true;
    document.body.className = pendingJoin ? 'slot-b' : 'slot-a';
    const root = $('#onboard');
    root.hidden = false;
    const ed = profileEditor('', '');
    const go = () => {
      const n = str(ed.nameIn.value, LIMITS.name);
      if (!n) { ed.nameIn.focus(); toast('Enter your name to begin'); return; }
      const prefs = S.prefs;
      if (pendingJoin) S = { me: { slot: 'b', name: n }, room: pendingJoin, doc: emptyDoc(), prefs, seen: {} };
      else S = { me: { slot: 'a', name: n }, room: { id: randId(10), key: randId(28) }, doc: emptyDoc(), prefs, seen: {} };
      setProfile(n, ed.photo);
      pendingJoin = null;
      invalidate(); save(); requestPersistence(); render(); Sync.start();
      toast(S.me.slot === 'b' ? 'Joined. Connecting to your partner…' : 'Race created. Now invite your partner.');
    };
    ed.nameIn.addEventListener('keydown', e => { if (e.key === 'Enter') go(); });
    const road = svg('svg', { class: 'ob-road', viewBox: '0 0 300 120', preserveAspectRatio: 'none' }, svg('path', { d: 'M40 78 C 70 78, 80 46, 110 46 S 160 74, 190 74 S 240 40, 270 40' }));
    root.replaceChildren(el('div', { class: 'onboard-card' },
      el('div', { class: 'ob-art', 'aria-hidden': 'true' }, road, el('span', { class: 'dot d1' }), el('span', { class: 'dot d2' }), el('span', { class: 'dot d3' }), el('span', { class: 'dot d4' })),
      el('h1', { text: pendingJoin ? 'You’ve been challenged.' : 'Race to selection, together.' }),
      el('p', { class: 'lede', text: pendingJoin
        ? 'Your partner invited you to a private race. Add your photo and name — that’s how you’ll appear on the road.'
        : 'Set your targets, clear them level by level, and watch who’s ahead. Just two of you, no sign-up, no server.' }),
      ed.node,
      el('button', { class: 'btn ' + (pendingJoin ? 'btn-me' : 'btn-ink') + ' btn-block', type: 'button', onclick: go }, el('span', { text: pendingJoin ? 'Join the race' : 'Start a new race' })),
      el('p', { class: 'fine', text: 'Photo is optional. Everything is saved on this device only.' })));
    setTimeout(() => ed.nameIn.focus(), 50);
  }

  function handleJoinLink() {
    const j = parseJoin();
    if (!j) return;
    clearHash();
    if (S.room && S.room.id === j.id) { if (!safeEq(S.room.key, j.key)) toast('Invite link doesn’t match this race'); return; }
    if (!S.me || !S.room) { pendingJoin = j; return; }
    if (S.me.slot === 'a' && !nameOf('b') && !list().length) {
      // Fresh, empty race → just switch over silently
      const photo = photoOf('a');
      S = { me: { slot: 'b', name: S.me.name }, room: j, doc: emptyDoc(), prefs: S.prefs, seen: {} };
      setProfile(S.me.name, photo);
      invalidate(); save(); return;
    }
    setTimeout(() => confirmSheet('Join the new race?', 'You opened an invite to a different race. Your current race will be downloaded as a backup, then replaced on this device.', 'Back up & join', () => {
      exportFile();
      Sync.stop();
      const name = S.me.name, photo = photoOf(S.me.slot);
      S = { me: { slot: 'b', name }, room: j, doc: emptyDoc(), prefs: S.prefs, seen: {} };
      setProfile(name, photo);
      invalidate(); Road.lastMe = null; save(); render(); Sync.start();
    }), 300);
  }

  /* ---------------- Live sync over WebRTC (PeerJS) ---------------- */
  const STATUS = {
    off: 'Solo', connecting: 'Connecting…', waiting: 'Partner away', live: 'Live',
    offline: 'Offline', dup: 'Open elsewhere', nolib: 'Manual sync',
  };
  const Sync = {
    peer: null, conns: new Set(), status: 'off', retryT: 0, restartT: 0, pingT: 0, gen: 0, otherId: '',
    set(s) {
      const was = this.status;
      this.status = s;
      this.paintStatus();
      if ((was === 'live') !== (s === 'live') && S.me && S.room && !$('#app').hidden) { renderScore(); renderJump(); placePins(); }
    },
    paintStatus() {
      const pill = $('#statusPill'); if (!pill) return;
      let s = this.status;
      if (!navigator.onLine && s !== 'live') s = 'offline';
      pill.dataset.s = s;
      pill.querySelector('.status-text').textContent = s === 'offline' ? 'Offline · saved' : (STATUS[s] || s);
    },
    live() { for (const c of this.conns) if (c.open && c._authed) return true; return false; },
    async start() {
      this.stop();
      if (!S.me || !S.room) return;
      if (typeof window.Peer !== 'function' || !window.crypto || !crypto.subtle) { this.set('nolib'); return; }
      if (!navigator.onLine) { this.set('offline'); return; }
      const gen = ++this.gen;
      // Peer IDs are derived from the secret key too, so only link-holders can even find each other.
      const myId = 'sr2-' + (await sha256hex(`selection-race|${S.room.id}|${S.room.key}|${S.me.slot}`)).slice(0, 40);
      this.otherId = 'sr2-' + (await sha256hex(`selection-race|${S.room.id}|${S.room.key}|${OTHER[S.me.slot]}`)).slice(0, 40);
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
        else if (['network', 'server-error', 'socket-error', 'socket-closed', 'browser-incompatible'].includes(t)) { if (!this.live()) this.set('offline'); this.restartLater(12000); }
        else this.scheduleDial();
      });
      clearInterval(this.pingT);
      this.pingT = setInterval(() => this.heartbeat(), 15000);
    },
    stop() {
      this.gen++;
      clearTimeout(this.retryT); clearTimeout(this.restartT); clearInterval(this.pingT);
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
      try { this.attach(p.connect(this.otherId, { reliable: true, serialization: 'json' }), true); } catch (e) {}
      this.scheduleDial();
    },
    heartbeat() {
      const now = Date.now();
      for (const c of this.conns) {
        if (!c._authed) continue;
        if (now - (c._last || 0) > 50000) { try { c.close(); } catch (e) {} continue; }
        try { c.send({ t: 'ping' }); } catch (e) {}
      }
    },
    attach(c, outgoing = false) {
      if (!c) return;
      c._out = outgoing;
      this.conns.add(c);
      c._authed = false;
      c._nonce = randId(24);
      c.on('open', () => { try { c.send({ t: 'hi', v: 2, slot: S.me.slot, nonce: c._nonce }); } catch (e) {} });
      // Process messages strictly in order (the key check is async)
      c._q = Promise.resolve();
      c.on('data', m => { c._q = c._q.then(() => this.onData(c, m)).catch(() => {}); });
      const drop = () => {
        if (!this.conns.has(c)) return;
        this.conns.delete(c);
        if (c._authed) { S.seen[OTHER[S.me.slot]] = Date.now(); save(); }
        if (!this.live() && this.peer) { this.set(this.peer.open ? 'waiting' : 'connecting'); this.scheduleDial(); }
      };
      c.on('close', drop);
      c.on('error', drop);
      // Connections that can't prove the key are dropped quickly
      setTimeout(() => { if (!c._authed) { try { c.close(); } catch (e) {} } }, 20000);
    },
    async onData(c, m) {
      if (!m || typeof m !== 'object' || typeof m.t !== 'string') return;
      try { if (JSON.stringify(m).length > LIMITS.msg) { c.close(); return; } } catch (e) { c.close(); return; }
      const pa = OTHER[S.me.slot];
      if (m.t === 'hi') {
        // Prove we know the key without sending it: HMAC(key, theirNonce|mySlot)
        if (m.slot !== pa || typeof m.nonce !== 'string' || !/^[a-z0-9]{24}$/.test(m.nonce) || c._answered) { try { c.close(); } catch (e) {} return; }
        c._answered = true;
        const proof = await hmacHex(S.room.key, `${m.nonce}|${S.me.slot}`);
        try { c.send({ t: 'proof', proof }); } catch (e) {}
        this.sendFirstDoc(c);
        return;
      }
      if (m.t === 'proof') {
        if (c._authed) return;
        const expected = await hmacHex(S.room.key, `${c._nonce}|${pa}`);
        if (!safeEq(m.proof, expected)) { try { c.close(); } catch (e) {} return; }
        const wasLive = this.live();
        c._authed = true; c._last = Date.now();
        // If both sides dialled at once, both keep the channel that player A opened.
        const preferred = x => (S.me.slot === 'a') === !!x._out;
        for (const o of [...this.conns]) {
          if (o === c || !o._authed) continue;
          const drop = preferred(c) ? o : c;
          try { drop.close(); } catch (e) {}
        }
        if (!c.open || !this.conns.has(c)) return;
        S.seen[pa] = Date.now();
        this.set('live');
        this.sendFirstDoc(c);
        if (!wasLive) toast(`${nameOf(pa) || 'Partner'} is online — synced`);
        return;
      }
      if (!c._authed) return;
      c._last = Date.now();
      S.seen[pa] = c._last;
      if (m.t !== 'doc') return;
      const d = sanitizeDoc(m.doc);
      if (!d) return;
      const before = curIndex(pa, list());
      const ev = mergeDoc(S.doc, d);
      if (!ev.length) return;
      invalidate(); save();
      render({ scroll: 'none' });
      const ticks = ev.filter(e => e.type === 'done' && e.slot === pa && e.fresh && S.doc.targets[e.tid] && !S.doc.targets[e.tid].deleted);
      const after = curIndex(pa, list());
      if (ticks.length && after !== before) toast(`${nameOf(pa) || 'Partner'} moved to level ${Math.min(after + 1, list().length)}`);
      else if (ticks.length) toast(`${nameOf(pa) || 'Partner'} cleared “${S.doc.targets[ticks[ticks.length - 1].tid].title.slice(0, 40)}”`);
      else if (ev.some(e => e.type === 'target')) toast(`${nameOf(pa) || 'Partner'} updated the road`);
    },
    // Our doc goes out only after BOTH proofs: we verified them, and we sent ours
    // (the channel is ordered, so they have verified us before the doc arrives).
    sendFirstDoc(c) {
      if (!c._authed || !c._answered || c._sentDoc) return;
      c._sentDoc = true;
      try { c.send({ t: 'doc', doc: S.doc }); } catch (e) {}
    },
    broadcast() {
      for (const c of this.conns) if (c.open && c._authed && c._sentDoc) { try { c.send({ t: 'doc', doc: S.doc }); } catch (e) {} }
    },
  };

  /* ---------------- Toast & confetti ---------------- */
  let toastT = 0;
  function toast(msg) {
    const t = $('#toast');
    t.textContent = msg;
    t.classList.add('show');
    clearTimeout(toastT);
    toastT = setTimeout(() => t.classList.remove('show'), 2800);
  }
  function burst() {
    if (matchMedia('(prefers-reduced-motion: reduce)').matches) return;
    const cv = $('#confetti'), ctx = cv.getContext('2d');
    const dpr = Math.min(2, window.devicePixelRatio || 1);
    cv.width = innerWidth * dpr; cv.height = innerHeight * dpr; ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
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
  $('#themeBtn').addEventListener('click', () => setTheme(effectiveTheme() === 'dark' ? 'light' : 'dark'));
  $('#statusPill').addEventListener('click', () => {
    const s = Sync.status;
    if (s !== 'live') Sync.start();
    toast(s === 'live' ? 'Live — changes appear instantly on both phones'
      : !navigator.onLine ? 'No internet — everything is saved; it syncs when you’re back online'
      : s === 'nolib' ? 'Live sync unavailable — use the sync code in Settings'
      : 'Trying to connect… your partner needs the app open too');
  });
  $('#sheet').addEventListener('click', e => { if (e.target.hasAttribute('data-close')) closeSheet(); });
  document.addEventListener('keydown', e => { if (e.key === 'Escape' && !$('#sheet').hidden) closeSheet(); });
  let scrollRaf = 0;
  window.addEventListener('scroll', () => {
    $('.topbar').classList.toggle('scrolled', scrollY > 4);
    if (!scrollRaf) scrollRaf = requestAnimationFrame(() => { scrollRaf = 0; paintWindow(); });
  }, { passive: true });
  let rT = 0, lastW = innerWidth;
  window.addEventListener('resize', () => { clearTimeout(rT); rT = setTimeout(() => { if (innerWidth !== lastW && S.me) { lastW = innerWidth; renderPath({ scroll: 'none' }); } else paintWindow(); }, 150); });
  if (darkQuery.addEventListener) darkQuery.addEventListener('change', () => { if (S.prefs.theme === 'system') { applyTheme(); if (S.me && list().length) renderPath({ scroll: 'none' }); } });
  document.addEventListener('visibilitychange', () => { if (!document.hidden && S.me && S.room && !Sync.live()) Sync.start(); });
  window.addEventListener('online', () => { Sync.paintStatus(); if (S.me && S.room) Sync.start(); });
  window.addEventListener('offline', () => Sync.paintStatus());
  window.addEventListener('hashchange', () => { if (parseJoin()) { handleJoinLink(); render(); if (S.me && S.room) Sync.start(); } });
  // Another tab changed storage → reload state
  window.addEventListener('storage', e => { if (e.key === STORE) { S = load(); invalidate(); render({ scroll: 'none' }); } });
  // Refresh "last seen" labels every minute
  setInterval(() => { if (S.me && S.room && !$('#app').hidden && $('#sheet').hidden) renderScore(); }, 60000);

  if ('serviceWorker' in navigator && (location.protocol === 'https:' || location.hostname === 'localhost')) {
    navigator.serviceWorker.register('sw.js').catch(() => {});
  }

  handleJoinLink();
  if (S.me) requestPersistence();
  render({ instant: true });
  if (S.me && S.room) Sync.start();
})();
