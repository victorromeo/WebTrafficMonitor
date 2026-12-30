'use strict';
// Text from logs is written by strangers. It only ever reaches the page as
// text nodes or attribute values, never as HTML.
const $ = s => document.querySelector(s);
const NS = 'http://www.w3.org/2000/svg';
function h(tag, a, ...kids) {
  const svg = /^(svg|g|rect|path|line|text|circle|pattern)$/.test(tag);
  const e = svg ? document.createElementNS(NS, tag) : document.createElement(tag);
  for (const [k, v] of Object.entries(a || {})) {
    if (v == null || v === false) continue;
    if (k.startsWith('on')) e.addEventListener(k.slice(2), v);
    else if (k === 'style') Object.assign(e.style, v);
    else if (k === 'value' || k === 'checked' || k === 'selected') e[k] = v;
    else e.setAttribute(k, v === true ? '' : v);
  }
  for (const k of kids.flat(9)) if (k != null && k !== false) e.append(k);
  return e;
}

// ---- formatting ----
const HOUR = 36e5, DAY = 864e5;
function n0(v) { return Math.round(v).toLocaleString('en'); }
function big(v) {
  if (v >= 1e9) return (v / 1e9).toFixed(1) + 'B';
  if (v >= 1e6) return (v / 1e6).toFixed(1) + 'M';
  if (v >= 1e4) return (v / 1e3).toFixed(v < 1e5 ? 1 : 0) + 'K';
  return v >= 100 || Number.isInteger(v) ? n0(v) : v.toFixed(1);
}
function bytes(v) {
  for (const [s, u] of [[1e12, 'TB'], [1e9, 'GB'], [1e6, 'MB'], [1e3, 'KB']]) if (v >= s) return (v / s).toFixed(v / s < 100 ? 1 : 0) + ' ' + u;
  return Math.round(v) + ' B';
}
function ms(v) { return v >= 1000 ? (v / 1000).toFixed(1) + ' s' : v >= 10 ? Math.round(v) + ' ms' : v.toFixed(1) + ' ms'; }
function pct(a, b) { const p = b ? 100 * a / b : 0; return (p > 0 && p < 0.1 ? '<0.1' : p.toFixed(p < 10 ? 1 : 0)) + '%'; }
const D = o => new Intl.DateTimeFormat('en-GB', o);
const fTime = D({ hour: '2-digit', minute: '2-digit' }), fSec = D({ hour: '2-digit', minute: '2-digit', second: '2-digit' });
const fDay = D({ day: 'numeric', month: 'short' }), fFull = D({ weekday: 'short', day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' });
const fExact = D({ day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit', second: '2-digit' });
function dur(a) {
  const m = Math.round((a.last - a.start) / 60000) + 1;
  return m < 90 ? m + ' min' : m < 2880 ? Math.round(m / 60) + ' h' : Math.round(m / 1440) + ' days';
}

// ---- state ----
const RANK = { critical: 0, warning: 1, info: 2 };
const VIEWS = { overview: 'Overview', alerts: 'Alerts', advice: 'Recommendations', requests: 'Requests', sources: 'Sources', lists: 'Lists', configs: 'Config files', settings: 'Settings' };
const RANGES = [['15m', 'Last 15 minutes', 9e5], ['1h', 'Last hour', HOUR], ['6h', 'Last 6 hours', 6 * HOUR], ['24h', 'Last 24 hours', DAY], ['7d', 'Last 7 days', 7 * DAY], ['30d', 'Last 30 days', 30 * DAY], ['all', 'All data', 0]];
let S = null;            // latest /api/state
let metric = 'requests', asTable = false, sum = null, adviceN = null, shown = {};
let es = null, lastDraw = 0, seq = 0, liveNodes = null, showAcked = false;

function route() {
  const [v, q] = location.hash.slice(1).split('?');
  return { view: VIEWS[v] ? v : 'overview', p: new URLSearchParams(q) };
}
function go(view, p, keep) {
  const r = route(), q = new URLSearchParams();
  for (const k of ['source', 'range', 'from', 'to']) if (r.p.get(k)) q.set(k, r.p.get(k));
  for (const [k, v] of Object.entries(p || {})) v === null || v === '' ? q.delete(k) : q.set(k, v);
  const s = q.toString(), t = '#' + view + (s ? '?' + s : '');
  if (t === location.hash) render(); else if (keep) { history.replaceState(null, '', t); render(); } else location.hash = t;
}
function spanQuery(p) {
  const q = new URLSearchParams();
  if (p.get('source')) q.set('source', p.get('source'));
  if (p.get('from')) { q.set('from', p.get('from')); q.set('to', p.get('to')); return q; }
  const r = RANGES.find(x => x[0] === (p.get('range') || '24h'));
  if (r && r[2]) q.set('last', r[2]);
  return q;
}
async function api(path, body, raw) {
  const o = body === undefined ? {} : { method: 'POST', headers: { 'X-WTM': '1' }, body: raw ? body : JSON.stringify(body) };
  let r;
  try { r = await fetch('api/' + path, o); } catch { throw new Error('The monitor is not running. Start it again and reload this page.'); }
  let j;
  try { j = await r.json(); } catch { throw new Error('Unexpected answer from the monitor (' + r.status + ').'); }
  if (!r.ok) throw new Error(j.error || 'The monitor refused the request.');
  return j;
}
let toastT;
function toast(s) { const t = $('#toast'); t.textContent = s; t.hidden = false; clearTimeout(toastT); toastT = setTimeout(() => t.hidden = true, 6000); }
async function act(fn, btn) { if (btn) btn.disabled = true; try { await fn(); } catch (e) { toast(e.message); } finally { if (btn) btn.disabled = false; } }

// ---- shared pieces ----
const SEV = { critical: ['Critical', 'Act now'], warning: ['Issue', 'Look into it'], info: ['Risk', 'Good to know'], ok: ['Normal', ''] };
// Every severity and rating has its own shape, so nothing depends on colour.
const SHAPES = {
  critical: ['M5 1h6l4 4v6l-4 4H5l-4-4V5z', 'var(--critical)', 'M8 4v5M8 11v1', '#fff'],
  warning: ['M8 1.200 15.300 14.500H.7z', 'var(--orange)', 'M8 6v4M8 12v.6', '#0b0b0b'],
  info: ['M8 .8 15.200 8 8 15.200.8 8z', 'var(--accent-ink)', 'M8 7v4.500M8 4.500v.8', 'var(--surface)'],
  ok: ['M8 1a7 7 0 1 1 0 14A7 7 0 0 1 8 1z', 'var(--good)', 'M4.800 8.300 7 10.500 11.300 5.800', '#fff'],
  shield: ['M8 .9 14 3v4.500c0 3.700-2.500 6.300-6 7.600-3.500-1.300-6-3.900-6-7.600V3z', 'var(--good)', 'M5 7.900 7.200 10.100 11.200 5.600', '#fff'],
  off: ['M8 1a7 7 0 1 1 0 14A7 7 0 0 1 8 1z', 'var(--ink2)', 'M4.500 11.500 11.500 4.500', 'var(--surface)'],
  hollow: ['M8 2.200 14.200 13.700H1.800z', 'none', 'M8 6.200v3.600M8 11.400v.6', 'var(--orange-ink)'],
};
function icon(k) {
  const [d, fill, mark, ink] = SHAPES[k];
  return h('svg', { viewBox: '0 0 16 16', 'aria-hidden': 'true' }, h('path', { d, fill, stroke: k === 'hollow' ? 'var(--orange)' : null, 'stroke-width': k === 'hollow' ? 1.6 : null }), h('path', { d: mark, stroke: ink, 'stroke-width': 1.8, fill: 'none' }));
}
function sev(s, label) { return h('span', { class: 'sev' }, icon(s), label ?? SEV[s][0]); }
const LEVELS = [['ok', 'OK', 'ok'], ['potential', 'Potentially suspicious', 'hollow'], ['suspicious', 'Suspicious', 'warning'], ['blacklisted', 'Blacklisted', 'critical'], ['whitelisted', 'Whitelisted', 'shield'], ['ignored', 'Ignored by your settings', 'off']];
function level(l, short) { return h('span', { class: 'sev lv', title: LEVELS[l][1] }, icon(LEVELS[l][2]), short ? h('span', { class: 'vh' }, LEVELS[l][1]) : LEVELS[l][1]); }
function tip(ev, title, rows) {
  const t = $('#tip');
  t.replaceChildren(h('div', { class: 't' }, title), ...rows.map(r => h('div', { class: 'r' }, r[2] && h('i', { class: r[2] }), h('b', {}, r[0]), h('span', { class: 'sub' }, r[1]))));
  t.hidden = false;
  const b = t.getBoundingClientRect(), x = ev.clientX + 14, y = ev.clientY + 14;
  t.style.left = Math.max(6, x + b.width > innerWidth - 8 ? ev.clientX - b.width - 14 : x) + 'px';
  t.style.top = Math.max(6, y + b.height > innerHeight - 8 ? ev.clientY - b.height - 14 : y) + 'px';
}
function untip() { $('#tip').hidden = true; }
addEventListener('scroll', untip, true);

// ---- the main chart ----
const METRICS = {
  requests: { name: 'Requests', fmt: big, stack: true },
  safety: { name: 'Safety', fmt: big, stack: true },
  visitors: { name: 'Visitors', get: p => p.visitors, fmt: big, unit: 'visitors' },
  bytes: { name: 'Bandwidth', get: p => p.bytes, fmt: bytes, unit: 'sent' },
  errors: { name: 'Error rate', get: p => p.req ? 100 * (p.class[4] + p.class[5]) / p.req : 0, fmt: v => v.toFixed(v < 10 ? 1 : 0) + '%', unit: '4xx and 5xx' },
  p95: { name: 'Response time', get: p => p.p95, fmt: ms, unit: '95th percentile' },
  attack: { name: 'Suspicious', get: p => p.attack + p.odd, fmt: big, unit: 'attack requests and unusual queries' },
};
const CLASSES = [[2, '2xx served'], [3, '3xx redirected or cached'], [4, '4xx refused or missing'], [5, '5xx server error'], [0, 'Other']];
const RISKS = LEVELS.map(([, n], i) => [i, n]);
let hideOK = false; // in the safety chart, to see the rest
const partsOf = k => k === 'safety' ? { list: hideOK ? RISKS.filter(([i]) => i && i !== 4) : RISKS, get: p => p.risk, cls: 'l' } : { list: CLASSES, get: p => p.class, cls: 'f' };
function nice(max, isBytes) {
  if (max <= 0) return [0, 1];
  const raw = max / 4, e = 10 ** Math.floor(Math.log10(raw)), f = raw / e, st = (f <= 1 ? 1 : f <= 2 ? 2 : f <= 2.5 && e >= 10 ? 2.5 : f <= 5 ? 5 : 10) * e;
  const o = []; for (let v = 0; v < max + st * .999; v += st) o.push(v);
  return o;
}
function stepName(s) { const m = s / 60000; return m < 60 ? (m === 1 ? 'minute' : m + ' minutes') : m === 60 ? 'hour' : m < 1440 ? m / 60 + ' hours' : m === 1440 ? 'day' : m / 1440 + ' days'; }
function timeTicks(from, to, w) {
  const n = Math.max(2, Math.floor(w / 95));
  const st = [6e4, 12e4, 3e5, 6e5, 9e5, 18e5, HOUR, 2 * HOUR, 3 * HOUR, 6 * HOUR, 12 * HOUR, DAY, 2 * DAY, 7 * DAY, 14 * DAY, 30 * DAY, 90 * DAY].find(x => (to - from) / x <= n) || 365 * DAY;
  const off = new Date(from).getTimezoneOffset() * 6e4, o = [];
  for (let t = Math.ceil((from - off) / st) * st + off; t < to; t += st) {
    const d = new Date(t);
    o.push([t, st >= DAY || (d.getHours() === 0 && d.getMinutes() === 0) ? fDay.format(t) : fTime.format(t)]);
  }
  return o;
}
function chart(d) {
  const box = h('div');
  const m = METRICS[metric], S3 = partsOf(metric), P = d.points, W = Math.max(320, $('#view').clientWidth - 38), H = 270, L = 54, R = 8, T = 24, B = 26;
  const val = p => m.stack ? S3.list.reduce((a, [c]) => a + S3.get(p)[c], 0) : m.get(p);
  const showExp = metric === 'requests' && P.some(p => p.exp > 0);
  const top = Math.max(...P.map(p => Math.max(val(p), showExp ? p.exp : 0)), 0);
  const ticks = nice(top), max = ticks.at(-1), iw = W - L - R, ih = H - T - B, bw = iw / P.length;
  const x = t => L + (t - d.from) / (P.length * d.step) * iw, y = v => T + ih - v / max * ih;
  const svg = h('svg', { class: 'chart', viewBox: `0 0 ${W} ${H}`, height: H, role: 'img', tabindex: 0, 'aria-label': `${m.name} for each ${stepName(d.step)}. Use the table button for the values.` });
  svg.append(h('pattern', { id: 'hatch', width: 5, height: 5, patternUnits: 'userSpaceOnUse', patternTransform: 'rotate(45)' }, h('rect', { width: 5, height: 5, fill: 'var(--orange-wash)' }), h('rect', { width: 2, height: 5, fill: 'var(--orange)' })));
  for (const v of ticks) svg.append(h('line', { x1: L, x2: W - R, y1: y(v), y2: y(v), stroke: v ? 'var(--grid)' : 'var(--axis)' }), h('text', { x: L - 8, y: y(v) + 4, 'text-anchor': 'end' }, m.fmt(v)));
  for (const [t, l] of timeTicks(d.from, d.from + P.length * d.step, iw)) if (x(t) > L + 14 && x(t) < W - 24) svg.append(h('text', { x: x(t), y: H - 6, 'text-anchor': 'middle' }, l));
  const thin = Math.min(24, bw > 5 ? bw - 2 : bw > 2.5 ? bw - 1 : bw);
  if (m.stack) {
    P.forEach((p, i) => {
      let b = 0;
      const parts = S3.list.filter(([c]) => S3.get(p)[c]);
      parts.forEach(([c], j) => {
        const v = S3.get(p)[c], y1 = y(b), y2 = y(b + v), px = L + i * bw + (bw - thin) / 2, last = j === parts.length - 1;
        let ht = y1 - y2 - (last || y1 - y2 < 3 ? 0 : 1.5);
        if (last && thin > 6 && ht > 4) svg.append(h('path', { class: S3.cls + c, d: `M${px} ${y1}V${y2 + 3}q0-3 3-3h${thin - 6}q3 0 3 3V${y1}z` }));
        else svg.append(h('rect', { class: S3.cls + c, x: px, y: y1 - ht, width: thin, height: Math.max(ht, .5) }));
        b += v;
      });
    });
    if (showExp) {
      let path = '', pen = false;
      P.forEach((p, i) => { if (p.exp > 0) { path += `${pen ? 'L' : 'M'}${L + (i + .5) * bw} ${y(p.exp)}`; pen = true; } else pen = false; });
      svg.append(h('path', { d: path, fill: 'none', stroke: 'var(--ink2)', 'stroke-width': 1.5, 'stroke-dasharray': '6 4' }));
    }
  } else {
    let path = ''; P.forEach((p, i) => path += `${i ? 'L' : 'M'}${L + (i + .5) * bw} ${y(val(p))}`);
    svg.append(h('path', { d: path + `L${L + (P.length - .5) * bw} ${y(0)}L${L + .5 * bw} ${y(0)}z`, fill: 'var(--c2)', opacity: .1 }), h('path', { d: path, fill: 'none', stroke: 'var(--c2)', 'stroke-width': 2, 'stroke-linejoin': 'round', 'stroke-linecap': 'round' }));
  }
  const cross = h('line', { y1: T, y2: T + ih, stroke: 'var(--ink2)', visibility: 'hidden' }), sel = h('rect', { y: T, height: ih, fill: 'var(--accent)', opacity: .16, visibility: 'hidden' });
  svg.append(sel, cross);
  // Alerts sit above the plot, merged when they would overlap.
  const marks = [];
  for (const a of [...d.alerts].sort((p, q) => p.start - q.start)) {
    const px = Math.min(W - R - 6, Math.max(L + 6, x(a.start) + bw / 2)), l = marks.at(-1);
    if (l && px - l.x < 15) { l.a.push(a); if (RANK[a.severity] < RANK[l.s]) l.s = a.severity; } else marks.push({ x: px, a: [a], s: a.severity });
  }
  const hits = h('rect', { x: L, y: T, width: iw, height: ih + B, fill: 'transparent' });
  svg.append(hits);
  for (const k of marks) {
    const open = () => k.a.length === 1 ? go('alerts', { focus: k.a[0].id }) : go('alerts', { from: k.a[0].start - 6e5, to: k.a.at(-1).last + 6e5 });
    const show = ev => { const r = ev.currentTarget.getBoundingClientRect(); tip({ clientX: r.right, clientY: r.top }, k.a.length > 1 ? k.a.length + ' alerts' : fFull.format(k.a[0].start), k.a.slice(0, 6).map(a => [a.title, SEV[a.severity][0]])); };
    svg.append(h('g', { tabindex: 0, role: 'button', 'aria-label': k.a.map(a => a.title).join('; '), transform: `translate(${k.x - 7} 3)`, onclick: open, onkeydown: e => e.key === 'Enter' && open(), onpointerenter: show, onfocus: show, onpointerleave: untip, onblur: untip, style: { cursor: 'pointer' } },
      h('rect', { x: -4, y: -3, width: 22, height: 22, fill: 'transparent' }),
      h('g', { transform: 'scale(.9)' }, h('path', { d: SHAPES[k.s][0], fill: SHAPES[k.s][1] })),
      h('text', { x: 7.2, y: k.s === 'warning' ? 11.5 : 10.8, 'text-anchor': 'middle', style: { fill: SHAPES[k.s][3], fontSize: '10px', fontWeight: 700 } }, k.a.length > 1 ? (k.a.length > 9 ? '9+' : k.a.length) : '!')));
  }
  // Hover, keyboard and drag to zoom.
  let cur = -1, down = null;
  const at = e => { const r = svg.getBoundingClientRect(); return Math.min(P.length - 1, Math.max(0, Math.floor(((e.clientX - r.left) * W / r.width - L) / bw))); };
  const point = (i, ev) => {
    cur = i; const p = P[i], px = L + (i + .5) * bw;
    cross.setAttribute('x1', px); cross.setAttribute('x2', px); cross.setAttribute('visibility', 'visible');
    const rows = m.stack ? [[n0(p.req), 'requests in all'], ...S3.list.filter(([c]) => S3.get(p)[c]).map(([c, n]) => [n0(S3.get(p)[c]), n, S3.cls + c]), ...(showExp && p.exp > 0 ? [[n0(p.exp), 'expected']] : [])] : [[m.fmt(val(p)), m.unit], [n0(p.req), 'requests']];
    const r = svg.getBoundingClientRect();
    tip(ev || { clientX: r.left + px * r.width / W, clientY: r.top + 40 }, fFull.format(p.t) + (d.step > 6e4 ? ' to ' + (d.step >= DAY ? fDay : fTime).format(p.t + d.step) : ''), rows);
  };
  hits.addEventListener('pointermove', e => {
    const i = at(e); point(i, e);
    if (down !== null && i !== down) { const a = Math.min(i, down), b = Math.max(i, down) + 1; sel.setAttribute('x', L + a * bw); sel.setAttribute('width', (b - a) * bw); sel.setAttribute('visibility', 'visible'); }
  });
  hits.addEventListener('pointerdown', e => { if (e.pointerType === 'mouse') { down = at(e); hits.setPointerCapture(e.pointerId); } });
  hits.addEventListener('pointerup', e => { if (down === null) return; const i = at(e), a = Math.min(i, down), b = Math.max(i, down) + 1; down = null; sel.setAttribute('visibility', 'hidden'); if (b - a > 1) { untip(); go('overview', { from: P[a].t, to: P[b - 1].t + d.step, range: null }); } });
  svg.addEventListener('pointerleave', () => { cross.setAttribute('visibility', 'hidden'); untip(); });
  svg.addEventListener('keydown', e => { const k = { ArrowLeft: -1, ArrowRight: 1 }[e.key]; if (k && e.target === svg) { e.preventDefault(); point(Math.min(P.length - 1, Math.max(0, cur < 0 ? P.length - 1 : cur + k))); } });
  svg.addEventListener('blur', () => { cross.setAttribute('visibility', 'hidden'); untip(); });
  box.append(svg);
  if (m.stack) box.append(h('div', { class: 'legend' }, S3.list.filter(([c]) => P.some(p => S3.get(p)[c])).map(([c, n]) => h('span', {}, h('i', { class: 'sw ' + S3.cls + c }), n)), showExp && h('span', {}, h('i', { class: 'sw ln' }), 'Expected')));
  return box;
}
function chartTable(d) {
  const P = d.points.filter(p => p.req || p.exp).slice(-500).reverse();
  return h('div', { class: 'scroll', style: { maxHeight: '320px', overflowY: 'auto' } }, table(['Time', '>Requests', '>Expected', '>Visitors', '>Sent', '>4xx', '>5xx', '>95th pct.', ...LEVELS.map(l => '>' + l[1])],
    P.map(p => [fFull.format(p.t), n0(p.req), p.exp ? n0(p.exp) : '', n0(p.visitors), bytes(p.bytes), n0(p.class[4]), n0(p.class[5]), p.p95 ? ms(p.p95) : '', ...p.risk.map(n0)])));
}
function table(cols, rows, cls) {
  return h('table', {}, h('thead', {}, h('tr', {}, cols.map(c => h('th', { class: c[0] === '>' ? 'n' : null, scope: 'col' }, c.replace(/^[>*]/, ''))))),
    h('tbody', {}, rows.map((r, j) => h('tr', { class: cls && cls(j) }, r.map((c, i) => h('td', { class: cols[i][0] === '>' ? 'n' : cols[i][0] === '*' ? 'name' : null }, c))))));
}

// ---- overview ----
function tile(label, v, now, before, upGood) {
  let d = null;
  if (before != null && before > 0 && now != null) {
    const c = 100 * (now - before) / before;
    if (Math.abs(c) >= 1) d = h('span', { class: upGood == null ? null : (c > 0) === upGood ? 'up' : 'down' }, (c > 0 ? '▲ ' : '▼ ') + (Math.abs(c) >= 1000 ? 'over 10×' : Math.abs(c).toFixed(0) + '%'), h('span', { class: 'sub' }, ' vs period before'));
    else d = 'Same as period before';
  }
  return h('div', { class: 'tile' }, h('div', { class: 'sub' }, label), h('div', { class: 'v' }, v), h('div', { class: 'd' }, d || '\u00a0'));
}
function ranking(title, key, rows, first, cols, click, note, mark) {
  if (!rows.length) return null;
  const n = shown[key] || 8, top = Math.max(...rows.map(r => cols[0][1](r)));
  return h('section', { class: 'card' }, h('div', { class: 'head' }, h('h2', {}, title), note && h('span', { class: 'sub small' }, note)),
    h('div', { class: 'scroll' }, h('table', {}, h('thead', {}, h('tr', {}, h('th', { scope: 'col' }, first), cols.map(c => h('th', { class: 'n', scope: 'col' }, c[0])))),
      h('tbody', {}, rows.slice(0, n).map(r => h('tr', {}, h('td', { class: 'name' + (mark ? ' marked' : '') }, mark && mark(r), click ? h('button', { class: 'link cut', title: r.name, onclick: () => click(r) }, r.name, r.country && r.visitors == null && h('span', { class: 'sub' }, ' ' + r.country)) : h('span', { class: 'cut', title: r.name }, r.name), h('div', { class: 'bar', style: { width: 100 * cols[0][1](r) / top + '%' } })),
        cols.map(c => h('td', { class: 'n' }, (c[2] || n0)(c[1](r), r)))))))),
    rows.length > 8 && h('button', { class: 'quiet', onclick: () => { shown[key] = n > 8 ? 8 : 50; draw(); } }, n > 8 ? 'Show fewer' : `Show ${rows.length - 8} more`));
}
// On very busy sites the monitor only keeps detail about the most active clients.
function countryNote(d) {
  const n = d.countries.reduce((a, r) => a + r.req, 0);
  return n < .95 * d.totals.req ? `Covers ${pct(n, d.totals.req)} of requests, from the most active clients` : null;
}
function heat(d) {
  if (!d.heatOk) return null;
  const max = Math.max(...d.heat.flat()), days = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'];
  const g = h('div', { class: 'heat', role: 'img', 'aria-label': 'Average requests an hour, by weekday and hour' }, h('span'));
  for (let i = 0; i < 24; i++) g.append(h('span', {}, i % 3 ? '' : String(i).padStart(2, '0')));
  d.heat.forEach((r, i) => { g.append(h('span', {}, days[i])); r.forEach((v, j) => g.append(h('i', { class: v < 0 ? 'kx' : 'k' + Math.min(6, Math.ceil(6 * v / (max || 1))), onpointermove: e => tip(e, `${days[i]} ${String(j).padStart(2, '0')}:00`, [[v < 0 ? 'No data' : n0(v), v < 0 ? '' : 'requests an hour']]), onpointerleave: untip }))); });
  return h('section', { class: 'card' }, h('div', { class: 'head' }, h('h2', {}, 'Busy hours'), h('span', { class: 'sub small' }, `Average requests an hour; darkest is ${big(max)}`)), g);
}
function pulse(bars) {
  const W = 480, H = 150, max = Math.max(4, ...bars.map(b => b.req)), bw = W / bars.length;
  const svg = h('svg', { class: 'chart', viewBox: `0 0 ${W} ${H + 18}`, role: 'img', 'aria-label': 'Requests each second over the last two minutes' });
  svg.append(h('line', { x1: 0, x2: W, y1: H, y2: H, stroke: 'var(--axis)' }));
  bars.forEach((b, i) => {
    const y = b.req / max * (H - 16), e = b.err / max * (H - 16);
    if (b.req) svg.append(h('rect', { x: i * bw + .5, width: bw - 1, y: H - y + e, height: y - e, class: 'f2' }));
    if (b.err) svg.append(h('rect', { x: i * bw + .5, width: bw - 1, y: H - y, height: e, class: 'f4' }));
  });
  const hit = h('rect', { width: W, height: H, fill: 'transparent', onpointermove: e => { const r = svg.getBoundingClientRect(), b = bars[Math.min(bars.length - 1, Math.max(0, Math.floor((e.clientX - r.left) / r.width * bars.length)))]; tip(e, fSec.format(b.t), [[b.req, 'requests', 'f2'], [b.err, 'errors', 'f4']]); }, onpointerleave: untip });
  svg.append(h('text', { x: 0, y: 11 }, 'Peak ' + max + ' a second'), h('text', { x: 0, y: H + 14 }, '2 minutes ago'), h('text', { x: W, y: H + 14, 'text-anchor': 'end' }, 'now'), hit);
  return svg;
}
function strip(d, find) {
  const live = d.alerts.filter(a => !a.acked), R = LEVELS.map((_, i) => d.points.reduce((a, p) => a + p.risk[i], 0)), all = R.reduce((a, b) => a + b, 0);
  const box = (k, v, sub, click, quiet) => h('button', { class: `state s-${k}${quiet ? ' none' : ''}`, 'data-k': 's-' + k, onclick: click }, h('span', { class: 'big' }, icon(k), v), h('b', {}, k === 'ok' ? 'Normal' : { critical: 'Critical problems', warning: 'Issues', info: 'Risks' }[k]), h('span', { class: 'sub small' }, sub));
  return h('div', { class: 'states', role: 'group', 'aria-label': 'State of your sites' },
    ['critical', 'warning', 'info'].map(k => { const l = live.filter(a => a.severity === k), o = l.filter(a => a.open).length; return box(k, n0(l.length), l.length ? (o ? `${o} still going on` : SEV[k][1]) : 'None in this period', () => go('alerts', { severity: k }), !l.length); }),
    box('ok', all && R[0] + R[4] < all ? (Math.floor(1000 * (R[0] + R[4]) / all) / 10).toFixed(1) + '%' : all ? '100%' : '0', all ? `${big(R[0] + R[4])} of ${big(all)} requests are OK` : 'No requests', () => find({ level: 'ok' })));
}
function safety(d, find) {
  const R = LEVELS.map((_, i) => d.points.reduce((a, p) => a + p.risk[i], 0));
  return h('div', { class: 'legend rate' }, h('span', {}, 'Requests by rating:'), LEVELS.map(([k, n], i) => h('button', { class: 'chip', 'data-k': 'l-' + k, onclick: () => find({ level: k }) }, level(i), h('b', {}, big(R[i])))));
}
function draw() {
  const { view, p } = route();
  if (view !== 'overview' || !sum) return;
  const d = sum, t = d.totals, b = d.before, V = $('#view'), f = document.activeElement, keep = V.contains(f) && f.dataset ? f.dataset.k : null;
  const find = q => go('requests', { ...q, from: p.get('from'), to: p.get('to') });
  const rate = (x, k) => x && x.req ? 100 * x[k] / x.req : null;
  const open = d.alerts.filter(a => a.open && !a.acked && a.severity !== 'info').sort((x, y) => RANK[x.severity] - RANK[y.severity]);
  const liveBox = S.live && !p.get('from') ? h('section', { class: 'card' }, h('div', { class: 'head' }, h('h2', {}, 'Right now'), h('span', { class: 'sub small' }, 'Requests a second, with errors on top')), h('div', { class: 'livegrid' }, h('div', { id: 'pulse' }), h('div', { class: 'feed scroll' }, h('table', {}, h('tbody', { id: 'feed' }))))) : null;
  V.replaceChildren(...[
    strip(d, find),
    ...open.slice(0, 3).map(a => h('section', { class: 'card banner ' + a.severity }, sev(a.severity), h('div', {}, h('b', {}, a.title), h('div', { class: 'sub' }, a.detail)), h('button', { onclick: () => go('alerts', { focus: a.id }) }, 'View alert'))),
    h('div', { class: 'tiles' },
      tile('Requests', big(t.req), t.req, b && b.req),
      tile('Visitors', big(t.visitors), t.visitors, b && b.visitors),
      tile('Bandwidth', bytes(t.bytes), t.bytes, b && b.bytes),
      tile('Client errors (4xx)', pct(t.e4, t.req), rate(t, 'e4'), rate(b, 'e4'), false),
      tile('Server errors (5xx)', pct(t.e5, t.req), rate(t, 'e5'), rate(b, 'e5'), false),
      t.p95 ? tile('Response time (p95)', ms(t.p95), t.p95, b && b.p95, false) : null,
      tile('Suspicious requests', big(t.attack + t.odd), t.attack + t.odd, b && b.attack + b.odd, false)),
    h('section', { class: 'card' }, h('div', { class: 'head' },
      h('div', { class: 'seg', role: 'group', 'aria-label': 'Measure' }, Object.entries(METRICS).filter(([k]) => k !== 'p95' || t.p95).map(([k, m]) => h('button', { 'data-k': 'm-' + k, 'aria-pressed': String(k === metric), onclick: () => { metric = k; draw(); } }, m.name))),
      h('span', { class: 'sub small' }, `For each ${stepName(d.step)}. Drag across the chart to zoom in.`),
      h('div', { class: 'right' }, metric === 'safety' && !asTable && h('button', { 'data-k': 'hok', 'aria-pressed': String(hideOK), onclick: () => { hideOK = !hideOK; draw(); } }, hideOK ? 'Show OK requests too' : 'Leave out OK requests'), h('button', { 'data-k': 'tbl', 'aria-pressed': String(asTable), onclick: () => { asTable = !asTable; draw(); } }, asTable ? 'Show chart' : 'Show as table'))), asTable ? chartTable(d) : chart(d), safety(d, find)),
    liveBox,
    h('div', { class: 'grid2' },
      ranking('Pages', 'paths', d.paths, 'Page', [['Requests', r => r.req], ['Errors', r => r.e4 + r.e5, (v, r) => v ? pct(v, r.req) : '']], r => find({ path: r.name })),
      ranking('Clients', 'clients', d.clients, 'Address', [['Requests', r => r.req], ['Refused', r => r.e4, v => v ? n0(v) : ''], ['Attacks', r => r.attack, v => v ? n0(v) : '']], r => find({ ip: r.name }), null, r => level(r.level, true)),
      d.countries.some(r => r.country) && ranking('Countries', 'countries', d.countries, 'Country', [['Requests', r => r.req], ['Share', r => r.req, v => pct(v, d.countries.reduce((a, r) => a + r.req, 0))], ['Attacks', r => r.attack, v => v ? h('span', { class: 'tag bad' }, n0(v)) : '']], r => find({ country: r.name }), countryNote(d)),
      ranking('Suspicious requests', 'threats', d.threats, 'Kind', [['Requests', r => r.req]], r => find({ threat: r.name })),
      ranking('Pages with server errors', 'failing', d.failing, 'Page', [['5xx', r => r.e5], ['Of its requests', r => r.e5, (v, r) => pct(v, r.req)]], r => find({ path: r.name, status: '5xx' })),
      ranking('Slowest pages', 'slow', d.slow, 'Page', [['Average', r => r.avgMs, ms], ['Requests', r => r.req]], r => find({ path: r.name })),
      ranking('Referrers', 'refs', d.refs, 'Site', [['Requests', r => r.req]]),
      ranking('Browsers and bots', 'agents', d.agents, 'Name', [['Requests', r => r.req]]),
      ranking('Status codes', 'codes', d.codes, 'Code', [['Requests', r => r.req]], r => find({ status: r.name })),
      ranking('Request methods', 'methods', d.methods, 'Method', [['Requests', r => r.req]], r => find({ method: r.name })),
      d.hosts.length > 1 ? ranking('Host names', 'hosts', d.hosts, 'Host', [['Requests', r => r.req]]) : null,
      heat(d))].filter(Boolean));
  if (keep) V.querySelector(`[data-k="${keep}"]`)?.focus();
  liveNodes = liveBox && { pulse: $('#pulse'), feed: $('#feed') };
  if (liveNodes && lastLive) paintLive(lastLive, true);
}
let lastLive = null, feed = [];
function paintLive(m, again) {
  if (!again) { feed = m.requests.concat(feed).slice(0, 40); }
  if (!liveNodes) return;
  liveNodes.pulse.replaceChildren(pulse(m.pulse));
  liveNodes.feed.replaceChildren(...feed.slice(0, 7).map(r => h('tr', { class: 'lv' + r.level }, h('td', {}, level(r.level, true)), h('td', { class: 'sub' }, fSec.format(r.t)), h('td', {}, h('button', { class: 'link', onclick: () => go('requests', { ip: r.ip }) }, r.ip)), h('td', { class: 'sub' }, h('span', { class: 'cut land' }, r.country)), h('td', { class: 'n' }, h('span', { class: 'tag' + (r.status >= 500 ? ' bad' : '') }, String(r.status).padStart(3, '0'))), h('td', { class: 'name' }, h('span', { class: 'cut' }, r.method + ' ' + r.path)))));
}

// ---- alerts ----
const ONCE = ['config', 'assembly', 'list', 'log', 'habit']; // moments, not periods
function alertItem(a, focus) {
  if (a.kind === 'habit') a = { ...a, last: a.start };
  const q = { from: a.start - 6e4, to: a.last + 12e4, source: a.source };
  if (a.client && !a.client.includes(' ')) q.ip = a.client; else if (a.path) q.path = a.path;
  if (a.metric === 'error5_pct') q.status = '5xx';
  if (a.kind === 'blacklist') q.level = 'blacklisted';
  if (a.kind === 'pair') { delete q.ip; q.threat = 'pair'; q.from = a.start - 6e5; }
  if (a.kind === 'unreadable') q.method = 'UNREADABLE';
  if (a.kind === 'attacks') q.threat = 'any';
  if (a.kind === 'query') q.threat = 'query';
  if (a.kind === 'technology') q.threat = 'technology';
  if (a.kind === 'security' && a.title.startsWith('Connection')) q.threat = 'security';
  const el = h('article', { class: 'alert e-' + a.severity + (a.acked ? ' done' : ''), id: 'a-' + a.id }, h('div', {}, sev(a.severity), a.open && h('div', {}, h('span', { class: 'tag bad' }, 'Ongoing'))),
    h('div', {}, h('h3', {}, a.title), h('div', { class: 'sub small' }, ONCE.includes(a.kind) ? fFull.format(a.start) : `${fFull.format(a.start)}, ${a.open ? 'for ' : 'lasted '}${dur(a)}`, S.sources.length > 1 ? `, ${a.sourceName}` : ''), h('p', {}, a.detail), a.places && h('p', {}, h('b', {}, 'Where: '), a.places.map(x => x.address + ' is in ' + x.country).join(', '), '.'), a.evidence.length > 0 && h('ul', {}, a.evidence.map(x => h('li', {}, x))), a.advice && h('p', {}, h('b', {}, 'What to do: '), a.advice)),
    // Every button has its own place in two columns, so it is in the same spot on each alert.
    h('div', { class: 'acts' },
      h('button', { class: 'left', onclick: () => go('overview', { from: a.start - 30 * 6e4, to: a.last + 30 * 6e4, range: null }) }, 'See traffic'),
      h('button', { class: 'right', onclick: e => act(async () => { await api('ack', { id: a.id, on: !a.acked }); await refresh(); }, e.target) }, a.acked ? 'Reopen' : 'Mark as handled'),
      ['config', 'assembly', 'list'].includes(a.kind) && h('button', { class: 'left', onclick: () => go(a.kind === 'list' && !/^(Settings|Dashboard)/.test(a.sourceName) ? 'lists' : 'configs') }, 'See history'),
      a.kind === 'log' && h('button', { class: 'left', onclick: () => go('sources') }, 'See sources'),
      !['drop', 'config', 'assembly', 'list', 'log'].includes(a.kind) && h('button', { class: 'left', onclick: () => go('requests', { range: null, ...q }) }, 'See requests'),
      a.rules && a.rules.length > 0 && h('button', { class: 'right', onclick: () => go('settings', { rule: a.rules[0] }) }, 'Adjust rule'),
      a.client && !/[ /]/.test(a.client) && a.kind !== 'blacklist' && h('button', { class: 'edit left', onclick: e => act(() => enlist('black', a.client, a.title), e.target) }, 'Blacklist'),
      a.client && !a.client.includes(' ') && a.kind !== 'blacklist' && sure('Whitelist', 'Ignore everything it does, for ever?', () => enlist('white', a.client, 'was: ' + a.title), 'right'),
      quietable(a) && h('select', { class: 'edit both', 'aria-label': 'Silence this for ' + a.client, onchange: e => act(async () => { const days = Number(e.target.value); if (!days) return; await api('silence', { rules: a.rules, ip: a.client, days }); toast(`No more alerts of this kind about ${a.client} for ${days === 1 ? '1 day' : days + ' days'}. Anything else it does is still reported. You can end this under Lists.`); await refresh(); }, e.target) }, h('option', { value: '' }, 'Silence this for…'), [1, 7, 30, 90].map(d => h('option', { value: d }, d === 1 ? '1 day' : d + ' days')))));
  if (focus === a.id) { el.style.background = 'var(--wash)'; }
  return el;
}
// Some rules are about one address, and only those can be silent for it.
const quietable = a => a.client && !/[ /]/.test(a.client) && choices && a.rules.length > 0 && a.rules.every(r => choices.rules.some(c => c.id === r && c.client));
// A button that asks once more before it acts.
function sure(label, ask, fn, place = '') {
  return h('button', { class: 'edit ' + place, onclick: e => { const b = e.target; if (b.dataset.sure) return act(fn, b); b.dataset.sure = 1; b.textContent = ask; setTimeout(() => { delete b.dataset.sure; b.textContent = label; }, 4000); } }, label);
}
async function enlist(list, ip, why) {
  await api('lists', { list, action: 'add', entry: ip + ' # ' + (why || 'added from the requests') });
  toast(list === 'white' ? `${ip} is on your whitelist. Its requests stay in the log but raise no more alerts.` : `${ip} is on your blacklist. The monitor marks it; Recommendations shows how to make your server refuse it.`);
  await refresh();
}
async function alertsView(p) {
  const focus = p.get('focus'), q = spanQuery(p);
  if (focus) q.delete('last');
  const [all] = await Promise.all([api('alerts?' + q), getChoices()]);
  const want = p.get('severity'), left = all.filter(a => showAcked || !a.acked);
  const l = all.filter(a => !want || a.severity === want || a.id === focus).filter(a => showAcked || !a.acked || a.id === focus), done = all.length - all.filter(a => !a.acked).length, V = $('#view');
  const chips = h('div', { class: 'seg', role: 'group', 'aria-label': 'Severity' }, h('button', { 'aria-pressed': String(!want), onclick: () => go('alerts', { severity: null, ...(focus ? {} : {}) }) }, `All ${left.length}`), Object.keys(RANK).map(k => h('button', { 'aria-pressed': String(want === k), onclick: () => go('alerts', { severity: k }) }, sev(k, `${SEV[k][0]} ${left.filter(a => a.severity === k).length}`))));
  const y = scrollY, first = !V.querySelector('.alert');
  V.replaceChildren(h('section', { class: 'card' }, h('div', { class: 'head' }, h('h2', {}, l.length === 1 ? '1 alert' : `${l.length} alerts`), chips,
    h('div', { class: 'right' }, done > 0 && h('button', { onclick: () => { showAcked = !showAcked; refresh(); } }, showAcked ? 'Hide handled' : `Show ${done} handled`), all.some(a => !a.acked) && h('button', { onclick: e => act(async () => { await api('ack', { id: 'all', on: true }); await refresh(); }, e.target) }, 'Mark all as handled'))),
    l.length ? Object.keys(RANK).map(k => { const x = l.filter(a => a.severity === k); return x.length ? [h('h3', { class: 'group' }, { critical: 'Critical problems', warning: 'Issues', info: 'Risks' }[k], h('span', { class: 'sub' }, ' ' + { critical: 'Act on these first.', warning: 'Look into these.', info: 'Worth knowing; often harmless.' }[k])), x.map(a => alertItem(a, focus))] : null; }) : h('div', { class: 'empty' }, all.length ? (want && left.length ? 'No alerts of this severity.' : 'Everything in this period has been handled.') : 'No alerts in this period.')));
  if (first && focus) $('#a-' + CSS.escape(focus))?.scrollIntoView({ block: 'center' }); else scrollTo(0, y);
}

// ---- recommendations ----
const picked = {};
function adviceItem(a) {
  const code = h('div', { class: 'code' });
  const show = i => {
    const s = a.snippets[i]; picked[a.id] = i;
    code.replaceChildren(h('div', { class: 'row' }, h('div', { class: 'seg', role: 'group', 'aria-label': 'Server' }, a.snippets.map((x, j) => h('button', { 'aria-pressed': String(i === j), onclick: () => show(j) }, x.server))), h('span', { class: 'sub small' }, 'Goes in: ' + s.where)),
      h('pre', {}, s.code), h('button', { class: 'quiet', onclick: async e => { try { await navigator.clipboard.writeText(s.code); e.target.textContent = 'Copied'; } catch { toast('Copying is blocked here. Select the text instead.'); } } }, 'Copy'));
  };
  if (a.snippets.length) show(Math.min(picked[a.id] || 0, a.snippets.length - 1));
  return h('article', { class: 'advice' }, h('div', { class: 'row' }, h('h3', {}, a.title), h('span', { class: 'tag' + (a.priority === 'high' ? ' bad' : '') }, a.priority === 'high' ? 'High priority' : a.priority === 'medium' ? 'Medium' : 'Low')),
    h('p', {}, h('b', {}, 'Why: '), a.why), h('p', {}, a.how), a.caution && h('p', { class: 'sub' }, h('b', {}, 'Before you do: '), a.caution), a.snippets.length > 0 && code,
    h('div', { class: 'row', style: { marginTop: '10px' } }, a.apply && h('button', { class: 'primary edit', onclick: e => act(async () => { await api('advice', { id: a.id, action: 'apply' }); toast('Setting changed. The stored history was examined again with it.'); await refresh(); }, e.target) }, 'Apply to the monitor'),
      !a.pinned && h('button', { class: 'edit', onclick: e => act(async () => { await api('advice', { id: a.id, action: 'dismiss' }); await refresh(); }, e.target) }, 'Dismiss')));
}
async function adviceView(p) {
  const l = await api('advice?source=' + encodeURIComponent(p.get('source') || ''));
  adviceN = l.filter(a => a.priority === 'high').length; nav();
  const part = (area, title, sub) => { const x = l.filter(a => a.area === area); return h('section', { class: 'card' }, h('h2', {}, title), h('p', { class: 'sub' }, sub), x.length ? x.map(adviceItem) : h('div', { class: 'empty' }, 'Nothing to recommend here right now.')); };
  $('#view').replaceChildren(part('server', 'Web server configuration', 'Based on the last 7 days of each log. The monitor never changes your server: copy what you agree with, test it, then reload the server.'),
    part('monitor', 'Monitor settings and logging', 'Changes that let the monitor see more or raise fewer false alarms.'),
    S.settings.dismissed.length ? h('button', { class: 'quiet', onclick: e => act(async () => { await api('advice', { id: '', action: 'restore' }); await refresh(); }, e.target) }, `Bring back ${S.settings.dismissed.length} dismissed`) : '');
}

// ---- a table without an end ----
// Rows come in pages from the monitor. Only the rows near the visible part are
// in the document, and only the pages near them are in memory; the others are
// read again when somebody scrolls back. A page is kept as the place where it
// starts, its number of rows and, while it is near, the rows themselves.
const PAGE = 200, NEAR = 2, SPARE = 8, MAXROWS = 300000; // browsers cannot show much taller tables
const reached = d => d.requests.length ? d.requests[d.requests.length - 1].t : d.from;
function endless({ cols, label, first, load, draw, onmove }) {
  const pages = [{ after: '', start: 0, n: first.requests.length, rows: first.requests, next: first.next, back: reached(first) }];
  const live = new Map(), open = new Map(), busy = new Set(); // by row, by row, by page
  let H = 50, failed = '', queued = false;
  const gap = () => { const td = h('td', { colspan: cols.length }); return [h('tr', { class: 'gap', 'aria-hidden': 'true' }, td), td]; };
  const [top, topTd] = gap(), [low, lowTd] = gap(), note = h('div', { role: 'status' }), end = h('tr', { class: 'end' }, h('td', { colspan: cols.length }, note));
  const body = h('tbody', {}, top, low, end), head = h('thead', {}, h('tr', {}, cols.map(([n, w, c]) => h('th', { scope: 'col', class: c, style: w ? { width: w + 'px' } : null }, n))));
  const box = h('div', { class: 'endless', tabindex: 0, role: 'region', 'aria-label': label, onscroll: soon }, h('table', { 'aria-rowcount': first.partial ? -1 : first.matched + 1 }, head, body));
  const last = () => pages[pages.length - 1], count = () => last().start + last().n;
  // Every closed row is H high; an open one adds what its details need.
  const y = i => { let v = i * H; for (const [j, x] of open) if (j < i) v += x; return v; };
  const at = v => { let a = 0, b = count(); while (a < b) { const m = (a + b) >> 1; if (y(m + 1) <= v) a = m + 1; else b = m; } return a; };
  const pageOf = i => { let a = 0, b = pages.length - 1; while (a < b) { const m = (a + b + 1) >> 1; if (pages[m].start <= i) a = m; else b = m - 1; } return a; };
  function soon() { if (!queued) { queued = true; requestAnimationFrame(() => { queued = false; paint(); }); } }
  function make(i, r) {
    const tr = r ? h('tr', { class: 'lv' + r.level + ' row1', 'aria-rowindex': i + 2 }, draw(r).map((c, k) => h('td', { class: cols[k][2] }, c))) : h('tr', { class: 'row1 wait', 'aria-rowindex': i + 2 }, h('td', { colspan: cols.length }, 'Loading…'));
    const d = r && tr.querySelector('details');
    if (d) { d.open = open.has(i); d.addEventListener('toggle', () => { d.open ? open.set(i, open.get(i) || 0) : open.delete(i); soon(); }); }
    return { tr, r };
  }
  async function fetchPage(k) {
    const pg = pages[k];
    if (busy.has(pg)) return;
    busy.add(pg);
    try {
      const d = await load(pg.after);
      pg.rows = d.requests; pg.back = reached(d); failed = '';
      // Entries that came in late can move the later pages. Forget those.
      if (pg.n !== d.requests.length || pg.next !== d.next) { pg.n = d.requests.length; pg.next = d.next; if (pages[k] === pg) pages.length = k + 1; }
    } catch (e) { failed = e.message; if (!pg.n && pages[k] === pg && k > 0) pages.length = k; }
    busy.delete(pg); soon();
  }
  function paint() {
    if (!box.isConnected) return;
    const n = count(), v = Math.max(0, box.scrollTop), a = Math.max(0, at(v) - SPARE), b = Math.min(n, at(v + box.clientHeight) + 1 + SPARE);
    for (const [i, x] of live) if (i < a || i >= b) { if (x.tr.contains(document.activeElement)) box.focus({ preventScroll: true }); x.tr.remove(); live.delete(i); }
    const pa = pageOf(a), pb = pageOf(Math.max(a, b - 1));
    let ref = top;
    for (let i = a; i < b; i++) {
      const pg = pages[pageOf(i)], r = pg.rows && pg.rows[i - pg.start];
      let x = live.get(i);
      if (!x || x.r !== r) { x?.tr.remove(); live.set(i, x = make(i, r)); }
      if (ref.nextSibling !== x.tr) ref.after(x.tr);
      ref = x.tr;
    }
    // Measure what is there; text size and zoom change it.
    let again = false;
    for (const [i, x] of live) if (!open.has(i)) { const m = x.tr.getBoundingClientRect().height; if (m && Math.abs(m - H) > .05) { H = m; again = true; } break; }
    for (const [i, x] of live) if (open.has(i) && x.r) { const m = x.tr.getBoundingClientRect().height - H; if (Math.abs(m - open.get(i)) > .5) { open.set(i, m); again = true; } }
    topTd.style.height = y(a) + 'px'; lowTd.style.height = y(n) - y(b) + 'px'; top.hidden = !a; low.hidden = b >= n;
    pages.forEach((pg, k) => { if (k < pa - NEAR || k > pb + NEAR) pg.rows = null; });
    for (let k = Math.max(0, pa - 1); k <= Math.min(pages.length - 1, pb + 1); k++) if (!pages[k].rows && !failed) fetchPage(k);
    const l = last(), full = n >= MAXROWS;
    if (l.next && !full && !failed && !busy.has(l) && l.rows && b > n - PAGE / 2) { pages.push({ after: l.next, start: n, n: 0, rows: null, next: '', back: l.back }); fetchPage(pages.length - 1); }
    note.replaceChildren(...(failed ? [failed + ' ', h('button', { onclick: () => { failed = ''; soon(); } }, 'Try again')]
      : full ? [`These are the newest ${n0(n)}. Choose an earlier period to see older ones.`]
      : last().next || busy.has(last()) ? ['Loading older requests, back to ' + fFull.format(last().back) + ' so far…'] : [`That is all: ${n === 1 ? '1 request' : n0(n) + ' requests'}.`]));
    onmove(at(v), Math.min(n, at(v + box.clientHeight - head.offsetHeight) + 1), n);
    if (again) soon();
  }
  new ResizeObserver(soon).observe(box);
  return { box, paint, first: () => { box.scrollTop = 0; box.focus({ preventScroll: true }); } };
}

// ---- requests ----
const THREATS = [['', 'All requests'], ['any', 'Anything suspicious'], ['sqli', 'SQL injection'], ['xss', 'Cross-site scripting'], ['traversal', 'Path traversal'], ['rce', 'Command or code injection'], ['probe', 'Sensitive file probe'], ['tool', 'Attack tool'], ['query', 'Unusual query'], ['method', 'Unusual method'], ['security', 'Security change'], ['technology', 'Technology mismatch'], ['pair', 'Paired addresses'], ['login', 'Login attempts']];
let reqGen = 0, choices = null;
const getChoices = async () => choices ||= await api('choices');
function lands(v) {
  const l = h('datalist', { id: 'lands' });
  getChoices().then(c => l.append(...c.countries.map(n => h('option', { value: n })))).catch(() => { });
  return [h('input', { name: 'country', list: 'lands', placeholder: 'Country', 'aria-label': 'Country', value: v || '', style: { width: '150px' } }), l];
}
const WHY = r => r.level === 5 ? 'Ignored by your settings: a detection rule that is switched off, or that leaves out this page, would have marked it.' : r.level === 4 ? 'Whitelisted: this server is on your whitelist, so nothing it does raises an alert.' : r.level === 3 ? `Blacklisted: this address is on ${r.list}.`
  : r.level === 2 ? (r.threat.some(t => t !== 'Login attempt') ? 'Suspicious: the request itself stands out.' : 'Suspicious: part of the activity behind an alert.')
  : r.level === 1 ? `Potentially suspicious: this request looks ordinary, but its address also sent suspicious traffic within ${S.settings.suspectHours} hours of it.` : '';
async function requestsView(p) {
  const gen = ++reqGen, V = $('#view'), q = spanQuery(p), F = ['ip', 'country', 'path', 'status', 'method', 'q', 'threat', 'level'];
  for (const k of F) if (p.get(k)) q.set(k, p.get(k));
  const lv = p.get('level') || '';
  const th = THREATS.find(t => t[0] === p.get('threat') || t[1] === p.get('threat'));
  const inp = (k, ph, w) => h('input', { name: k, placeholder: ph, 'aria-label': ph, value: p.get(k) || '', style: { width: w } });
  const form = h('form', { class: 'row', onsubmit: e => { e.preventDefault(); const o = Object.fromEntries(new FormData(e.target)); if (lv) o.level = lv; go('requests', o); } },
    inp('ip', 'Address or range', '170px'), lands(p.get('country')), inp('path', 'Exact page', '190px'), inp('status', 'Status, e.g. 404 or 5xx', '180px'), inp('method', 'Method', '90px'), inp('q', 'Text in address, browser, referrer', '250px'),
    h('select', { name: 'threat', 'aria-label': 'Kind', onchange: e => e.target.form.requestSubmit() }, THREATS.map(t => h('option', { value: t[0], selected: t === th }, t[1]))), h('button', { class: 'primary' }, 'Search'),
    F.some(k => p.get(k)) && h('button', { type: 'button', onclick: () => go('requests', {}) }, 'Clear'));
  const res = h('div'); V.replaceChildren(h('section', { class: 'card' }, form), res);
  res.append(h('div', { class: 'empty' }, 'Searching…'));
  const d = await api(`requests?${q}&limit=${PAGE}`);
  const keepF = () => Object.fromEntries(F.map(k => [k, p.get(k)]));
  const rated = h('div', { class: 'legend rate' }, h('button', { class: 'chip', 'aria-pressed': String(!lv), onclick: () => go('requests', { ...keepF(), level: null }) }, 'All ratings'), LEVELS.map(([k, n], i) => h('button', { class: 'chip', 'aria-pressed': String(lv === k), onclick: () => go('requests', { ...keepF(), level: lv === k ? null : k }) }, level(i), h('b', {}, n0(d.levels[i]) + (d.partial ? '+' : '')))));
  if (gen !== reqGen) return;
  q.set('limit', PAGE);
  const pos = h('span', { class: 'sub small' }), up = h('button', { class: 'quiet', hidden: true, onclick: () => list.first() }, 'Back to newest');
  const details = r => h('div', { class: 'small', style: { overflowWrap: 'anywhere', padding: '4px 0 6px' } },
    [['Full request', r.method + ' ' + r.uri], ['Rating', WHY(r)], ['Why it stands out', r.note], ['User', r.user], ['Browser', r.ua], ['Came from', r.ref], ['Host', r.host], ['Encryption', r.tls], ['Site', S.sources.length > 1 ? r.source : '']].filter(x => x[1]).map(x => h('div', {}, h('span', { class: 'sub' }, x[0] + ': '), x[1])),
    (r.level < 3 || r.level === 5) && h('div', { class: 'row edits' }, h('button', { onclick: e => act(() => enlist('black', r.ip), e.target) }, 'Blacklist ' + r.ip), sure('Whitelist ' + r.ip, 'Ignore ' + r.ip + ' from now on?', () => enlist('white', r.ip))), (r.level === 3 || r.level === 4) && h('button', { class: 'quiet', onclick: () => go('lists') }, 'Open Lists'));
  const list = d.requests.length > 0 && endless({
    label: 'Requests, newest first', first: d, load: after => api(`requests?${q}&after=${encodeURIComponent(after)}`),
    cols: [['Rating', 186], ['Time', 136], ['Address', 158], ['Status', 62, 'n'], ['Request', 0, 'name'], ['Sent', 80, 'n'], ['Time taken', 92, 'n']],
    draw: r => [level(r.level), h('span', { class: 'cut' }, fExact.format(r.t)), [h('button', { class: 'link cut', title: r.ip, onclick: () => go('requests', { ip: r.ip }) }, r.ip), h('div', { class: 'sub small cut' }, [r.country, r.user].filter(Boolean).join(', ') || '\u00a0')],
      h('span', { class: 'tag' + (r.status >= 500 ? ' bad' : '') }, String(r.status).padStart(3, '0')),
      // The details are only built when somebody opens them.
      h('details', { ontoggle: e => { const t = e.target; if (t.open && t.children.length < 2) t.append(details(r)); } }, h('summary', { class: 'mono cut' }, r.method + ' ' + r.uri.slice(0, 400), r.threat.map(t => [' ', h('span', { class: 'tag bad' }, t)]))), bytes(r.bytes), r.ms < 0 ? '' : ms(r.ms)],
    onmove: (a, b, n) => { const s = `${n0(a + 1)} to ${n0(b)}`; if (pos.textContent !== s) pos.textContent = s; up.hidden = a < 20; },
  });
  const csv = new URLSearchParams(q); csv.delete('limit'); csv.set('format', 'csv');
  res.replaceChildren(h('section', { class: 'card' }, h('div', { class: 'head' }, h('h2', {}, d.partial ? `More than ${n0(d.matched)} requests` : d.matched === 1 ? '1 request' : `${n0(d.matched)} requests`), pos, up,
    list && h('div', { class: 'right' }, h('a', { href: 'api/requests?' + csv, download: 'requests.csv' }, 'Download as CSV'))), rated,
    list ? list.box : h('div', { class: 'empty' }, d.next ? 'Nothing found yet. The search stopped after a few seconds; choose a shorter or earlier period.' : 'No stored request matches. Try a longer period or fewer filters.')));
  if (list) list.paint();
}

// ---- sources ----
function sourceForm() {
  const name = h('input', { value: 'My site', maxlength: 80 }), path = h('input', { placeholder: navigator.platform.startsWith('Win') ? 'C:\\inetpub\\logs\\LogFiles\\W3SVC1\\*.log' : '/var/log/nginx/access.log*', spellcheck: false }), fmt = h('input', { placeholder: 'Recognised automatically', spellcheck: false }), fwd = h('input', { type: 'checkbox', onchange: () => prox.parentElement.hidden = !fwd.checked }), prox = h('input', { placeholder: '10.0.0.0/8, 203.0.113.7', spellcheck: false }), out = h('div', { role: 'status' });
  const file = h('input', { type: 'file', multiple: true, hidden: true, onchange: () => send([...file.files]) });
  const send = async files => {
    hold = true;
    files.sort((a, b) => a.lastModified - b.lastModified); out.replaceChildren();
    for (const f of files) {
      const line = h('p', {}, `Reading ${f.name}…`); out.append(line);
      try {
        const r = await api('import?' + new URLSearchParams({ source: name.value, file: f.name, format: fmt.value, forwarded: fwd.checked, proxies: prox.value }), f, true);
        line.textContent = r.already ? `${f.name} was read before, so nothing was added.` : `${f.name}: ${n0(r.added)} requests added${r.skipped ? `, ${n0(r.skipped)} lines skipped` : ''}.`;
      } catch (e) { line.textContent = e.message; }
    }
    file.value = ''; S = await api('state'); filters(); nav(); listSources();
    out.append(h('button', { class: 'primary', onclick: () => go('overview', { range: 'all', from: null, to: null }) }, 'See the traffic'));
  };
  const drop = h('div', { class: 'drop', ondragover: e => { e.preventDefault(); drop.classList.add('over'); }, ondragleave: () => drop.classList.remove('over'), ondrop: e => { e.preventDefault(); drop.classList.remove('over'); send([...e.dataTransfer.files]); } },
    h('p', {}, 'Drop log files here to study past traffic. Compressed .gz and .bz2 files work too.'), h('button', { onclick: () => file.click() }, 'Choose files'), file);
  return h('section', { class: 'card' }, h('div', { class: 'head' }, h('h2', {}, 'Add logs')), h('div', { class: 'form' },
    h('label', {}, 'Site name', name, h('span', { class: 'hint' }, 'Use one name for each web site. Its live log and older files belong together under one name.')),
    h('label', {}, 'Follow a log on this computer', h('div', { class: 'row' }, h('span', { style: { flex: 1, display: 'grid', minWidth: '220px' } }, path), h('button', { class: 'primary', onclick: e => act(async () => { await api('sources', { action: 'follow', name: name.value, path: path.value, format: fmt.value, forwarded: fwd.checked, proxies: prox.value }); path.value = ''; toast('Following. Existing entries are read first.'); S = await api('state'); filters(); listSources(); }, e.target) }, 'Follow')), h('span', { class: 'hint' }, 'A star matches several files, including rotated ones.')),
    drop, out,
    h('details', {}, h('summary', {}, 'More options'), h('div', { class: 'form', style: { marginTop: '10px' } }, h('label', {}, 'Log format', fmt, h('span', { class: 'hint' }, 'Only for custom formats: paste the format string from log_format (Nginx) or LogFormat (Apache).')), h('label', { class: 'check' }, fwd, 'Behind a proxy: take the visitor address from X-Forwarded-For'), h('label', { hidden: true }, 'Addresses of your proxies', prox, h('span', { class: 'hint' }, 'Separated by commas; for a CDN, its published ranges. The header is only believed when it comes from one of these, because visitors can write anything into it. If empty, proxies on private addresses are believed.'))))));
}
function listSources() {
  const box = $('#srcs'); if (!box) return;
  box.replaceChildren(...S.sources.map(s => h('section', { class: 'card' }, h('div', { class: 'head' }, h('h2', {}, s.name), s.busy ? h('span', { class: 'tag on' }, 'Reading…') : s.paths.length ? h('span', { class: 'tag on' }, s.files === 1 ? 'Following 1 file' : `Following ${s.files} files`) : h('span', { class: 'tag' }, 'Past logs only'),
    h('div', { class: 'right' }, s.paths.length > 0 && h('button', { onclick: e => act(async () => { await api('sources', { action: 'unfollow', id: s.id }); await refresh(); }, e.target) }, 'Stop following'),
      h('button', { onclick: e => { const b = e.target; if (b.dataset.sure) act(async () => { await api('sources', { action: 'remove', id: s.id }); go('sources', { source: null }); await refresh(); }, b); else { b.dataset.sure = 1; b.textContent = 'Delete its stored history?'; setTimeout(() => { delete b.dataset.sure; b.textContent = 'Remove'; }, 4000); } } }, 'Remove'))),
    s.problem && h('p', { class: 'down' }, s.problem),
    h('p', { class: 'sub' }, `${n0(s.lines - s.skipped)} requests`, s.oldest ? `, from ${fFull.format(s.oldest)} to ${fFull.format(s.newest)}` : '', s.detected ? `. Format: ${s.detected}.` : '', s.behind ? ` Behind ${s.proxies.length ? 'your proxies ' + s.proxies.join(', ') : 'proxies on private addresses'}.` : ''),
    s.unproxied > 0 && h('p', { class: 'sub down' }, `${n0(s.unproxied)} requests came from a machine that is not one of your proxies, so their X-Forwarded-For was not believed.`),
    s.uses.length > 0 && h('p', { class: 'sub' }, 'Built with: ' + s.uses.join(', ') + '.'),
    s.asked.length > 0 && h('p', { class: 'sub' }, 'Asked for, but not used here: ' + s.asked.map(x => `${x.name} (${n0(x.req)})`).join(', ') + '.'),
    s.paths.length > 0 && h('p', { class: 'mono' }, s.paths.join(', ')),
    s.skipped > 0 && h('details', {}, h('summary', {}, `${n0(s.skipped)} lines could not be read`), h('pre', {}, s.badLine)))));
}
async function sourcesView() {
  S = await api('state');
  $('#view').replaceChildren(h('div', { id: 'srcs' }), sourceForm()); listSources();
}

// ---- whitelist and blacklist ----
function listCard(d, list, fresh) {
  const white = list === 'white', name = white ? 'whitelist' : 'blacklist', rows = white ? d.white : d.own, st = d.hashes[name];
  const post = (body, btn, say) => act(async () => { const x = await api('lists', { list, ...body }); await fresh(x); if (say) toast(say); }, btn);
  const addr = h('input', { placeholder: white ? '10.0.0.5 or 10.0.0.0/28' : '203.0.113.7 or 203.0.113.0/24', spellcheck: false, 'aria-label': `Address or range for the ${name}`, required: true }), note = h('input', { placeholder: white ? 'What is it? For example: our scanner' : 'Reason, if you like', maxlength: 200, 'aria-label': `Note for the ${name}` });
  const row = x => {
    const [a, ...n] = x.split('#'), ip = a.trim(), text = n.join('#').trim(), el = h('div', { class: 'row place' });
    const show = () => el.replaceChildren(h('span', { class: 'grow' }, h('span', {}, icon(white ? 'shield' : 'critical'), h('span', { class: 'mono' }, ip), text && h('span', { class: 'sub' }, text))), h('button', { class: 'quiet', onclick: () => go('requests', { ip }) , disabled: ip.includes('-') }, 'See requests'), h('button', { class: 'quiet', onclick: edit, 'aria-label': 'Edit ' + ip }, 'Edit'), h('button', { class: 'quiet', onclick: e => post({ action: 'remove', entry: ip }, e.target, `${ip} is off the ${name}.`), 'aria-label': 'Remove ' + ip }, 'Remove'));
    const edit = () => {
      const i = h('input', { value: ip, 'aria-label': 'Address or range', spellcheck: false, required: true }), t = h('input', { value: text, 'aria-label': 'Note', maxlength: 200 });
      el.replaceChildren(h('form', { class: 'row grow1', onsubmit: e => { e.preventDefault(); act(async () => {
        const v = i.value.trim(), entry = v + (t.value.trim() ? ' # ' + t.value.trim() : '');
        let x = await api('lists', { list, action: 'add', entry }); // first add, so a mistake loses nothing
        if (v !== ip) x = await api('lists', { list, action: 'remove', entry: ip });
        await fresh(x); toast('Changed.');
      }, e.submitter); } }, h('span', { class: 'grow' }, i), h('span', { class: 'grow' }, t), h('button', { class: 'primary' }, 'Save'), h('button', { type: 'button', onclick: show }, 'Cancel')));
      i.focus();
    };
    show(); return el;
  };
  const file = h('input', { type: 'file', hidden: true, 'aria-label': 'Blacklist file', onchange: () => file.files[0] && act(async () => { const f = file.files[0], l = await api('lists/file?' + new URLSearchParams({ file: f.name }), f, true); await fresh(); toast(`${l.name}: ${n0(l.entries)} entries in use${l.skipped ? `, ${n0(l.skipped)} lines skipped` : ''}.`); }) });
  return h('section', { class: 'card listcard ' + name, id: name }, h('div', { class: 'head' }, icon(white ? 'shield' : 'critical'), h('h2', {}, white ? 'Whitelist' : 'Blacklist'), h('span', { class: 'sub small' }, rows.length === 1 ? '1 entry' : n0(rows.length) + ' entries')),
    h('p', { class: 'sub' }, white ? 'Servers you trust, such as your own security scanner or uptime check. Their probing and unusual requests raise no alerts and do not count in any measure. They stay visible in Requests, marked as whitelisted.' : 'Addresses you never want to see. Their traffic is marked red and raises an alert. The monitor does not block anything itself; Recommendations gives you the lines for your web server.'),
    h('form', { class: 'row', onsubmit: e => { e.preventDefault(); post({ action: 'add', entry: addr.value + (note.value ? ' # ' + note.value : '') }, e.submitter, 'Added. The stored history was examined again.'); } }, h('span', { class: 'grow' }, addr), h('span', { class: 'grow' }, note), h('button', { class: 'primary' }, 'Add')),
    rows.length ? h('div', { class: 'tall entries' }, rows.map(row)) : h('div', { class: 'empty' }, 'Nothing on this list yet.'),
    st && h('p', { class: 'sub small' }, 'SHA-256: ', h('span', { class: 'mono wrap' }, st.sha256), `, recorded ${fFull.format(new Date(st.time))} as no. ${st.seq}`),
    !white && [h('h3', { class: 'group' }, 'List files'), d.files.map(f => h('div', { class: 'row place' }, h('span', {}, h('span', { class: 'mono' }, f.name), h('span', { class: f.problem ? 'down' : 'sub' }, ' ' + (f.problem || `${n0(f.entries)} entries${f.skipped ? `, ${n0(f.skipped)} lines skipped` : ''}`)), f.sha256 && h('div', { class: 'sub small mono wrap' }, f.sha256)), h('button', { class: 'quiet', onclick: e => post({ action: 'removeFile', entry: f.name }, e.target, 'Removed.') }, 'Remove'))),
      h('p', { class: 'sub small' }, 'Load a list you downloaded elsewhere: one address, range or CIDR block on each line, with or without comments. Files put into the “blacklists” folder of the monitor’s data are picked up by themselves.'), h('button', { class: 'edit', onclick: () => file.click() }, 'Add list file'), file]);
}
// Silences: one rule, one address, until a date.
function silences(fresh) {
  const now = Date.now(), l = S.settings.silences.filter(x => x.until > now), name = id => (choices.rules.find(r => r.id === id) || { name: id }).name;
  return h('section', { class: 'card' }, h('div', { class: 'head' }, h('h2', {}, 'Silenced alerts')),
    h('p', { class: 'sub' }, 'One kind of alert about one address stays silent until a date. Set this with “Silence this for…” on an alert. It hides far less than the whitelist, and it ends by itself.'),
    l.length ? l.map(x => h('div', { class: 'row place' }, h('span', { class: 'grow' }, h('span', { class: 'mono' }, x.ip), h('span', { class: 'sub' }, ` ${name(x.rule)}, until ${fFull.format(x.until)}`)), h('button', { class: 'quiet', onclick: e => act(async () => { await api('silence', { rules: [x.rule], ip: x.ip, days: 0 }); await fresh(); toast('Reported again from now on.'); }, e.target) }, 'End now'))) : h('div', { class: 'empty' }, 'Nothing is silenced.'));
}
async function listsView(d) {
  await getChoices();
  d ||= await api('lists');
  const fresh = async x => { S = await api('state'); nav(); await listsView(x); };
  const hash = x => x ? h('span', { class: 'mono', title: x }, x.slice(0, 12)) : '';
  $('#view').replaceChildren(...[h('div', { class: 'grid2 lists' }, listCard(d, 'white', fresh), listCard(d, 'black', fresh)),
    silences(fresh),
    h('p', { class: 'sub' }, 'If an address is on both lists, the narrower entry wins, and the blacklist wins a tie. Your whitelist always wins over list files.'),
    h('section', { class: 'card' }, h('div', { class: 'head' }, h('h2', {}, 'Changes to the lists'), h('span', { class: 'tag ' + (d.intact ? 'on' : 'bad') }, d.intact ? 'Hash chain intact' : 'Hash chain broken')),
      h('p', { class: 'sub' }, 'Every change is hashed, chained to the record before it and reported. If someone changes your own entries outside the monitor, that is a critical alert.'),
      d.records.length ? h('div', { class: 'scroll tall' }, table(['>No.', 'Time', 'What happened', 'List', '*Entries', 'List hash', 'Record hash'], d.records.map(r => [r.seq, h('span', { class: 'nowrap' }, fExact.format(new Date(r.time))), [h('span', { class: 'tag' + (r.outside ? ' bad' : '') }, EVENTS[r.event]), r.outside && h('div', { class: 'down small' }, 'Outside the monitor')], h('span', { class: 'nowrap' }, r.path.replace('blacklists/', '')), h('span', { class: 'wrap' }, r.note || `${n0(r.size)} entries`), hash(r.sha256), hash(r.hash)]))) : h('div', { class: 'empty' }, 'No changes yet.'))].filter(Boolean));
}

// ---- configuration files ----
const EVENTS = { watch: 'Started watching', baseline: 'First recorded', changed: 'Changed', permissions: 'Permissions changed', added: 'New file', removed: 'Removed', unreadable: 'Cannot be read', unwatch: 'Stopped watching', 'watch-app': 'Started checking', 'unwatch-app': 'Stopped checking', tampered: 'History altered', list: 'First recorded', 'list-changed': 'Changed', 'list-removed': 'Removed', 'list-restored': 'Put back', settings: 'Settings recorded', 'settings-changed': 'Settings changed', 'settings-watch': 'Settings recorded', 'settings-restored': 'Settings put back', signin: 'Failed sign-ins' };
const LOUD = ['changed', 'permissions', 'added', 'removed', 'unreadable', 'tampered', 'list-changed', 'list-removed', 'list-restored', 'settings-changed', 'settings-restored', 'signin'];
const VERDICTS = { altered: ['Altered', 'bad'], unsigned: ['Unsigned', 'bad'], selfmade: ['Own certificate', 'bad'], unknown: ['Not checked', ''], named: ['Strong name only', ''], own: ['Your own, unsigned', ''], signed: ['Signed', 'on'] };
const SIGS = { none: 'No', valid: 'Yes', broken: 'Does not match', delayed: 'Key only', unknown: 'Cannot be checked' };
function appCard(d, post) {
  const l = d.files.filter(f => f.asm && f.state !== 'removed'), n = {}, order = Object.keys(VERDICTS);
  for (const f of l) n[f.verdict] = (n[f.verdict] || 0) + 1;
  l.sort((a, b) => order.indexOf(a.verdict) - order.indexOf(b.verdict) || a.path.localeCompare(b.path));
  const path = h('input', { placeholder: navigator.platform.startsWith('Win') ? 'C:\\inetpub\\wwwroot\\shop' : '/var/www/shop', spellcheck: false, 'aria-label': 'Application folder' }), own = h('input', { value: d.own.join(', '), placeholder: 'Shop.*.dll', spellcheck: false, 'aria-label': 'Your own files' });
  return h('section', { class: 'card' }, h('div', { class: 'head' }, h('h2', {}, 'Assemblies in the application folder'), order.filter(k => n[k]).map(k => h('span', { class: 'tag ' + VERDICTS[k][1] }, `${n0(n[k])} ${VERDICTS[k][0].toLowerCase()}`))),
    h('p', { class: 'sub' }, 'Checks every .dll and .exe for a publisher signature (Authenticode) and, for .NET, a strong name. New, changed and altered files raise an alert and go into the same history.'),
    d.apps.map(p => h('div', { class: 'row place' }, h('span', { class: 'mono' }, p), h('button', { class: 'quiet', onclick: e => post('unwatch', p, e.target, null, { app: true }) }, 'Stop checking'))),
    h('form', { class: 'row', onsubmit: e => { e.preventDefault(); post('watch', path.value, e.submitter, null, { app: true }); } }, h('span', { class: 'grow' }, path), h('button', { class: 'primary' }, 'Check folder')),
    d.apps.length > 0 && h('form', { class: 'row own', onsubmit: e => { e.preventDefault(); post('own', '', e.submitter, 'Saved.', { own: own.value.split(',') }); } }, h('label', { class: 'grow' }, h('span', { class: 'sub small' }, 'Your own files that are normally unsigned, separated by commas. They stop raising alerts for being unsigned, so be specific: an intruder could pick a matching name.'), own), h('button', {}, 'Save names')),
    l.length > 0 && h('div', { class: 'scroll tall' }, table(['*File', 'Result', 'Publisher signature', 'Signed by', 'Strong name', 'Version'], l.slice(0, 1000).map(f => [h('span', { class: 'mono cut', title: f.path }, f.path), h('span', { class: 'tag nowrap ' + VERDICTS[f.verdict][1] }, VERDICTS[f.verdict][0]), SIGS[f.asm.authenticode], f.asm.signer ? f.asm.signer + (f.asm.selfSigned ? ' (own certificate)' : '') : '', f.asm.net ? SIGS[f.asm.strongName] : 'Not .NET', f.asm.version || '']))),
    l.length > 0 && h('p', { class: 'sub small' }, '“Yes” means the file is exactly what the signer signed. The monitor does not check whether the signer’s certificate is trusted or was withdrawn. A strong name only identifies a file; anyone can make one.'));
}
async function configsView(d) {
  d ||= await api('configs');
  const V = $('#view'), path = h('input', { placeholder: navigator.platform.startsWith('Win') ? 'C:\\inetpub\\wwwroot' : '/etc/nginx', spellcheck: false, 'aria-label': 'File, pattern or folder' });
  const post = (action, p, btn, say, more) => act(async () => { const x = await api('configs', { action, path: p, ...more }); S = await api('state'); nav(); await configsView(x); if (say) toast(say); }, btn);
  const plain = d.files.filter(f => !f.asm);
  const hash = x => x ? h('span', { class: 'mono', title: x }, x.slice(0, 12)) : '', ok = !d.chain.breaks.length;
  const t = s => { const x = new Date(s); return h('span', { class: 'nowrap' }, fExact.format(x)); };
  V.replaceChildren(...[
    h('section', { class: 'card' }, h('div', { class: 'head' }, h('h2', {}, 'Watched places'), d.paths.length > 0 && h('div', { class: 'right' }, h('span', { class: 'sub small' }, d.checked ? 'Checked ' + fSec.format(d.checked) : ''), h('button', { onclick: e => post('check', '', e.target, 'Checked just now.') }, 'Check now'))),
      h('p', { class: 'sub' }, 'The monitor compares these files about four times a minute. A change raises an alert and adds a record to the history below. Only hashes are kept, never the content.'),
      d.problem && h('p', { class: 'down' }, d.problem),
      d.paths.map(p => h('div', { class: 'row place' }, h('span', { class: 'mono' }, p), h('button', { class: 'quiet', onclick: e => post('unwatch', p, e.target) }, 'Stop watching'))),
      h('form', { class: 'row', onsubmit: e => { e.preventDefault(); post('watch', path.value, e.submitter); } }, h('span', { class: 'grow' }, path), h('button', { class: 'primary' }, 'Watch')),
      h('p', { class: 'sub small' }, 'A file, a pattern such as /etc/nginx/*.conf, or a folder. In a folder, everything that looks like configuration is included, with its subfolders.'),
      d.suggest.length > 0 && h('div', { class: 'row' }, h('span', { class: 'sub' }, 'Found on this computer:'), d.suggest.map(p => h('button', { onclick: e => post('watch', p, e.target) }, 'Watch ' + p)))),
    appCard(d, post),
    d.chain.records > 0 && h('section', { class: 'card' }, h('div', { class: 'head' }, h('h2', {}, 'Hash chain'), h('span', { class: 'tag ' + (ok ? 'on' : 'bad') }, ok ? 'Intact' : 'Broken')),
      ok ? h('p', {}, `All ${n0(d.chain.records)} records were recalculated and follow from each other.`) : [h('p', { class: 'down' }, 'The history was altered outside the monitor:'), h('ul', {}, d.chain.breaks.map(b => h('li', {}, b)))],
      h('p', {}, 'Latest hash: ', h('span', { class: 'mono wrap' }, d.chain.head)),
      h('p', { class: 'sub' }, 'Each record contains the hash of the one before, so an old record cannot be edited or removed unnoticed. Someone who controls this computer could rebuild the whole chain, so note the latest hash somewhere else now and then. If the history no longer contains a hash you noted, it was replaced.'),
      h('p', { class: 'sub small' }, 'File: ', h('span', { class: 'mono wrap' }, d.file))),
    plain.length > 0 && h('section', { class: 'card' }, h('div', { class: 'head' }, h('h2', {}, plain.length === 1 ? '1 configuration file' : `${n0(plain.length)} configuration files`)), h('div', { class: 'scroll tall' }, table(['*File', 'Last change', 'SHA-256', '>Size', 'Permissions'],
      plain.slice(0, 500).map(f => [h('span', { class: 'mono cut', title: f.path }, f.state !== 'ok' && [h('span', { class: 'tag bad' }, f.state === 'removed' ? 'Removed' : 'Cannot be read'), ' '], f.path), f.changed ? t(f.changed) : h('span', { class: 'sub' }, 'None'), hash(f.sha256), bytes(f.size), h('span', { class: 'mono' }, f.mode)])))),
    d.records.length > 0 && h('section', { class: 'card' }, h('div', { class: 'head' }, h('h2', {}, 'History'), d.chain.records > d.records.length && h('span', { class: 'sub small' }, `Newest ${d.records.length} of ${n0(d.chain.records)}`)), h('div', { class: 'scroll tall' }, table(['>No.', 'Time', 'What happened', '*File', 'File hash', 'Record hash'],
      d.records.map(r => [r.seq, t(r.time), h('span', { class: 'tag' + (LOUD.includes(r.event) ? ' bad' : '') }, EVENTS[r.event] || r.event), h('span', { class: 'mono cut', title: r.path + (r.note ? ': ' + r.note : '') }, r.path + (r.note ? ': ' + r.note : '')), hash(r.sha256), hash(r.hash)]))))].filter(Boolean));
}

// ---- settings ----
const NUMS = [['attackHits', 'Attack requests', 'From one address in 5 minutes. The attack rules share this limit. One injection or file read that got an answer is always reported.'], ['slowHits', 'Attack requests in a day', 'From one address in 24 hours, for attackers who take their time.'], ['suspectHours', 'Hours an address stays suspect', 'Its ordinary requests this long before and after suspicious ones are rated potentially suspicious. 0 means the same hour only.'], ['retentionDays', 'Days to keep', 'Older traffic is deleted from the monitor. Your log files are not touched.']];
const MNAMES = { requests: 'Requests a minute', visitors: 'Visitors a minute', bytes: 'MB sent a minute', error4_pct: '4xx, % of requests', error5_pct: '5xx, % of requests', p95_ms: 'Response time, 95th pct. (ms)', logins: 'Login attempts a minute', attacks: 'Attack requests a minute', odd_queries: 'Unusual queries a minute', wrong_tech: 'Technology mismatches a minute', nonget_pct: 'Not GET, % of requests' };
async function settingsView(p) {
  S = await api('state');
  const s = structuredClone(S.settings), V = $('#view'), rules = h('div');
  const num = (o, k, w) => h('input', { type: 'number', min: 0, step: 'any', value: o[k], style: { width: w }, 'aria-label': k, oninput: e => o[k] = Number(e.target.value) });
  const pick = (o, k, opts, l) => h('select', { 'aria-label': l, onchange: e => o[k] = e.target.value }, opts.map(([v, n]) => h('option', { value: v, selected: o[k] === v }, n)));
  const drawRules = () => rules.replaceChildren(...s.rules.map((r, i) => h('div', { class: 'row', style: { padding: '6px 0' } }, h('input', { value: r.name, placeholder: 'Name', 'aria-label': 'Rule name', oninput: e => r.name = e.target.value }), pick(r, 'metric', S.metrics.map(m => [m, MNAMES[m]]), 'Measure'), pick(r, 'op', [['>', 'above'], ['<', 'below']], 'Comparison'), num(r, 'value', '90px'), 'for', num(r, 'minutes', '70px'), 'min', pick(r, 'severity', [['info', 'Risk'], ['warning', 'Issue'], ['critical', 'Critical']], 'Severity'), h('button', { onclick: () => { s.rules.splice(i, 1); drawRules(); } }, 'Remove'))), h('button', { onclick: () => { s.rules.push({ name: '', metric: 'requests', op: '>', value: 1000, minutes: 2, severity: 'warning' }); drawRules(); } }, 'Add rule'));
  drawRules();
  const note = h('input', { type: 'checkbox', checked: localStorage.notify === '1', onchange: async e => { if (e.target.checked && (await Notification.requestPermission()) !== 'granted') { e.target.checked = false; toast('The browser did not allow notifications.'); } localStorage.notify = e.target.checked ? '1' : '0'; } });
  const { techs, rules: catalog } = await getChoices();
  V.replaceChildren(h('section', { class: 'card' }, h('h2', {}, 'Detection'),
    h('div', { class: 'set' }, h('div', {}, h('b', {}, 'Sensitivity'), h('div', { class: 'sub small' }, 'How far from normal a measure must be. High notices more and raises more false alarms. Rules below can have their own.')), pick(s, 'sensitivity', [['low', 'Low'], ['medium', 'Medium'], ['high', 'High']], 'Sensitivity')),
    NUMS.map(([k, n, d]) => h('label', { class: 'set' }, h('div', {}, h('b', {}, n), h('div', { class: 'sub small' }, d)), num(s, k))),
    h('label', { class: 'set' }, h('div', {}, h('b', {}, 'Browser notifications'), h('div', { class: 'sub small' }, 'For new alerts while this page is open. Applies to this browser only.')), note)),
    h('section', { class: 'card' }, h('h2', {}, 'Sign-in pages'), h('p', { class: 'sub' }, 'Pages named login, signin, auth and the like are recognised. Add yours if it has another name, one on each line, such as /members/enter or /portal/*. This applies to requests read from now on.'),
      h('textarea', { rows: 2, value: s.loginPages.join('\n'), placeholder: '/members/enter', 'aria-label': 'Sign-in pages', oninput: e => s.loginPages = e.target.value.split('\n').filter(x => x.trim()) })),
    ruleCard(s, catalog, p && p.get('rule')),
    h('section', { class: 'card' }, h('h2', {}, 'Your own rules'), h('p', { class: 'sub' }, 'Raise an alert when a measure crosses a fixed limit.'), rules),
    h('section', { class: 'card' }, h('h2', {}, 'Technology'), h('p', { class: 'sub' }, 'The monitor works out what your sites are built with from the pages they serve; Sources shows the result. Tick anything it should also accept. This applies to requests read from now on.'),
      h('div', { class: 'checks' }, techs.map(t => h('label', {}, h('input', { type: 'checkbox', checked: s.stack.includes(t.key), onchange: e => { s.stack = s.stack.filter(k => k !== t.key); if (e.target.checked) s.stack.push(t.key); } }), t.name)))),
    h('div', { class: 'row save' }, h('button', { class: 'primary', onclick: e => act(async () => { const before = await tally(); await api('settings', s); const after = await tally(); await settingsView(); toast(`Saved, and the stored history was examined again. Alerts in the last 7 days: ${before} before, ${after} now.`); }, e.target) }, 'Save settings'), h('span', { class: 'sub small' }, `Version ${S.version}`)), countryCard());
  const at = p && p.get('rule') && $('#r-' + p.get('rule'));
  if (at) { at.scrollIntoView({ block: 'center' }); at.classList.add('found'); }
}

async function tally() {
  const l = await api('alerts?last=' + 7 * DAY), n = k => l.filter(a => a.severity === k).length;
  return `${n('critical')} critical, ${n('warning')} issues, ${n('info')} risks`;
}
// One row for each detection rule. Choices left on automatic are not stored.
function ruleCard(s, catalog, focus) {
  s.tuning ||= {};
  const pick = (l, v, opts, set) => h('select', { 'aria-label': l, onchange: e => set(e.target.value) }, opts.map(([k, n]) => h('option', { value: k, selected: k === v }, n)));
  const row = r => {
    const t = s.tuning[r.id] ||= {}, drop = r.id === 'drop', off = () => drop ? !s.dropAlerts : !!t.off, el = h('div', { class: 'rule', id: 'r-' + r.id });
    const limit = r.limit && r.limit !== 'attackHits';
    if (r.locked) return h('div', { class: 'rule', id: 'r-' + r.id }, h('span'), h('div', { class: 'about' }, h('b', {}, r.name), h('div', { class: 'sub small' }, r.about)), h('div', { class: 'knobs' }, h('span', { class: 'sub small' }, r.usual + '. Always on, because it guards the monitor itself.')));
    const draw = () => {
      const changed = t.severity || t.sensitivity || t.min || (t.except || []).length || t.off;
      el.classList.toggle('off', off());
      el.replaceChildren(h('label', { class: 'on' }, h('input', { type: 'checkbox', checked: !off(), 'aria-label': 'Use the rule ' + r.name, onchange: e => { if (drop) s.dropAlerts = e.target.checked; else t.off = !e.target.checked; draw(); } })),
        h('div', { class: 'about' }, h('b', {}, r.name), changed && h('span', { class: 'tag on' }, 'Changed'), h('div', { class: 'sub small' }, r.about),
          r.pages && h('details', { open: focus === r.id || (t.except || []).length > 0 }, h('summary', { class: 'small' }, (t.except || []).length ? `Not on ${t.except.length === 1 ? '1 page' : t.except.length + ' pages'}` : 'Leave out pages'),
            h('textarea', { rows: 2, value: (t.except || []).join('\n'), placeholder: '/search\n/api/*', 'aria-label': 'Pages without the rule ' + r.name, oninput: e => t.except = e.target.value.split('\n').filter(x => x.trim()) }), h('div', { class: 'sub small' }, 'One page on each line; /api/* covers everything below /api/. Applies to requests read from now on, which are shown as ignored.'))),
        h('div', { class: 'knobs' }, h('label', {}, h('span', { class: 'sub small' }, 'Severity'), pick('Severity of ' + r.name, t.severity || '', [['', 'Automatic'], ['info', 'Risk'], ['warning', 'Issue'], ['critical', 'Critical']], v => { t.severity = v; draw(); }), h('span', { class: 'sub small' }, t.severity ? 'Always ' + SEV[t.severity][0].toLowerCase() : r.usual)),
          r.measure && h('label', {}, h('span', { class: 'sub small' }, 'Sensitivity'), pick('Sensitivity of ' + r.name, t.sensitivity || '', [['', 'As above'], ['low', 'Low'], ['medium', 'Medium'], ['high', 'High']], v => { t.sensitivity = v; draw(); })),
          limit ? h('label', {}, h('span', { class: 'sub small' }, 'Limit'), h('input', { type: 'number', min: 1, value: s[r.limit], oninput: e => s[r.limit] = Number(e.target.value) }), h('span', { class: 'sub small' }, r.unit))
            : r.measure && h('label', {}, h('span', { class: 'sub small' }, 'Ignore below'), h('input', { type: 'number', min: 0, step: 'any', placeholder: r.min, value: t.min || '', oninput: e => t.min = Number(e.target.value) }), h('span', { class: 'sub small' }, r.unit)),
          changed && h('button', { class: 'quiet', onclick: () => { for (const k of Object.keys(t)) delete t[k]; draw(); } }, 'Reset')));
    };
    draw(); return el;
  };
  return h('section', { class: 'card' }, h('div', { class: 'head' }, h('h2', {}, 'Detection rules')),
    h('p', { class: 'sub' }, 'Switch rules on or off, choose how serious they are, and set when they react. Automatic severity rises with the evidence.'),
    [...new Set(catalog.map(r => r.group))].map(g => [h('h3', { class: 'group' }, g), catalog.filter(r => r.group === g).map(row)]));
}
function countryCard() {
  const g = S.geo, out = h('p', { role: 'status' });
  const send = f => act(async () => {
    out.textContent = `Checking ${f.name}…`;
    try {
      const c = await api('countries?' + new URLSearchParams({ file: f.name, modified: f.lastModified }), f, true);
      await settingsView(); toast(`Now using data from ${c.month}. The stored history shows it too.`);
    } catch (e) { out.textContent = 'Nothing was changed: ' + e.message; }
  });
  const file = h('input', { type: 'file', accept: '.mmdb,.csv,.gz', hidden: true, 'aria-label': 'Country database file', onchange: () => file.files[0] && send(file.files[0]) });
  const drop = h('div', { class: 'drop', ondragover: e => { e.preventDefault(); drop.classList.add('over'); }, ondragleave: () => drop.classList.remove('over'), ondrop: e => { e.preventDefault(); drop.classList.remove('over'); if (e.dataTransfer.files[0]) send(e.dataTransfer.files[0]); } },
    h('p', {}, 'Drop a newer file here: MMDB or CSV, compressed or not.'), h('button', { onclick: () => file.click() }, 'Choose file'), file);
  return h('section', { class: 'card', id: 'countries' }, h('h2', {}, 'Countries'),
    h('p', {}, `Data from ${g.month}, ${g.count} countries`, S.demo ? ', made up for this demo' : g.builtIn ? ', built into the program' : `, from ${g.name}`, '.', g.age >= 3 && h('span', { class: 'down' }, ` It is ${g.age} months old.`)),
    h('p', { class: 'sub' }, 'The monitor never downloads anything. To update, get the free “IP to Country Lite” file on any computer from ', h('span', { class: 'mono' }, 'db-ip.com/db/download/ip-to-country-lite'), ' and add it here. A new one appears every month. Countries are a good guide, not proof: VPNs, proxies and mobile networks can show a different one.'),
    drop, out, !g.builtIn && !S.demo && h('button', { onclick: e => act(async () => { await api('countries?action=reset', {}); await settingsView(); }, e.target) }, 'Go back to the built-in data'));
}

// ---- frame ----
function nav() {
  const { view } = route(), loud = S.counts.critical + S.counts.warning;
  $('#nav').replaceChildren(...Object.entries(VIEWS).map(([k, n]) => h('a', { href: '#' + k, 'aria-current': k === view ? 'page' : null, onclick: e => { e.preventDefault(); go(k); } }, n, k === 'alerts' && loud > 0 && h('span', { class: 'count ' + (S.counts.critical ? '' : 'issue'), title: `${S.counts.critical} critical, ${S.counts.warning} issues, ${S.counts.info} risks` }, loud), k === 'advice' && adviceN > 0 && h('span', { class: 'count mild', title: 'high priority' }, adviceN))));
  $('#live').replaceChildren(h('span', { class: 'dot' + (S.live ? ' on' : '') }), S.live ? 'Live' : S.sources.length ? 'Past logs' : 'No logs yet', S.demo ? ', simulated data' : '', S.viewing ? ', view only' : '');
  document.body.classList.toggle('viewing', !!S.viewing);
  $('#credit').replaceChildren(S.geo.link ? h('a', { href: S.geo.link, target: '_blank', rel: 'noopener noreferrer' }, S.geo.credit) : S.geo.credit);
  document.title = (S.open ? `(${S.open}) ` : '') + 'Web Traffic Monitor';
}
function filters() {
  const { view, p } = route(), F = $('#filters');
  F.hidden = view === 'sources' || view === 'settings' || view === 'configs' || view === 'lists' || !S.sources.length;
  const r = p.get('from') ? 'custom' : p.get('range') || '24h';
  F.replaceChildren(...[S.sources.length > 1 && h('select', { 'aria-label': 'Site', onchange: e => go(view, { source: e.target.value }) }, h('option', { value: '' }, 'All sites'), S.sources.map(s => h('option', { value: s.id, selected: s.id === p.get('source') }, s.name))),
    view !== 'advice' && h('select', { 'aria-label': 'Period', onchange: e => go(view, { ...Object.fromEntries(p), range: e.target.value, from: null, to: null, focus: null }) }, r === 'custom' && h('option', { selected: true }, `${fFull.format(+p.get('from'))} to ${fFull.format(+p.get('to'))}`), RANGES.map(([k, n]) => h('option', { value: k, selected: k === r }, S.live ? n : n.replace('Last', 'Final')))),
    r === 'custom' && view !== 'advice' && h('button', { onclick: () => go(view, { ...Object.fromEntries(p), from: null, to: null }) }, 'Reset period')].filter(Boolean));
}
let gen = 0;
async function refresh() {
  const g = ++gen, { view, p } = route();
  S = await api('state'); if (g !== gen) return;
  nav(); filters();
  if (view === 'overview') {
    if (!S.sources.length || !S.newest) return welcome();
    const d = await api('summary?' + spanQuery(p)); if (g !== gen) return;
    sum = d; lastDraw = Date.now(); draw();
  } else if (view === 'alerts') await alertsView(p);
  else if (view === 'advice') await adviceView(p);
  else if (view === 'requests') await requestsView(p);
  else if (view === 'sources') await sourcesView();
  else if (view === 'configs') await configsView();
  else if (view === 'lists') await listsView();
  else await settingsView(p);
}
function welcome() {
  const b = S.sources.some(s => s.busy);
  $('#view').replaceChildren(h('section', { class: 'card' }, h('h2', {}, b ? 'Reading your logs…' : 'Start with a log file'), h('p', { class: 'sub' }, b ? 'The first traffic appears here in a moment.' : 'Follow the log your web server is writing, or drop in older files. Nginx, Apache, IIS, Caddy, Traefik and HAProxy formats are recognised. Everything stays on this computer.')), b ? '' : sourceForm());
}
let lastView = '', hold = false; // hold: an import is showing its progress
async function render() {
  const { view, p } = route(), V = $('#view');
  untip(); liveNodes = null; hold = false; V.classList.add('loading');
  if (view !== lastView) { hideOK = false; sum = null; lastView = view; scrollTo(0, 0); }
  listen(p.get('source') || '');
  try { await refresh(); } catch (e) { V.replaceChildren(h('section', { class: 'card empty' }, e.message)); }
  V.classList.remove('loading');
}
let esSrc = null, told = null;
function listen(src) {
  if (es && esSrc === src) return;
  es?.close(); esSrc = src; feed = []; lastLive = null;
  es = new EventSource('api/stream?source=' + encodeURIComponent(src));
  es.onmessage = e => {
    const m = JSON.parse(e.data), old = S; lastLive = m; S = m.state;
    if (!old || old.unacked !== S.unacked || old.open !== S.open || old.live !== S.live) { nav(); notify(); if (route().view === 'overview' && !hold) lastDraw = 0; else if (['alerts', 'configs'].includes(route().view) && !V_busy()) quiet(); }
    paintLive(m);
    if (route().view === 'sources') listSources();
    // Redraw while nobody is in the middle of something.
    if (route().view === 'overview' && !document.hidden && !hold && !V_busy() && (S.live || (!sum && S.newest)) && Date.now() - lastDraw > 8000 && $('#tip').hidden && !route().p.get('from')) { lastDraw = Date.now(); quiet(); }
  };
  es.onerror = () => { $('#live').replaceChildren(h('span', { class: 'dot' }), 'Not connected'); };
}
function V_busy() { const a = document.activeElement; return a && a !== $('#view') && $('#view').contains(a) && !a.dataset.k; }
function quiet() { refresh().catch(() => { }); }
async function notify() {
  if (localStorage.notify !== '1' || !('Notification' in window) || Notification.permission !== 'granted') return;
  const l = (await api('alerts')).filter(a => a.open && !a.acked && a.severity !== 'info');
  const key = a => a.id + ':' + a.grade; // told again when it gets worse
  const fresh = told && l.filter(a => !told.has(key(a)));
  told = new Set([...(told || []), ...l.map(key)]);
  for (const a of (fresh || []).slice(0, 3)) new Notification(`${SEV[a.severity][0]}: ${a.title}`, { body: a.detail, tag: a.id, renotify: true });
}
addEventListener('hashchange', render);
let rz; addEventListener('resize', () => { clearTimeout(rz); rz = setTimeout(draw, 150); });
matchMedia('(prefers-color-scheme: dark)').addEventListener('change', draw);
render();
setTimeout(async () => { try { adviceN = (await api('advice')).filter(a => a.priority === 'high').length; nav(); } catch { } }, 1500);
