/* OpenNOC — frontend sin dependencias externas */
const S = { me: null, view: 'dashboard', data: null, exportType: 'devices', chartMetric: 'latency', selectedService: null, timer: null };
const $ = (s, root = document) => root.querySelector(s);
const $$ = (s, root = document) => [...root.querySelectorAll(s)];
const esc = (v) => String(v ?? '-').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const fmtTime = (ts) => !ts ? '-' : (typeof ts === 'number' ? new Date(ts * 1000).toLocaleString() : esc(ts));
const fmtBytes = (n) => { n = Number(n || 0); if (n < 1024) return n + ' B'; const u = ['KiB','MiB','GiB','TiB']; let i = -1; do { n /= 1024; i++; } while (n >= 1024 && i < u.length - 1); return n.toFixed(1) + ' ' + u[i]; };
const fmtDur = (s) => { s = Number(s || 0); const d = Math.floor(s / 86400), h = Math.floor((s % 86400) / 3600), m = Math.floor((s % 3600) / 60); return d ? `${d}d ${h}h ${m}m` : h ? `${h}h ${m}m` : `${m}m`; };
const badge = (txt, cls = 'info') => `<span class="badge ${cls}">${esc(txt)}</span>`;

async function api(path, opts = {}) {
  const headers = Object.assign({}, opts.headers || {});
  if (opts.body && typeof opts.body !== 'string') opts.body = JSON.stringify(opts.body);
  if (opts.body) headers['Content-Type'] = 'application/json';
  if (S.me && S.me.csrf && (opts.method || 'GET') !== 'GET') headers['X-CSRF-Token'] = S.me.csrf;
  const r = await fetch(path, { method: opts.method || 'GET', headers, credentials: 'same-origin', body: opts.body });
  if (r.status === 401) { location.href = '/login'; throw new Error('auth'); }
  const ct = r.headers.get('Content-Type') || '';
  const data = ct.includes('json') ? await r.json() : await r.text();
  if (!r.ok) { const e = new Error((data && data.error) || ('HTTP ' + r.status)); e.code = data && data.code; e.status = r.status; throw e; }
  return data;
}
function toast(msg, kind = 'ok') {
  const el = $('#toast'); el.className = 'toast ' + (kind === 'err' ? 'err' : kind === 'info' ? 'info' : ''); el.textContent = msg; el.classList.remove('hidden');
  clearTimeout(el._t); el._t = setTimeout(() => el.classList.add('hidden'), 4200);
}
function hideBanner() { const b = $('#banner'); if (b) b.classList.add('hidden'); }
function showBanner(msg, kind = 'bad') {
  const b = $('#banner'); if (!msg) { b.classList.add('hidden'); return; }
  b.className = 'panel'; b.style.borderColor = kind === 'bad' ? '#7f1d1d' : '#92400e'; b.style.background = kind === 'bad' ? '#3b1117' : '#3b2a05'; b.style.color = kind === 'bad' ? '#fecaca' : '#fde68a'; b.textContent = msg; b.classList.remove('hidden');
}
function openModal(title, bodyHtml, actionsHtml = '') {
  $('#modalTitle').textContent = title; $('#modalBody').innerHTML = bodyHtml; $('#modalActions').innerHTML = actionsHtml; $('#modal').classList.remove('hidden');
}
function closeModal() { $('#modal').classList.add('hidden'); $('#modalBody').innerHTML = ''; $('#modalActions').innerHTML = ''; }
async function confirmAction({ title, description, confirmLabel = 'Confirmar', danger = false, requireReauth = false, needNote = false, onConfirm }) {
  const html = `<p>${esc(description)}</p>
    ${needNote ? `<label>Nota / evidencia<textarea id="confirmNote" maxlength="500" placeholder="Motivo o evidencia"></textarea></label>` : ''}
    ${requireReauth ? `<label>Contraseña de administrador (reautenticación)<input id="reauthPass" type="password" autocomplete="current-password" maxlength="256"></label>` : ''}
    <div id="modalErr" class="empty" style="color:#fca5a5"></div>`;
  openModal(title, html, `<button class="btn" id="modalCancel">Cancelar</button><button class="btn ${danger ? 'danger' : 'primary'}" id="modalConfirm">${esc(confirmLabel)}</button>`);
  $('#modalCancel').onclick = closeModal;
  $('#modalConfirm').onclick = async () => {
    const btn = $('#modalConfirm'); btn.disabled = true; const err = $('#modalErr'); err.textContent = '';
    try {
      if (requireReauth) {
        const pw = ($('#reauthPass') || {}).value || '';
        if (!pw) throw new Error('Escribe la contraseña para reautenticar');
        await api('/api/reauth', { method: 'POST', body: { password: pw } });
      }
      const note = ($('#confirmNote') || {}).value || '';
      await onConfirm(note);
      closeModal(); toast('Operación completada');
    } catch (e) { err.textContent = e.message; } finally { btn.disabled = false; }
  };
  setTimeout(() => { const f = $('#reauthPass') || $('#confirmNote'); if (f) f.focus(); }, 30);
}
function applyFilter() {
  const q = ($('#search').value || '').trim().toLowerCase();
  $$('[data-search]').forEach(el => el.classList.toggle('hidden', !!q && !el.dataset.search.includes(q)));
}
function rowSearch(text) { return `data-search="${esc(text.toLowerCase())}"`; }
function table(headers, rows, empty = 'Sin datos') {
  const list = Array.isArray(rows) ? rows : (rows ? rows.split('</tr>').filter(Boolean).map(x => x + '</tr>') : []);
  return `<div class="table-wrap"><table><thead><tr>${headers.map(h => `<th>${esc(h)}</th>`).join('')}</tr></thead><tbody>${list.length ? list.join('') : `<tr><td colspan="${headers.length}" class="empty">${esc(empty)}</td></tr>`}</tbody></table></div>`;
}
function setExport(type) { S.exportType = type; }
function navFor(view) { $$('#nav button').forEach(b => b.classList.toggle('active', b.dataset.view === view)); }

async function loadMe() {
  S.me = await api('/api/me'); $('#who').textContent = S.me.username + ' · ' + S.me.role;
}
const endpoints = { dashboard: '/api/dashboard', devices: '/api/devices', network: '/api/network', firewall: '/api/firewall', services: '/api/services', backups: '/api/backups', cloud: '/api/cloud', soc: '/api/soc', audit: '/api/audit' };
const titles = { dashboard: 'Dashboard', devices: 'Dispositivos', network: 'Red, DHCP y DNS', firewall: 'Firewall', services: 'Servicios', backups: 'Respaldos', cloud: 'Cloud & Deployments', soc: 'SOC Center', audit: 'Auditoría' };
const exportTypes = { dashboard: 'devices', devices: 'devices', network: 'reservations', firewall: 'audit', services: 'audit', backups: 'audit', cloud: 'audit', soc: 'alerts', audit: 'audit' };

async function loadView(view, silent = false) {
  if (!endpoints[view]) return;
  S.view = view; navFor(view); $('#viewTitle').textContent = titles[view]; setExport(exportTypes[view]); hideBanner();
  if (!silent) $('#content').innerHTML = '<div class="loading">Cargando datos reales…</div>';
  try {
    const d = await api(endpoints[view]);
    S.data = d; render(view, d);
    if (d.alerts) { const b = $('#bellCount'); if (b) b.textContent = d.alerts.filter(a => !a.resolved_at).length; }
    $('#updated').textContent = 'Actualizado ' + new Date().toLocaleTimeString() + ' · auto 10 s'; applyFilter();
  } catch (e) {
    if (e.message !== 'auth') {
      $('#content').innerHTML = `<div class="panel"><h2>Error</h2><p>${esc(e.message)}</p><button class="btn" id="retryBtn">Reintentar</button></div>`;
      const rb = $('#retryBtn'); if (rb) rb.onclick = () => loadView(view);
    }
  }
}
function render(view, d) {
  showBanner('');
  if (view === 'dashboard') renderDashboard(d);
  else if (view === 'devices') renderDevices(d);
  else if (view === 'network') renderNetwork(d);
  else if (view === 'firewall') renderFirewall(d);
  else if (view === 'services') renderServices(d);
  else if (view === 'backups') renderBackups(d);
  else if (view === 'cloud') renderCloud(d);
  else if (view === 'soc') renderSoc(d);
  else if (view === 'audit') renderAudit(d);
}

/* ---------- Dashboard ---------- */
const METRIC_COLUMNS = { latency: 'latency_ms', load: 'load1' };
function metricValue(metrics, metric) {
  metric = METRIC_COLUMNS[metric] || metric;
  if (metric === 'traffic') {
    return metrics.map((m, i) => {
      if (!i) return { ts: m.ts, v: 0 };
      const prev = metrics[i - 1]; const dt = Math.max(1, m.ts - prev.ts);
      const bps = ((Number(m.rx_bytes || 0) - Number(prev.rx_bytes || 0)) + (Number(m.tx_bytes || 0) - Number(prev.tx_bytes || 0))) * 8 / dt;
      return { ts: m.ts, v: Math.max(0, bps / 1e6) };
    });
  }
  return metrics.map(m => ({ ts: m.ts, v: Number(m[metric] ?? 0) }));
}
function metricMeta(metric) {
  return { latency: ['Latencia Internet', 'ms'], load: ['Carga CPU (load1)', ''], mem_avail_mb: ['RAM libre', 'MiB'], disk_root: ['Uso disco /', '%'], traffic: ['Tráfico WAN', 'Mbps'] }[metric] || [metric, ''];
}
function renderDashboard(d) {
  const s = d.state, host = s.host || {}, net = s.network || {}, ts = net.tailscale || {}, fw = s.firewall || {}, ap = s.ap || {};
  const activeAlerts = (d.alerts || []).filter(a => !a.resolved_at);
  const critical = activeAlerts.filter(a => a.severity === 'critical');
  if (critical.length) showBanner(`${critical.length} alerta(s) crítica(s) activa(s): ${critical.slice(0, 2).map(a => a.message).join(' · ')}`, 'bad');
  else hideBanner();
  const cards = [
    { k: 'Internet', v: s.internet?.ok ? `OK · ${s.internet.latency_ms ?? '-'} ms` : 'FALLO', h: `HTTP ${s.internet?.http ?? '-'}`, metric: 'latency', cls: s.internet?.ok ? '' : 'bad' },
    { k: 'Firewall UFW', v: fw.ufw_active ? 'Activo' : 'Inactivo', h: `${fw.rules_count ?? '-'} reglas`, metric: null, cls: fw.ufw_active ? '' : 'bad' },
    { k: 'AP Wi‑Fi', v: ap.ssid || '—', h: `${ap.stations ?? 0} estaciones`, metric: null },
    { k: 'Tailscale', v: ts.backend || '—', h: `pares ${ts.peers_online ?? '-'}/${ts.peers_total ?? '-'}`, metric: null },
    { k: 'Recursos', v: `Load ${host.load1 ?? '-'}`, h: `RAM libre ${host.mem_avail_mb ?? '-'} MiB`, metric: 'load' },
    { k: 'Discos', v: `/ ${host.disk_pct?.root ?? '-'}%`, h: `${host.disk_pct?.homelab !== undefined ? 'datos ' + (host.disk_pct?.homelab ?? '-') + '%' : ''}`, metric: 'disk_root' },
    { k: 'Uptime', v: fmtDur(host.uptime_s), h: `${host.hostname || ''} · ${host.cpu_count || '-'} CPU`, metric: null }
  ];
  const cardsHtml = cards.map(c => `<button class="card ${c.metric ? 'selectable' : ''} ${c.metric === S.chartMetric ? 'selected' : ''}" ${c.metric ? `data-metric="${esc(c.metric)}" title="Seleccionar gráfica"` : ''}><span class="k">${esc(c.k)}</span><span class="v" style="${c.cls === 'bad' ? 'color:var(--bad)' : ''}">${esc(c.v)}</span><span class="h">${esc(c.h)}</span></button>`).join('');
  const alertRows = (d.alerts || []).slice(0, 8).map(a => `<tr ${rowSearch(a.message + ' ' + a.severity)}><td>${a.resolved_at ? badge('resuelta', 'ok') : badge(a.severity, a.severity === 'critical' ? 'bad' : 'warn')}</td><td>${esc(a.message)}</td><td class="small muted">${fmtTime(a.created_at)}</td></tr>`).join('');
  const recHtml = (d.recommendations || []).map(r => `<li>${badge(r.severity, r.severity === 'critical' ? 'bad' : r.severity === 'warning' ? 'warn' : 'ok')} ${esc(r.text)}</li>`).join('');
  const devRows = (d.known || []).filter(k => k.authorized || k.online).slice(0, 8).map(k => `<tr ${rowSearch(k.name + ' ' + k.mac + ' ' + k.last_ip)}><td>${esc(k.name)}</td><td><code>${esc(k.last_ip || (d.reservations || []).filter(r => r.mac === k.mac).map(r => r.ip).join(', ') || '-')}</code></td><td>${k.online ? badge('en línea', 'ok') : badge('sin ver')}</td><td>${esc(k.category)}</td></tr>`).join('');
  $('#content').innerHTML = `<div class="cards">${cardsHtml}</div>
    <div class="grid2">
      <div class="panel"><div class="panel-head"><h2>Histórico 24 h · ${esc(metricMeta(S.chartMetric)[0])}</h2><span class="small muted">${d.metrics?.length || 0} muestras · clic en tarjeta selectable</span></div><div class="chart-wrap"><canvas id="chart"></canvas></div></div>
      <div class="panel"><div class="panel-head"><h2>Alertas</h2><button class="link" data-goto="soc">Ver SOC →</button></div>
        ${table(['Estado', 'Alerta', 'Inicio'], alertRows, 'Sin alertas registradas')}
        <h3>Recomendaciones</h3><ul class="list-plain">${recHtml || '<li>Sin recomendaciones.</li>'}</ul>
      </div>
    </div>
    <div class="panel"><div class="panel-head"><h2>Dispositivos activos</h2><button class="link" data-goto="devices">Gestionar →</button></div>
      ${table(['Dispositivo', 'IP', 'Estado', 'Categoría'], devRows, 'Sin dispositivos')}
    </div>`;
  $$('#content [data-metric]').forEach(b => b.onclick = () => { S.chartMetric = b.dataset.metric; renderDashboard(d); });
  $$('#content [data-goto]').forEach(b => b.onclick = () => loadView(b.dataset.goto));
  drawChart(d.metrics || []);
}
function drawChart(metrics) {
  const canvas = $('#chart'); if (!canvas) return; const meta = metricMeta(S.chartMetric); const pts = metricValue(metrics, S.chartMetric);
  const dpr = window.devicePixelRatio || 1, W = canvas.clientWidth || 600, H = canvas.clientHeight || 230;
  canvas.width = W * dpr; canvas.height = H * dpr; const c = canvas.getContext('2d'); c.scale(dpr, dpr); c.clearRect(0, 0, W, H);
  c.fillStyle = '#07101d'; c.fillRect(0, 0, W, H);
  const pad = { l: 48, r: 14, t: 16, b: 25 }; const gw = W - pad.l - pad.r, gh = H - pad.t - pad.b;
  if (!pts.length) { c.fillStyle = '#94a3b8'; c.font = '13px system-ui'; c.fillText('Sin histórico aún; el colector escribe cada 60 s.', pad.l, H / 2); return; }
  const vals = pts.map(p => p.v); let min = Math.min(...vals), max = Math.max(...vals); if (max === min) { max += 1; min -= 1; } if (min > 0) min = Math.min(0, min);
  c.strokeStyle = '#1d3048'; c.lineWidth = 1; c.fillStyle = '#8fa3ba'; c.font = '10px system-ui';
  for (let i = 0; i <= 4; i++) { const y = pad.t + gh * i / 4; c.beginPath(); c.moveTo(pad.l, y); c.lineTo(pad.l + gw, y); c.stroke(); const val = max - (max - min) * i / 4; c.fillText(val.toFixed(val >= 100 ? 0 : 1) + ' ' + meta[1], 4, y + 3); }
  const mapX = i => pad.l + (pts.length === 1 ? gw : gw * i / (pts.length - 1)); const mapY = v => pad.t + gh * (1 - (v - min) / (max - min));
  const grad = c.createLinearGradient(0, pad.t, 0, pad.t + gh); grad.addColorStop(0, '#38bdf855'); grad.addColorStop(1, '#38bdf800');
  c.beginPath(); pts.forEach((p, i) => { const x = mapX(i), y = mapY(p.v); i ? c.lineTo(x, y) : c.moveTo(x, y); }); c.lineTo(mapX(pts.length - 1), pad.t + gh); c.lineTo(mapX(0), pad.t + gh); c.closePath(); c.fillStyle = grad; c.fill();
  c.beginPath(); pts.forEach((p, i) => { const x = mapX(i), y = mapY(p.v); i ? c.lineTo(x, y) : c.moveTo(x, y); }); c.strokeStyle = '#38bdf8'; c.lineWidth = 2; c.stroke();
  c.fillStyle = '#8fa3ba'; c.font = '10px system-ui'; const t0 = new Date(pts[0].ts * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }); const t1 = new Date(pts[pts.length - 1].ts * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
  c.fillText(t0, pad.l, H - 8); c.textAlign = 'right'; c.fillText(t1, pad.l + gw, H - 8); c.textAlign = 'left';
}

/* ---------- Devices ---------- */
function renderDevices(d) {
  const knownMap = Object.fromEntries((d.known || []).map(k => [k.mac, k])); const devMap = Object.fromEntries((d.devices || []).map(x => [x.mac, x]));
  const rows = [];
  for (const k of d.known || []) {
    const ips = (d.reservations || []).filter(r => r.mac === k.mac).map(r => `${r.segment}:${r.ip}`).join(', ') || k.last_ip || '-';
    rows.push(`<tr ${rowSearch([k.name, k.mac, ips, k.vendor, k.category, k.authorized ? 'autorizado' : 'pendiente', k.online ? 'en línea' : 'sin ver'].join(' '))}><td>${esc(k.name)}</td><td><code>${esc(k.mac)}</code></td><td><code>${esc(ips)}</code></td><td>${esc(k.vendor || '-')}</td><td>${esc(k.category)}</td><td>${k.authorized ? badge('autorizado', 'ok') : badge('pendiente', 'warn')}</td><td>${k.online ? badge('en línea', 'ok') : badge('sin ver')}</td><td class="small muted">${fmtTime(k.last_seen)}</td><td><button class="btn small" data-edit="${esc(k.mac)}">Editar</button></td></tr>`);
  }
  for (const x of d.devices || []) if (!knownMap[x.mac]) rows.push(`<tr ${rowSearch([x.mac, x.last_ip, x.last_segment, x.last_seen].join(' '))}><td>No registrado</td><td><code>${esc(x.mac)}</code></td><td><code>${esc(x.last_ip)}</code></td><td>${esc(x.vendor || '-')}</td><td>pending</td><td>${badge('no autorizado', 'bad')}</td><td>${x.online ? badge('en línea', 'ok') : badge('sin ver')}</td><td class="small muted">${fmtTime(x.last_seen)}</td><td><button class="btn small primary" data-register="${esc(x.mac)}">Registrar</button></td></tr>`);
  const reservations = (d.reservations || []).map(r => `<tr ${rowSearch([r.mac, r.segment, r.ip, r.source].join(' '))}><td><code>${esc(r.ip)}</code></td><td>${esc(r.segment)}</td><td><code>${esc(r.mac)}</code></td><td class="small muted">${esc(r.source)}</td></tr>`).join('');
  const obs = (d.observations || []).slice(0, 80).map(o => `<tr ${rowSearch([o.mac, o.ip, o.segment, o.hostname].join(' '))}><td class="small muted">${fmtTime(o.seen_at)}</td><td><code>${esc(o.mac)}</code></td><td><code>${esc(o.ip)}</code></td><td>${esc(o.segment)}</td><td>${esc(o.hostname || '-')}</td></tr>`).join('');
  $('#content').innerHTML = `<div class="panel"><div class="panel-head"><h2>Inventario de dispositivos</h2><span class="small muted">La MAC es identidad observada, no autenticación</span></div>${table(['Nombre', 'MAC', 'IP reservada / actual', 'Fabricante', 'Categoría', 'Autorización', 'Estado', 'Última señal', 'Acciones'], rows, 'Sin dispositivos')}</div>
    <div class="grid2"><div class="panel"><h2>Reservas DHCP</h2>${table(['IP', 'Segmento', 'MAC', 'Origen'], reservations ? reservations.split('</tr>').filter(Boolean).map(x => x + '</tr>') : [], 'Sin reservas')}</div>
    <div class="panel"><div class="panel-head"><h2>Historial de conexiones</h2><button class="btn small" data-export="observations">Exportar historial</button></div>${table(['Fecha', 'MAC', 'IP', 'Segmento', 'Hostname'], obs ? obs.split('</tr>').filter(Boolean).map(x => x + '</tr>') : [], 'Sin observaciones')}</div></div>`;
  $$('#content [data-edit]').forEach(b => b.onclick = () => editDevice(b.dataset.edit, knownMap, devMap));
  $$('#content [data-register]').forEach(b => b.onclick = () => editDevice(b.dataset.register, knownMap, devMap, true));
  $$('#content [data-export]').forEach(b => b.onclick = () => { location.href = '/api/export.csv?type=' + encodeURIComponent(b.dataset.export); });
}
function editDevice(mac, knownMap, devMap, isNew = false) {
  const k = knownMap[mac] || {}; const x = devMap[mac] || {}; const cats = ['personal', 'iot', 'invitado', 'infraestructura', 'unknown', 'blocked', 'pending'];
  const body = `<div class="form-row"><label>MAC<input value="${esc(mac)}" disabled></label><label>Nombre<input id="devName" maxlength="64" value="${esc(k.name || 'Dispositivo')}"></label></div>
    <div class="form-row"><label>Fabricante<input id="devVendor" maxlength="80" value="${esc(k.vendor || '')}"></label><label>Categoría<select id="devCat">${cats.map(c => `<option ${c === (k.category || 'pending') ? 'selected' : ''}>${c}</option>`).join('')}</select></label></div>
    <label style="display:flex;gap:8px;align-items:center;margin-top:8px"><input id="devAuth" type="checkbox" style="width:auto" ${k.authorized ? 'checked' : ''}> Autorizado / conocido</label>
    <label style="margin-top:8px">Notas administrativas<textarea id="devNotes" maxlength="500">${esc(k.notes || '')}</textarea></label>
    ${isNew ? `<p class="small muted">Última IP observada: ${esc(x.last_ip || '-')} · ${esc(x.last_segment || '-')}</p>` : ''}`;
  openModal(isNew ? 'Registrar dispositivo' : 'Editar dispositivo', body, `<button class="btn" id="modalCancel">Cancelar</button><button class="btn primary" id="devSave">Guardar</button>`);
  $('#modalCancel').onclick = closeModal;
  $('#devSave').onclick = async () => {
    try { await api('/api/device/update', { method: 'POST', body: { mac, name: $('#devName').value, vendor: $('#devVendor').value, category: $('#devCat').value, authorized: $('#devAuth').checked, notes: $('#devNotes').value } }); closeModal(); toast('Dispositivo actualizado'); loadView('devices', true); }
    catch (e) { toast(e.message, 'err'); }
  };
}

/* ---------- Network / DNS ---------- */
function renderNetwork(d) {
  const s = d.state, net = s.network || {}, ap = s.ap || {}, ts = net.tailscale || {};
  const ifRows = (net.interfaces || []).map(i => `<tr ${rowSearch([i.name, i.mac, (i.addrs || []).join(' ')].join(' '))}><td>${esc(i.name)}</td><td><code>${esc(i.mac || '-')}</code></td><td>${esc((i.addrs || []).join(', '))}</td><td>${i.speed_mbps ? esc(i.speed_mbps + ' Mb/s') : '-'}</td></tr>`).join('');
  const stations = ap.station_stats || [];
  const stRows = stations.map(st => `<tr ${rowSearch(st.mac + ' ' + st.signal)}><td><code>${esc(st.mac)}</code></td><td>${esc(st.signal ?? '-')} dBm</td><td>${fmtBytes(st.rx_bytes)}</td><td>${fmtBytes(st.tx_bytes)}</td></tr>`).join('');
  const resRows = (d.reservations || []).map(r => `<tr ${rowSearch(r.mac + ' ' + r.ip + ' ' + r.segment)}><td><code>${esc(r.ip)}</code></td><td>${esc(r.segment)}</td><td><code>${esc(r.mac)}</code></td><td>${esc(r.source)}</td></tr>`).join('');
  const props = (d.dns_proposals || []).map(p => `<tr ${rowSearch(p.title + ' ' + p.status + ' ' + p.created_by)}><td>${esc(p.title)}</td><td>${esc(p.status)}</td><td class="small muted">${fmtTime(p.created_at)}</td><td><pre style="max-height:80px">${esc(p.validation || '')}</pre></td></tr>`).join('');
  const gateway = (net.default_route || '').match(/via\s+(\S+)/)?.[1] || 'gateway';
  const svg = `<svg class="topo" viewBox="0 0 900 250" role="img" aria-label="Topología de red actual"><defs><marker id="ar" markerWidth="8" markerHeight="8" refX="7" refY="3" orient="auto"><path d="M0,0 L0,6 L7,3 z" fill="#38bdf8"/></marker></defs>
    <rect x="20" y="85" width="180" height="75" rx="9" fill="#0b1d33" stroke="#38bdf8"/><text x="34" y="112" fill="#e2e8f0" font-size="13" font-weight="700">Internet / ISP</text><text x="34" y="132" fill="#94a3b8" font-size="11">WAN observada en gateway</text>
    <line x1="200" y1="122" x2="280" y2="122" stroke="#38bdf8" stroke-width="2" marker-end="url(#ar)"/>
    <rect x="282" y="80" width="210" height="85" rx="9" fill="#2a210b" stroke="#b45309"/><text x="296" y="107" fill="#e2e8f0" font-size="13" font-weight="700">Gateway / Router proveedor</text><text x="296" y="127" fill="#94a3b8" font-size="11">${esc(gateway)} · ruta actual</text><text x="296" y="147" fill="#94a3b8" font-size="11">bridge: pendiente ISP</text>
    <line x1="492" y1="122" x2="572" y2="122" stroke="#38bdf8" stroke-width="2" marker-end="url(#ar)"/>
    <rect x="574" y="70" width="300" height="105" rx="9" fill="#0a2a20" stroke="#22c55e"/><text x="588" y="98" fill="#e2e8f0" font-size="13" font-weight="700">${esc(d.state?.host?.hostname || 'Host')}</text><text x="588" y="118" fill="#94a3b8" font-size="11">${esc((net.interfaces || [])[0]?.addrs?.[0] || '-')} · ${esc((net.interfaces || [])[0]?.speed_mbps || '?')} Mb/s</text><text x="588" y="138" fill="#94a3b8" font-size="11">AP ${esc(ap.ssid || '-')} · ${esc(ap.stations ?? 0)} estaciones</text><text x="588" y="158" fill="#94a3b8" font-size="11">Tailscale ${esc(ts.backend || '-')} · pares ${esc(ts.peers_online ?? '-')}</text>
    <text x="20" y="220" fill="#64748b" font-size="11">Diagrama generado desde el snapshot real del colector; no representa una auditoría de enlaces físicos.</text></svg>`;
  $('#content').innerHTML = `<div class="cards">
      <div class="card"><span class="k">Ruta por defecto</span><span class="v"><code>${esc(net.default_route || '-')}</code></span></div>
      <div class="card"><span class="k">Gateway</span><span class="v">${esc(gateway)}</span></div>
      <div class="card"><span class="k">AP</span><span class="v">${esc(ap.ssid || '-')}</span><span class="h">${esc(ap.stations ?? 0)} estaciones · 2.4 GHz</span></div>
      <div class="card"><span class="k">Tailscale</span><span class="v">${esc(ts.backend || '-')}</span><span class="h">${esc(ts.self_ip?.join(', ') || '-')}</span></div>
    </div>
    <div class="panel"><h2>Topología observada</h2>${svg}</div>
    <div class="grid2"><div class="panel"><h2>Interfaces</h2>${table(['Interfaz', 'MAC', 'Direcciones', 'Velocidad'], ifRows)}</div>
    <div class="panel"><h2>Clientes AP actuales</h2>${table(['MAC', 'Señal', 'RX', 'TX'], stRows, 'Sin estaciones asociadas')}</div></div>
    <div class="grid2"><div class="panel"><h2>Reservas DHCP</h2>${table(['IP', 'Segmento', 'MAC', 'Origen'], resRows, 'Sin reservas')}</div>
    <div class="panel"><h2>Propuestas DNS</h2><p class="small muted">Las propuestas se validan con <code>dnsmasq --test</code>; no se aplican automáticamente.</p>
      <form id="dnsForm" class="stack"><div class="form-row"><label>Título<input id="dnsTitle" maxlength="80" required placeholder="Ej. split DNS adicional"></label></div><label>Configuración propuesta (directivas permitidas)<textarea id="dnsContent" required placeholder="address=/ejemplo.arpa/10.0.0.1"></textarea></label><button class="btn primary" type="submit">Validar y guardar propuesta</button></form>
      <div id="dnsResult" class="small muted"></div></div></div>
    <div class="panel"><h2>Configuración DNS vigente</h2><pre>${esc(d.dns_config || 'No disponible')}</pre><h3>Propuestas guardadas</h3>${table(['Título', 'Estado', 'Creada', 'Validación'], props.split('</tr>').filter(Boolean).map(x => x + '</tr>'), 'Sin propuestas')}</div>`;
  const form = $('#dnsForm'); if (form) form.onsubmit = async (e) => { e.preventDefault(); try { const r = await api('/api/dns/proposal', { method: 'POST', body: { title: $('#dnsTitle').value, content: $('#dnsContent').value } }); $('#dnsResult').textContent = r.validation?.output || (r.validation?.ok ? 'Validación OK' : 'Revisar validación'); toast('Propuesta guardada'); loadView('network', true); } catch (err) { $('#dnsResult').textContent = err.message; toast(err.message, 'err'); } };
}

/* ---------- Firewall ---------- */
function renderFirewall(d) {
  const u = d.ufw || {}; const rules = u.rules || []; const proposals = d.proposals || [];
  const ruleRows = rules.map(r => `<tr ${rowSearch(r.text + ' ' + r.num)}><td>${esc(r.num)}</td><td><code>${esc(r.text)}</code></td><td>${r.managed ? badge('gestionada', 'info') : badge('protegida', 'ok')}</td><td>${r.managed ? `<button class="btn small danger" data-del-rule="${esc(r.num)}" data-rule-text="${esc(r.text)}">Borrar</button>` : '<span class="small muted">Solo lectura</span>'}</td></tr>`).join('');
  const propRows = proposals.map(p => `<tr ${rowSearch([p.action, p.protocol, p.port, p.source, p.interface, p.comment, p.status].join(' '))}><td>${esc(p.id)}</td><td>${esc(p.action)} ${esc(p.protocol)}/${esc(p.port)}</td><td><code>${esc(p.source)}</code></td><td>${esc(p.interface || 'any')}</td><td>${esc(p.comment)}</td><td>${badge(p.status, p.status === 'applied' ? 'ok' : 'warn')}</td><td>${p.status === 'draft' ? `<div class="actions"><button class="btn small primary" data-apply-prop="${esc(p.id)}">Aplicar</button><button class="btn small" data-del-prop="${esc(p.id)}">Descartar</button></div>` : '<span class="small muted">Aplicada</span>'}</td></tr>`).join('');
  const versions = (u.versions || []).map(v => `<tr><td>${esc(v.name)}</td><td>${fmtTime(v.mtime)}</td></tr>`).join('');
  $('#content').innerHTML = `<div class="cards"><div class="card"><span class="k">UFW</span><span class="v">${u.active ? 'Activo' : 'Sin datos'}</span><span class="h">${rules.length} reglas visibles</span></div><div class="card"><span class="k">Propuestas</span><span class="v">${proposals.filter(p => p.status === 'draft').length}</span><span class="h">borradores pendientes</span></div><div class="card"><span class="k">Versiones</span><span class="v">${(u.versions || []).length}</span><span class="h">copias previas al cambio</span></div><div class="card"><span class="k">Reglas protegidas</span><span class="v">${rules.filter(r => r.protected).length}</span><span class="h">no borrables desde el panel</span></div></div>
    <div class="panel"><div class="panel-head"><h2>Reglas UFW actuales</h2><span class="small muted">Solo se pueden borrar reglas creadas por OpenNOC</span></div>${table(['#', 'Regla', 'Gestión', 'Acción'], ruleRows.split('</tr>').filter(Boolean).map(x => x + '</tr>'), 'Sin reglas')}</div>
    <div class="grid2"><div class="panel"><h2>Nueva propuesta de regla</h2><p class="small muted">Se prepara y aplica solo tras confirmación y reautenticación. Reglas existentes son de solo lectura.</p>
      <form id="fwForm" class="stack"><div class="form-row"><label>Acción<select id="fwAction"><option>allow</option><option>deny</option><option>limit</option></select></label><label>Protocolo<select id="fwProto"><option>tcp</option><option>udp</option></select></label><label>Puerto<input id="fwPort" type="number" min="1" max="65535" required></label></div>
      <div class="form-row"><label>Origen (IP/CIDR o any)<input id="fwSource" value="any" required></label><label>Interfaz (opcional)<input id="fwIface" maxlength="15" placeholder="ej. eth0"></label></div><label>Comentario<input id="fwComment" maxlength="60" required placeholder="Motivo de la regla"></label><button class="btn primary" type="submit">Guardar borrador</button></form></div>
      <div class="panel"><h2>Propuestas</h2>${table(['#', 'Regla', 'Origen', 'Interfaz', 'Comentario', 'Estado', 'Acciones'], propRows.split('</tr>').filter(Boolean).map(x => x + '</tr>'), 'Sin propuestas')}</div></div>
    <div class="grid2"><div class="panel"><h2>Versiones guardadas</h2>${table(['Versión', 'Fecha'], versions.split('</tr>').filter(Boolean).map(x => x + '</tr>'), 'Sin versiones')}</div><div class="panel"><h2>Logs UFW recientes (24 h)</h2><div class="elog">${esc((d.logs || []).join('\n') || 'Sin eventos UFW BLOCK recientes')}</div></div></div>`;
  $('#fwForm').onsubmit = async (e) => { e.preventDefault(); try { await api('/api/firewall/proposal', { method: 'POST', body: { action: $('#fwAction').value, protocol: $('#fwProto').value, port: Number($('#fwPort').value), source: $('#fwSource').value, interface: $('#fwIface').value, comment: $('#fwComment').value } }); toast('Borrador guardado'); loadView('firewall', true); } catch (err) { toast(err.message, 'err'); } };
  $$('#content [data-apply-prop]').forEach(b => b.onclick = () => confirmAction({ title: 'Aplicar regla UFW', description: `Se aplicará la propuesta #${b.dataset.applyProp} con respaldo previo de /etc/ufw.`, requireReauth: true, danger: true, onConfirm: async () => { await api('/api/firewall/apply', { method: 'POST', body: { id: Number(b.dataset.applyProp) } }); loadView('firewall', true); } }));
  $$('#content [data-del-prop]').forEach(b => b.onclick = () => confirmAction({ title: 'Descartar propuesta', description: 'Se eliminará el borrador; no afecta reglas activas.', onConfirm: async () => { await api('/api/firewall/proposal/delete', { method: 'POST', body: { id: Number(b.dataset.delProp) } }); loadView('firewall', true); } }));
  $$('#content [data-del-rule]').forEach(b => b.onclick = () => confirmAction({ title: 'Borrar regla gestionada', description: `Regla #${b.dataset.delRule}: ${b.dataset.ruleText}. Se guardará copia previa.`, requireReauth: true, danger: true, confirmLabel: 'Borrar regla', onConfirm: async () => { await api('/api/firewall/delete', { method: 'POST', body: { num: Number(b.dataset.delRule) } }); loadView('firewall', true); } }));
}

/* ---------- Services ---------- */
function renderServices(d) {
  const units = d.monitored || []; const actionMap = d.allowed_actions || {};
  const rows = units.map(unit => { const st = d.services[unit.replace('.service', '')] || 'sin verificar'; return `<tr ${rowSearch(unit + ' ' + st)}><td><button class="link" data-service="${esc(unit)}" style="color:var(--accent)">${esc(unit)}</button></td><td>${st === 'active' ? badge('active', 'ok') : st === 'sin verificar' ? badge('sin verificar') : badge(st, 'bad')}</td><td>${actionMap[unit] ? actionMap[unit].map(a => `<button class="btn small" data-svc-act="${esc(a)}" data-unit="${esc(unit)}">${esc(a)}</button>`).join(' ') : '<span class="small muted">solo lectura</span>'}</td></tr>`; }).join('');
  $('#content').innerHTML = `<div class="grid2"><div class="panel"><div class="panel-head"><h2>Servicios monitoreados</h2><span class="small muted">Acciones limitadas por allowlist</span></div>${table(['Unidad', 'Estado', 'Acciones'], rows.split('</tr>').filter(Boolean).map(x => x + '</tr>'), 'Sin servicios')}</div><div id="serviceDetail" class="panel"><h2>Detalle del servicio</h2><p class="small muted">Selecciona un servicio para consultar estado, dependencias, recursos y logs reales.</p></div></div>`;
  $$('#content [data-service]').forEach(b => b.onclick = () => { S.selectedService = b.dataset.service; loadService(b.dataset.service); });
  $$('#content [data-svc-act]').forEach(b => b.onclick = () => confirmAction({ title: `${b.dataset.svcAct} ${b.dataset.unit}`, description: 'Se ejecutará una acción systemd permitida. Puede afectar el servicio indicado; requiere reautenticación.', requireReauth: true, danger: ['stop', 'restart'].includes(b.dataset.svcAct), onConfirm: async () => { await api('/api/service/action', { method: 'POST', body: { unit: b.dataset.unit, action: b.dataset.svcAct } }); loadView('services', true); } }));
  if (S.selectedService) loadService(S.selectedService, true);
}
async function loadService(unit, silent = false) {
  const box = $('#serviceDetail'); if (!box) return;
  if (!silent) box.innerHTML = `<h2>${esc(unit)}</h2><div class="loading">Consultando systemd…</div>`;
  try {
    const r = await api('/api/service?unit=' + encodeURIComponent(unit)); const i = r.info.info || {};
    const props = [['Unidad', i.Id], ['Descripción', i.Description], ['Load', i.LoadState], ['Active', i.ActiveState], ['SubState', i.SubState], ['UnitFileState', i.UnitFileState], ['MainPID', i.MainPID], ['RAM', i.MemoryCurrent && i.MemoryCurrent !== '[not set]' ? fmtBytes(i.MemoryCurrent) : '-'], ['CPU', i.CPUUsageNSec && i.CPUUsageNSec !== '[not set]' ? (Number(i.CPUUsageNSec) / 1e9).toFixed(2) + ' s' : '-'], ['Result', i.Result], ['NRestarts', i.NRestarts], ['Fragment', i.FragmentPath]];
    box.innerHTML = `<div class="panel-head"><h2>${esc(unit)}</h2><span class="small muted">datos de systemd</span></div><div class="table-wrap"><table><tbody>${props.map(([k, v]) => `<tr><th>${esc(k)}</th><td>${esc(v ?? '-')}</td></tr>`).join('')}</tbody></table></div><h3>Dependencias</h3><div class="elog">${esc((r.info.dependencies || []).join('\n') || '-')}</div><h3>Últimos logs</h3><div class="elog">${esc((r.logs.lines || []).join('\n') || 'Sin logs')}</div>`;
  } catch (e) { box.innerHTML = `<h2>${esc(unit)}</h2><p>${esc(e.message)}</p>`; }
}

/* ---------- Backups ---------- */
function renderBackups(d) {
  const b = d.backups || {}, a = d.agent || {}; const snaps = Object.entries(b.restic_snapshots || {}).map(([k, v]) => `<tr ${rowSearch(k)}><td>${esc(k)}</td><td>${fmtTime(v)}</td></tr>`).join('');
  const timers = Object.entries(a.timers || {}).map(([unit, t]) => `<tr ${rowSearch(unit)}><td>${esc(unit)}</td><td>${esc(t.ActiveState || '-')}/${esc(t.SubState || '-')}</td><td class="small muted">${fmtTime(t.LastTriggerUSec || t.LastTriggerUSecRealtime)}</td><td class="small muted">${fmtTime(t.NextElapseUSecRealtime || t.NextElapseUSec)}</td><td>${esc(t.Result || '-')}</td></tr>`).join('');
  const runButtons = (d.allowed_units || []).map(u => `<button class="btn small primary" data-run-backup="${esc(u)}">Ejecutar ${esc(u.replace('.service', ''))}</button>`).join('');
  $('#content').innerHTML = `<div class="panel"><div class="panel-head"><h2>Backup Center</h2><span class="small muted">Sin eliminación de snapshots, unlock, forget ni prune</span></div><div class="cards"><div class="card"><span class="k">Último /srv/backups</span><span class="v">${fmtTime(b.backup_dir_latest)}</span></div>${Object.entries(b.restic_snapshots || {}).map(([k, v]) => `<div class="card"><span class="k">Snapshot ${esc(k)}</span><span class="v">${fmtTime(v)}</span></div>`).join('')}</div>
    <h3>Ejecución manual autorizada</h3><div class="actions">${runButtons || '<span class="small muted">Sin unidades manuales permitidas</span>'}</div><p class="small muted">Requiere reautenticación y confirmación; no modifica ni borra repositorios.</p></div>
    <div class="panel"><h2>Timers</h2>${table(['Timer', 'Estado', 'Último', 'Próximo', 'Resultado'], timers.split('</tr>').filter(Boolean).map(x => x + '</tr>'), 'Sin datos de timers')}</div>
    <div class="panel"><h2>Snapshots por fecha</h2>${table(['Conjunto', 'Último snapshot'], snaps.split('</tr>').filter(Boolean).map(x => x + '</tr>'), 'Sin snapshots')}</div>
    <div class="panel"><h2>Logs recientes de respaldos</h2><div class="elog">${esc((a.log_lines || []).join('\n') || 'Sin logs')}</div></div>`;
  $$('#content [data-run-backup]').forEach(el => el.onclick = () => confirmAction({ title: 'Ejecutar respaldo ' + el.dataset.runBackup, description: 'Se iniciará la unidad systemd autorizada. No se ejecutarán unlock, forget ni prune.', requireReauth: true, confirmLabel: 'Ejecutar respaldo', onConfirm: async () => { await api('/api/backup/run', { method: 'POST', body: { unit: el.dataset.runBackup } }); loadView('backups', true); } }));
}

/* ---------- Cloud & Deployments ---------- */
function renderCloud(d) {
  const dok = d.dokploy || {}; const docker = d.docker || {}; const projects = dok.projects || []; const deployments = dok.deployments || [];
  const containers = docker.containers || []; const stats = Object.fromEntries((docker.stats || []).map(s => [s.Name || s.name, s]));
  const services = docker.services || []; const servicesState = d.services_state || {};
  const running = containers.filter(c => (c.State || '').toLowerCase() === 'running').length;
  const pg = containers.find(c => (c.Names || '').startsWith('dokploy-postgres'));
  const dokRunning = containers.some(c => (c.Names || '').startsWith('dokploy.') && (c.State || '').toLowerCase() === 'running');
  const projRows = projects.map(p => {
    const envs = p.environments || []; const svcCount = envs.reduce((n, e) => n + ['applications', 'compose', 'postgres', 'mysql', 'mariadb', 'mongo', 'redis', 'libsql'].reduce((m, k) => m + ((e[k] || []).length), 0), 0);
    return `<tr ${rowSearch([p.name, p.projectId, p.description].join(' '))}><td>${esc(p.name)}</td><td><code>${esc(p.projectId)}</code></td><td>${esc(envs.map(e => e.name).join(', '))}</td><td>${svcCount}</td><td class="small muted">${esc(p.description || '')}</td></tr>`;
  });
  const contRows = containers.map(c => {
    const name = c.Names || c.Name || ''; const st = stats[name] || {};
    return `<tr ${rowSearch([name, c.Image, c.State, c.Status, c.Ports].join(' '))}><td>${esc(name)}</td><td>${esc(c.Image)}</td><td>${esc(c.State)}</td><td>${esc(st.CPUPerc || '-')} / ${esc(st.MemUsage || '-')}</td><td class="small muted">${esc(c.Status || '')}</td><td class="small muted">${esc(c.Ports || '')}</td></tr>`;
  });
  const svcRows = services.map(s => `<tr ${rowSearch([s.Name, s.Image, s.Replicas].join(' '))}><td>${esc(s.Name)}</td><td>${esc(s.Mode || '')}</td><td>${esc(s.Replicas || '')}</td><td>${esc(s.Image || '')}</td><td class="small muted">${esc(s.Ports || '')}</td></tr>`);
  const depRows = deployments.slice(0, 20).map(x => `<tr ${rowSearch(JSON.stringify(x).slice(0, 200))}><td>${esc(x.title || x.name || x.status || '-')}</td><td>${esc(x.status || '-')}</td><td class="small muted">${fmtTime(x.createdAt || x.created_at || x.startedAt)}</td></tr>`);
  const df = (docker.docker_df || []).map(x => `<div class="elog" style="max-height:120px">${esc(x)}</div>`).join('');
  $('#content').innerHTML = `<div class="cards">
    <div class="card"><span class="k">Dokploy</span><span class="v">${dokRunning ? 'Activo' : 'Sin datos'}</span><span class="h">${esc(dok.error || 'API oficial de solo lectura')}</span></div>
    <div class="card"><span class="k">Proyectos</span><span class="v">${projects.length}</span><span class="h">${esc(projects.map(p => p.name).join(' · '))}</span></div>
    <div class="card"><span class="k">Contenedores</span><span class="v">${running}/${containers.length}</span><span class="h">Docker local</span></div>
    <div class="card"><span class="k">PostgreSQL Dokploy</span><span class="v">${pg ? esc(pg.State) : 'No visible'}</span><span class="h">${esc(pg ? pg.Status : '')}</span></div>
    <div class="card"><span class="k">Despliegues</span><span class="v">${deployments.length}</span><span class="h">historial API Dokploy</span></div>
    <div class="card"><span class="k">Almacenamiento</span><span class="v">${esc(d.state?.host?.disk_pct?.homelab ?? d.state?.host?.disk_pct?.root ?? '-')}%</span><span class="h">disco de datos</span></div>
  </div>
  <div class="panel"><div class="panel-head"><h2>Proyectos Dokploy</h2><a class="btn" href="${esc(dok.url || '#')}" target="_blank" rel="noopener">Abrir Dokploy</a></div>${table(['Proyecto', 'ID', 'Entornos', 'Servicios', 'Descripción'], projRows, 'Sin proyectos')}</div>
  <div class="grid2"><div class="panel"><h2>Contenedores y recursos</h2>${table(['Nombre', 'Imagen', 'Estado', 'CPU / Memoria', 'Status', 'Puertos'], contRows, 'Sin contenedores')}</div>
  <div class="panel"><h2>Servicios Swarm</h2>${table(['Servicio', 'Modo', 'Réplicas', 'Imagen', 'Puertos'], svcRows, 'Sin datos Swarm')}<h3>Docker disk usage</h3>${df || '<div class="elog">Sin datos</div>'}</div></div>
  <div class="panel"><h2>Historial de despliegues</h2>${table(['Despliegue', 'Estado', 'Fecha'], depRows, 'Sin despliegues registrados')}</div>`;
}

/* ---------- SOC ---------- */
function renderSoc(d) {
  const alerts = d.alerts || []; const act = alerts.filter(a => !a.resolved_at); const rows = alerts.map(a => `<tr ${rowSearch([a.severity, a.message, a.alert_key, a.note, a.acknowledged_by].join(' '))}><td>${a.resolved_at ? badge('resuelta', 'ok') : badge(a.severity, a.severity === 'critical' ? 'bad' : 'warn')}</td><td>${fmtTime(a.created_at)}</td><td>${esc(a.message)}</td><td class="small muted">${a.acknowledged_by ? `ack: ${esc(a.acknowledged_by)} · ${fmtTime(a.acknowledged_at)}${a.note ? '<br>' + esc(a.note) : ''}` : '-'}</td><td>${a.resolved_at ? fmtTime(a.resolved_at) : `<div class="actions"><button class="btn small" data-ack="${esc(a.id)}">Reconocer</button><button class="btn small danger" data-resolve="${esc(a.id)}">Cerrar</button></div>`}</td></tr>`).join('');
  const recs = (d.recommendations || []).map(r => `<li>${badge(r.severity, r.severity === 'critical' ? 'bad' : r.severity === 'warning' ? 'warn' : 'ok')} ${esc(r.text)}</li>`).join('');
  const audits = (d.audit || []).slice(0, 20).map(a => `<tr ${rowSearch([a.username, a.action, a.target, a.detail].join(' '))}><td class="small muted">${fmtTime(a.ts)}</td><td>${esc(a.username)}</td><td>${esc(a.action)}</td><td>${esc(a.target)}</td><td class="small muted">${esc(a.detail)}</td></tr>`).join('');
  const updates = d.updates || {}; const lines = updates.lines || [];
  $('#content').innerHTML = `<div class="cards"><div class="card"><span class="k">Alertas activas</span><span class="v">${act.length}</span><span class="h">${act.filter(a => a.severity === 'critical').length} críticas</span></div><div class="card"><span class="k">Incidentes recientes</span><span class="v">${alerts.length}</span><span class="h">historial visible</span></div><div class="card"><span class="k">Actualizaciones pendientes</span><span class="v">${lines.length}</span><span class="h">base local de pacman</span></div><div class="card"><span class="k">Logs firewall</span><span class="v">${(d.firewall_logs || []).length}</span><span class="h">UFW BLOCK 24 h</span></div></div>
    <div class="panel"><h2>Alertas e incidentes</h2>${table(['Estado', 'Inicio', 'Alerta', 'Reconocimiento', 'Acciones'], rows.split('</tr>').filter(Boolean).map(x => x + '</tr>'), 'Sin alertas')}</div>
    <div class="grid2"><div class="panel"><h2>Recomendaciones de hardening</h2><ul class="list-plain">${recs || '<li>Sin recomendaciones.</li>'}</ul></div><div class="panel"><h2>Actualizaciones pendientes</h2><div class="elog">${esc(lines.join('\n') || 'Sin actualizaciones pendientes en la base local')}</div></div></div>
    <div class="grid2"><div class="panel"><h2>Firewall: bloqueos recientes</h2><div class="elog">${esc((d.firewall_logs || []).join('\n') || 'Sin eventos UFW BLOCK')}</div></div><div class="panel"><h2>Eventos de autenticación (SSH/sudo)</h2><div class="elog">${esc((d.auth_events || []).join('\n') || 'Sin eventos recientes')}</div></div></div>
    <div class="panel"><div class="panel-head"><h2>Auditoría administrativa</h2><button class="btn small" data-export="audit">Exportar auditoría</button></div>${table(['Fecha', 'Usuario', 'Acción', 'Objetivo', 'Detalle'], audits.split('</tr>').filter(Boolean).map(x => x + '</tr>'), 'Sin actividad')}</div>`;
  $$('#content [data-ack]').forEach(b => b.onclick = () => confirmAction({ title: 'Reconocer alerta', description: 'Registra reconocimiento y evidencia sin cerrar el incidente.', needNote: true, confirmLabel: 'Reconocer', onConfirm: async (note) => { await api('/api/soc/alert/ack', { method: 'POST', body: { id: Number(b.dataset.ack), note } }); loadView('soc', true); } }));
  $$('#content [data-resolve]').forEach(b => b.onclick = () => confirmAction({ title: 'Cerrar alerta', description: 'Cierra el incidente con nota/evidencia. Si la condición persiste el colector puede generar una nueva alerta.', needNote: true, danger: true, confirmLabel: 'Cerrar alerta', onConfirm: async (note) => { await api('/api/soc/alert/resolve', { method: 'POST', body: { id: Number(b.dataset.resolve), note } }); loadView('soc', true); } }));
  $$('#content [data-export]').forEach(b => b.onclick = () => location.href = '/api/export.csv?type=' + encodeURIComponent(b.dataset.export));
  const mfaOn = !!S.me?.mfa_enabled, mfaAvail = !!S.me?.mfa_available;
  const sec = `<div class="panel"><div class="panel-head"><h2>Seguridad de la cuenta</h2><span class="small muted">${mfaOn ? 'MFA activo' : 'MFA inactivo'}</span></div>
    <p class="small muted">${mfaAvail ? '' : 'MFA no disponible: falta la dependencia opcional pyotp en el servidor.'}</p>
    ${mfaAvail ? `<div class="actions"><button class="btn ${mfaOn ? 'danger' : 'primary'}" id="mfaToggle">${mfaOn ? 'Desactivar MFA' : 'Activar MFA'}</button></div>` : ''}</div>`;
  $('#content').insertAdjacentHTML('beforeend', sec);
  const btn = $('#mfaToggle');
  if (btn) btn.onclick = () => mfaOn ? disableMfa() : enableMfa();
}

function enableMfa() {
  confirmAction({
    title: 'Activar MFA', description: 'Se pedirá tu contraseña y luego un código de tu aplicación TOTP.',
    requireReauth: true, confirmLabel: 'Continuar',
    onConfirm: async () => {
      const r = await api('/api/mfa/start', { method: 'POST' });
      openModal('Activar MFA',
        `<p>Secreto: <code id="mfaSecret">${esc(r.secret)}</code></p><p class="small muted">Añádelo en tu app TOTP (Google Authenticator, Aegis, 1Password…) o usa el URI:<br><code>${esc(r.uri)}</code></p>
         <label>Código de 6 dígitos<input id="mfaCode" maxlength="6" inputmode="numeric" autocomplete="one-time-code" required></label>
         <div id="mfaErr" class="small" style="color:#fca5a5"></div>`,
        `<button class="btn" id="mfaCancel">Cancelar</button><button class="btn primary" id="mfaConfirm">Confirmar</button>`);
      $('#mfaCancel').onclick = closeModal;
      $('#mfaConfirm').onclick = async () => {
        try {
          const res = await api('/api/mfa/enable', { method: 'POST', body: { code: $('#mfaCode').value } });
          openModal('Códigos de recuperación',
            `<p>Guárdalos en un lugar seguro: cada uno sirve una sola vez y no se vuelven a mostrar.</p><pre>${esc(res.recovery_codes.join('\n'))}</pre>`,
            `<button class="btn primary" id="mfaDone">Hecho</button>`);
          $('#mfaDone').onclick = () => { closeModal(); loadMe().then(() => loadView('audit', true)); };
        } catch (e) { $('#mfaErr').textContent = e.message; }
      };
    },
  });
}

function disableMfa() {
  openModal('Desactivar MFA',
    `<p>Escribe tu contraseña y un código vigente (o de recuperación).</p>
     <label>Contraseña<input id="mfaPass" type="password" required></label>
     <label>Código<input id="mfaCode" maxlength="10" required></label>
     <div id="mfaErr" class="small" style="color:#fca5a5"></div>`,
    `<button class="btn" id="mfaCancel">Cancelar</button><button class="btn danger" id="mfaConfirm">Desactivar</button>`);
  $('#mfaCancel').onclick = closeModal;
  $('#mfaConfirm').onclick = async () => {
    try {
      await api('/api/mfa/disable', { method: 'POST', body: { password: $('#mfaPass').value, code: $('#mfaCode').value } });
      closeModal(); toast('MFA desactivado'); loadMe().then(() => loadView('audit', true));
    } catch (e) { $('#mfaErr').textContent = e.message; }
  };
}

/* ---------- Audit ---------- */
function renderAudit(d) {
  const rows = (d.audit || []).map(a => `<tr ${rowSearch([a.username, a.action, a.target, a.detail, a.result, a.ip].join(' '))}><td class="small muted">${fmtTime(a.ts)}</td><td>${esc(a.username)}</td><td>${esc(a.action)}</td><td>${esc(a.target)}</td><td class="small muted">${esc(a.detail)}</td><td>${esc(a.ip)}</td><td>${a.result === 'ok' ? badge('ok', 'ok') : badge(a.result, 'bad')}</td></tr>`).join('');
  $('#content').innerHTML = `<div class="panel"><div class="panel-head"><h2>Auditoría de acciones administrativas</h2><div class="actions"><button class="btn small" data-export="audit">Exportar CSV</button></div></div>${table(['Fecha', 'Usuario', 'Acción', 'Objetivo', 'Detalle', 'IP', 'Resultado'], rows.split('</tr>').filter(Boolean).map(x => x + '</tr>'), 'Sin actividad')}</div>`;
  $$('#content [data-export]').forEach(b => b.onclick = () => location.href = '/api/export.csv?type=' + encodeURIComponent(b.dataset.export));
  const mfaOn = !!S.me?.mfa_enabled, mfaAvail = !!S.me?.mfa_available;
  const sec = `<div class="panel"><div class="panel-head"><h2>Seguridad de la cuenta</h2><span class="small muted">${mfaOn ? 'MFA activo' : 'MFA inactivo'}</span></div>
    <p class="small muted">${mfaAvail ? '' : 'MFA no disponible: falta la dependencia opcional pyotp en el servidor.'}</p>
    ${mfaAvail ? `<div class="actions"><button class="btn ${mfaOn ? 'danger' : 'primary'}" id="mfaToggle">${mfaOn ? 'Desactivar MFA' : 'Activar MFA'}</button></div>` : ''}</div>`;
  $('#content').insertAdjacentHTML('beforeend', sec);
  const btn = $('#mfaToggle');
  if (btn) btn.onclick = () => mfaOn ? disableMfa() : enableMfa();
}

function enableMfa() {
  confirmAction({
    title: 'Activar MFA', description: 'Se pedirá tu contraseña y luego un código de tu aplicación TOTP.',
    requireReauth: true, confirmLabel: 'Continuar',
    onConfirm: async () => {
      const r = await api('/api/mfa/start', { method: 'POST' });
      openModal('Activar MFA',
        `<p>Secreto: <code id="mfaSecret">${esc(r.secret)}</code></p><p class="small muted">Añádelo en tu app TOTP (Google Authenticator, Aegis, 1Password…) o usa el URI:<br><code>${esc(r.uri)}</code></p>
         <label>Código de 6 dígitos<input id="mfaCode" maxlength="6" inputmode="numeric" autocomplete="one-time-code" required></label>
         <div id="mfaErr" class="small" style="color:#fca5a5"></div>`,
        `<button class="btn" id="mfaCancel">Cancelar</button><button class="btn primary" id="mfaConfirm">Confirmar</button>`);
      $('#mfaCancel').onclick = closeModal;
      $('#mfaConfirm').onclick = async () => {
        try {
          const res = await api('/api/mfa/enable', { method: 'POST', body: { code: $('#mfaCode').value } });
          openModal('Códigos de recuperación',
            `<p>Guárdalos en un lugar seguro: cada uno sirve una sola vez y no se vuelven a mostrar.</p><pre>${esc(res.recovery_codes.join('\n'))}</pre>`,
            `<button class="btn primary" id="mfaDone">Hecho</button>`);
          $('#mfaDone').onclick = () => { closeModal(); loadMe().then(() => loadView('audit', true)); };
        } catch (e) { $('#mfaErr').textContent = e.message; }
      };
    },
  });
}

function disableMfa() {
  openModal('Desactivar MFA',
    `<p>Escribe tu contraseña y un código vigente (o de recuperación).</p>
     <label>Contraseña<input id="mfaPass" type="password" required></label>
     <label>Código<input id="mfaCode" maxlength="10" required></label>
     <div id="mfaErr" class="small" style="color:#fca5a5"></div>`,
    `<button class="btn" id="mfaCancel">Cancelar</button><button class="btn danger" id="mfaConfirm">Desactivar</button>`);
  $('#mfaCancel').onclick = closeModal;
  $('#mfaConfirm').onclick = async () => {
    try {
      await api('/api/mfa/disable', { method: 'POST', body: { password: $('#mfaPass').value, code: $('#mfaCode').value } });
      closeModal(); toast('MFA desactivado'); loadMe().then(() => loadView('audit', true));
    } catch (e) { $('#mfaErr').textContent = e.message; }
  };
}

/* ---------- boot ---------- */
function bindShell() {
  $$('#nav button').forEach(b => b.onclick = () => { S.selectedService = null; loadView(b.dataset.view); });
  $('#refresh').onclick = () => loadView(S.view);
  $('#export').onclick = () => location.href = '/api/export.csv?type=' + encodeURIComponent(S.exportType);
  $('#search').oninput = applyFilter;
  $('#logout').onclick = async () => { try { await api('/api/logout', { method: 'POST', body: {} }); } catch (e) {} location.href = '/login'; };
  $('#bell').onclick = () => {
    const alerts = (S.data && S.data.alerts || []).filter(a => !a.resolved_at); if (!alerts.length) { toast('Sin alertas activas', 'info'); return; }
    openModal('Alertas activas', `<ul class="list-plain">${alerts.map(a => `<li>${badge(a.severity, a.severity === 'critical' ? 'bad' : 'warn')} ${esc(a.message)} <span class="small muted">${fmtTime(a.created_at)}</span></li>`).join('')}</ul>`, '<button class="btn" id="modalCancel">Cerrar</button>');
    $('#modalCancel').onclick = closeModal;
  };
  $('#modalX').onclick = closeModal;
  document.addEventListener('keydown', e => { if (e.key === 'Escape') closeModal(); });
  window.addEventListener('resize', () => { if (S.view === 'dashboard' && S.data) drawChart(S.data.metrics || []); });
}
async function boot() {
  bindShell();
  try { await loadMe(); } catch (e) { return; }
  loadView('dashboard');
  S.timer = setInterval(() => { if ($('#modal').classList.contains('hidden') && !document.activeElement.matches('input,textarea,select')) loadView(S.view, true); }, 10000);
}
boot();
