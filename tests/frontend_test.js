#!/usr/bin/env node
/* Frontend regression tests: executes the real app.js under a minimal DOM stub.
 * Covers the flat-chart bug (latency vs latency_ms), the alert counter and the
 * critical banner. Run: node tests/frontend_test.js */
const fs = require('fs');
const path = require('path');
const vm = require('vm');
const assert = require('assert');

function makeElement(sel) {
  const classes = new Set();
  return {
    sel, innerHTML: '', textContent: '', className: '', dataset: {}, style: {},
    clientWidth: 600, clientHeight: 200, width: 0, height: 0,
    classList: {
      add: (c) => classes.add(c),
      remove: (c) => classes.delete(c),
      contains: (c) => classes.has(c),
      toggle: (c, on) => (on === false ? classes.delete(c) : classes.add(c)),
    },
    getContext: () => noop,
    addEventListener() {}, focus() {},
  };
}

const noopTarget = new Proxy(function () {}, {
  get: () => noopTarget, apply: () => noopTarget, set: () => true,
});
const noop = noopTarget;

const elements = new Map();
const document = {
  querySelector(sel) {
    if (!elements.has(sel)) elements.set(sel, makeElement(sel));
    return elements.get(sel);
  },
  querySelectorAll() { return []; },
  addEventListener() {},
  createElement() { return makeElement('created'); },
  activeElement: { matches: () => false },
};
const window = { devicePixelRatio: 1, addEventListener() {}, location: { href: '' } };

let source = fs.readFileSync(path.join(__dirname, '..', 'backend', 'web', 'app.js'), 'utf8');
source = source.replace(/^boot\(\);\s*$/m, '');

const context = {
  document, window, console, Math, Date, JSON, Number, String, Object, Array, Set,
  setTimeout, clearTimeout, setInterval: () => 0, clearInterval: () => {},
  fetch: async () => { throw new Error('fetch no configurado'); },
  location: window.location,
  encodeURIComponent, decodeURIComponent,
};
vm.createContext(context);
vm.runInContext(source, context, { filename: 'app.js' });

const metricValue = context.metricValue;
const renderDashboard = context.renderDashboard;
const loadView = context.loadView;

function metricsFixture() {
  const rows = [];
  for (let i = 0; i < 5; i++) {
    rows.push({
      ts: 1000 + i * 300, latency_ms: 10 + i, load1: 0.5 + i / 10,
      mem_avail_mb: 1000 + i, disk_root: 40 + i, rx_bytes: i * 1000, tx_bytes: i * 500,
    });
  }
  return rows;
}

const baseState = {
  ts: 1200, host: { hostname: 'demo-node', uptime_s: 100, load1: 0.5, cpu_count: 2, mem_avail_mb: 900, disk_pct: { root: 42 } },
  network: { interfaces: [], tailscale: {}, default_route: '' },
  firewall: { ufw_active: true, rules_count: 3 }, services: {}, internet: { ok: true, http: 200, latency_ms: 12 },
  ap: {}, leases: [], backups: {},
};
const alert = (id, sev, resolved) => ({ id, severity: sev, message: 'm' + id, created_at: 1, resolved_at: resolved || null, alert_key: 'k' + id });

function dashboardFixture(alerts) {
  return { app_version: 'test', state: baseState, known: [], devices: [], alerts, metrics: metricsFixture(), reservations: [], observations: [], recommendations: [] };
}

async function main() {
  // 1. Chart uses the real column (latency -> latency_ms).
  const latency = metricValue(metricsFixture(), 'latency').map(p => p.v);
  assert.deepStrictEqual(latency, [10, 11, 12, 13, 14], 'latency debe leer latency_ms');

  // 2. Every selectable metric maps to an existing column.
  const expected = { load: 0.5, mem_avail_mb: 1000, disk_root: 40 };
  for (const [metric, value] of Object.entries(expected)) {
    assert.strictEqual(metricValue(metricsFixture(), metric)[0].v, value, 'métrica ' + metric);
  }
  assert.ok(metricValue(metricsFixture(), 'traffic')[1].v > 0, 'traffic debe calcular bps');

  // 3. Counter counts only unresolved alerts.
  context.fetch = async () => ({ ok: true, status: 200, headers: { get: () => 'application/json' }, json: async () => dashboardFixture([alert(1, 'critical'), alert(2, 'warning'), alert(3, 'warning', 99)]) });
  await loadView('dashboard');
  assert.strictEqual(document.querySelector('#bellCount').textContent, 2, 'contador de alertas activas');

  // 4. Acknowledged-but-open alerts still count; resolving them clears the banner.
  const acknowledged = Object.assign(alert(4, 'warning'), { acknowledged_by: 'admin', acknowledged_at: 5 });
  context.fetch = async () => ({ ok: true, status: 200, headers: { get: () => 'application/json' }, json: async () => dashboardFixture([acknowledged]) });
  await loadView('dashboard');
  assert.strictEqual(document.querySelector('#bellCount').textContent, 1, 'reconocer no cierra la alerta');

  // 5. Banner reflects critical alerts and disappears when none are active.
  context.fetch = async () => ({ ok: true, status: 200, headers: { get: () => 'application/json' }, json: async () => dashboardFixture([alert(5, 'critical')]) });
  await loadView('dashboard');
  assert.ok(!document.querySelector('#banner').classList.contains('hidden'), 'banner visible con crítica');

  context.fetch = async () => ({ ok: true, status: 200, headers: { get: () => 'application/json' }, json: async () => dashboardFixture([alert(6, 'critical', 10)]) });
  await loadView('dashboard');
  assert.ok(document.querySelector('#banner').classList.contains('hidden'), 'banner oculto sin críticas activas');

  // 6. Leaving the dashboard hides a stale banner.
  context.fetch = async () => ({ ok: true, status: 200, headers: { get: () => 'application/json' }, json: async () => ({ known: [], devices: [], reservations: [], observations: [] }) });
  await loadView('devices');
  assert.ok(document.querySelector('#banner').classList.contains('hidden'), 'banner oculto fuera del dashboard');

  console.log('frontend tests OK (6 comprobaciones)');
}

main().catch((err) => { console.error(err); process.exit(1); });
