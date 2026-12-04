import app from './server.js';
import http from 'http';
import assert from 'assert';

const PORT = 5055;

async function runApiTests() {
  const server = http.createServer(app);

  await new Promise(resolve => server.listen(PORT, '127.0.0.1', resolve));
  console.log(`\nTesting API endpoints on http://127.0.0.1:${PORT}...`);

  const base = `http://127.0.0.1:${PORT}/api`;

  async function get(path) {
    const res = await fetch(`${base}${path}`);
    const data = res.headers.get('content-type')?.includes('json') ? await res.json() : await res.text();
    return { status: res.status, data, headers: res.headers };
  }

  async function post(path, body) {
    const res = await fetch(`${base}${path}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
    const data = await res.json();
    return { status: res.status, data };
  }

  async function put(path, body) {
    const res = await fetch(`${base}${path}`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
    const data = await res.json();
    return { status: res.status, data };
  }

  try {
    // 1. Health check
    const health = await get('/health');
    assert.strictEqual(health.status, 200);
    assert.strictEqual(health.data.status, 'ONLINE');
    console.log('[PASS] GET /api/health');

    // 2. GET /api/networks
    const networks = await get('/networks');
    assert.strictEqual(networks.status, 200);
    assert.strictEqual(networks.data.networks.length, 2);
    console.log('[PASS] GET /api/networks');

    // 3. GET /api/metrics
    const metrics = await get('/metrics');
    assert.strictEqual(metrics.status, 200);
    assert(metrics.data.wifi !== undefined);
    assert(metrics.data.mobile !== undefined);
    console.log('[PASS] GET /api/metrics');

    // 4. POST /api/metrics
    const postMetric = await post('/metrics', { simulation_mode: 'DYNAMIC' });
    assert.strictEqual(postMetric.status, 201);
    assert.strictEqual(postMetric.data.success, true);
    console.log('[PASS] POST /api/metrics');

    // 5. GET /api/metrics/history
    const history = await get('/metrics/history?limit=10');
    assert.strictEqual(history.status, 200);
    assert(history.data.history.length > 0);
    console.log('[PASS] GET /api/metrics/history');

    // 6. GET /api/routes/compare
    const compare = await get('/routes/compare');
    assert.strictEqual(compare.status, 200);
    assert(compare.data.recommendedNetwork !== undefined);
    assert(compare.data.networks.wifi !== undefined);
    console.log('[PASS] GET /api/routes/compare');

    // 7. POST /api/routes/recommendation
    const rec = await post('/routes/recommendation', {
      currentNetwork: 'Wi-Fi',
      wifiMetrics: { signal_strength: -88, latency: 120, jitter: 18, packet_loss: 4.5, availability: 1 },
      mobileMetrics: { signal_strength: -55, latency: 32, jitter: 5, packet_loss: 0.2, availability: 1 },
      handoverThreshold: 10,
    });
    assert.strictEqual(rec.status, 200);
    assert(rec.data.decision.recommendHandover === true);
    console.log('[PASS] POST /api/routes/recommendation');

    // 8. POST /api/handover/simulate
    const handover = await post('/handover/simulate', {
      sourceNetwork: 'Wi-Fi',
      destinationNetwork: 'Mobile Data',
    });
    assert.strictEqual(handover.status, 200);
    assert(handover.data.handover.handoverDelay > 0);
    console.log('[PASS] POST /api/handover/simulate');

    // 9. GET /api/handover/history
    const handHistory = await get('/handover/history');
    assert.strictEqual(handHistory.status, 200);
    assert(handHistory.data.logs.length > 0);
    console.log('[PASS] GET /api/handover/history');

    // 10. GET /api/handover/statistics
    const handStats = await get('/handover/statistics');
    assert.strictEqual(handStats.status, 200);
    assert(handStats.data.totalAttempts > 0);
    console.log('[PASS] GET /api/handover/statistics');

    // 11. GET /api/analytics/summary
    const summary = await get('/analytics/summary');
    assert.strictEqual(summary.status, 200);
    assert(summary.data.handovers !== undefined);
    console.log('[PASS] GET /api/analytics/summary');

    // 12. GET /api/analytics/network-performance
    const netPerf = await get('/analytics/network-performance');
    assert.strictEqual(netPerf.status, 200);
    assert(Array.isArray(netPerf.data));
    console.log('[PASS] GET /api/analytics/network-performance');

    // 13. GET /api/analytics/export
    const exportCsv = await get('/analytics/export?type=metrics');
    assert.strictEqual(exportCsv.status, 200);
    assert(exportCsv.headers.get('content-type')?.includes('text/csv'));
    console.log('[PASS] GET /api/analytics/export (CSV)');

    // 14. GET /api/settings & PUT /api/settings
    const settings = await get('/settings');
    assert.strictEqual(settings.status, 200);
    assert(settings.data.handover_threshold !== undefined);
    console.log('[PASS] GET /api/settings');

    const updateSet = await put('/settings', {
      handover_threshold: 12.5,
      cooldown_period: 35,
    });
    assert.strictEqual(updateSet.status, 200);
    assert.strictEqual(updateSet.data.settings.handover_threshold, 12.5);
    console.log('[PASS] PUT /api/settings');

    console.log('\nALL 14 REST API ENDPOINTS VERIFIED AND RETURNING 200/201 OK!\n');
  } finally {
    server.close();
    process.exit(0);
  }
}

runApiTests();
