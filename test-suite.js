import assert from 'assert';
import db, { initDatabase } from './database/db.js';
import {
  calculateNetworkScore,
  evaluateHandoverDecision,
  normalizeSignal,
  normalizeLatency,
  normalizePacketLoss,
  normalizeJitter,
  WEIGHTS,
} from './services/scoringService.js';
import { generateRealisticMetrics, recordMeasurement, tickMonitoring } from './services/simulationService.js';
import { executeHandoverSimulation, getHandoverHistory, getHandoverStatistics } from './services/handoverService.js';
import { getAnalyticsSummary, getNetworkPerformanceSeries, generateCsvExport } from './services/analyticsService.js';

console.log('====================================================');
console.log('CALLROUTE COMPREHENSIVE SYSTEM VERIFICATION TEST SUITE');
console.log('====================================================\n');

async function runTests() {
  let passed = 0;
  let failed = 0;

  function test(name, fn) {
    try {
      fn();
      console.log(`[PASS] ${name}`);
      passed++;
    } catch (err) {
      console.error(`[FAIL] ${name}:`, err.message);
      failed++;
    }
  }

  async function asyncTest(name, fn) {
    try {
      await fn();
      console.log(`[PASS] ${name}`);
      passed++;
    } catch (err) {
      console.error(`[FAIL] ${name}:`, err.message);
      failed++;
    }
  }

  // --- MODULE 1 TESTS: NETWORK MONITORING AND DATA COLLECTION ---
  console.log('--- TESTING MODULE 1: MONITORING & DATA COLLECTION ---');

  test('Database is initialized with all 3 tables', () => {
    initDatabase();
    const tables = db.prepare("SELECT name FROM sqlite_master WHERE type='table'").all().map(t => t.name);
    assert(tables.includes('network_metrics'), 'network_metrics table missing');
    assert(tables.includes('handover_logs'), 'handover_logs table missing');
    assert(tables.includes('application_settings'), 'application_settings table missing');
  });

  test('Realistic simulated metrics generation for Wi-Fi and Mobile Data', () => {
    const wifi = generateRealisticMetrics('Wi-Fi', 'DYNAMIC');
    assert.strictEqual(wifi.network_type, 'Wi-Fi');
    assert(wifi.signal_strength >= -110 && wifi.signal_strength <= -30, 'Wi-Fi signal out of range');
    assert(wifi.latency >= 10 && wifi.latency <= 250, 'Wi-Fi latency out of range');
    assert(wifi.packet_loss >= 0 && wifi.packet_loss <= 15, 'Wi-Fi loss out of range');
    assert(wifi.jitter >= 1 && wifi.jitter <= 50, 'Wi-Fi jitter out of range');
    assert(wifi.availability === 1, 'Wi-Fi should be available');
    assert(wifi.quality_score >= 0 && wifi.quality_score <= 100, 'Score must be between 0 and 100');

    const mobile = generateRealisticMetrics('Mobile Data', 'DYNAMIC');
    assert.strictEqual(mobile.network_type, 'Mobile Data');
    assert(mobile.quality_score >= 0 && mobile.quality_score <= 100, 'Score must be between 0 and 100');
  });

  test('Measurement record insertion into SQLite', () => {
    const metric = {
      network_type: 'Wi-Fi',
      signal_strength: -58.5,
      latency: 24.2,
      jitter: 4.1,
      packet_loss: 0.15,
      availability: 1,
      quality_score: 88.5,
    };
    const row = recordMeasurement(metric);
    assert(row.id > 0, 'Measurement row ID must be greater than 0');

    const stored = db.prepare('SELECT * FROM network_metrics WHERE id = ?').get(row.id);
    assert.strictEqual(stored.network_type, 'Wi-Fi');
    assert.strictEqual(stored.signal_strength, -58.5);
    assert.strictEqual(stored.quality_score, 88.5);
  });

  test('tickMonitoring generates and stores both networks', () => {
    const beforeCount = db.prepare('SELECT COUNT(*) as count FROM network_metrics').get().count;
    const tick = tickMonitoring('DYNAMIC');
    const afterCount = db.prepare('SELECT COUNT(*) as count FROM network_metrics').get().count;
    assert.strictEqual(afterCount, beforeCount + 2, 'tickMonitoring should insert 2 records');
    assert(tick.wifi.id, 'Wi-Fi tick ID must exist');
    assert(tick.mobile.id, 'Mobile tick ID must exist');
  });

  // --- MODULE 2 TESTS: ROUTE SCORING AND HANDOVER DECISION ---
  console.log('\n--- TESTING MODULE 2: ROUTE SCORING & DECISION LOGIC ---');

  test('Weighted scoring weights sum to 100%', () => {
    const sum = WEIGHTS.signalStrength + WEIGHTS.latency + WEIGHTS.packetLoss + WEIGHTS.jitter + WEIGHTS.availability;
    assert.strictEqual(Math.round(sum * 100), 100, 'Weights must sum exactly to 100%');
    assert.strictEqual(WEIGHTS.signalStrength, 0.30);
    assert.strictEqual(WEIGHTS.latency, 0.25);
    assert.strictEqual(WEIGHTS.packetLoss, 0.20);
    assert.strictEqual(WEIGHTS.jitter, 0.15);
    assert.strictEqual(WEIGHTS.availability, 0.10);
  });

  test('Normalizations: Stronger signal produces higher score', () => {
    const weakSignalScore = normalizeSignal(-95);
    const strongSignalScore = normalizeSignal(-45);
    assert(strongSignalScore > weakSignalScore, 'Strong signal must produce higher score than weak signal');
  });

  test('Normalizations: Lower latency, jitter and packet loss produce higher score', () => {
    assert(normalizeLatency(20) > normalizeLatency(150), 'Lower latency must produce higher score');
    assert(normalizeJitter(3) > normalizeJitter(35), 'Lower jitter must produce higher score');
    assert(normalizePacketLoss(0.1) > normalizePacketLoss(5.0), 'Lower packet loss must produce higher score');
  });

  test('Unavailable network handling: score must be 0 and excluded', () => {
    const offlineMetric = {
      network_type: 'Wi-Fi',
      signal_strength: -50,
      latency: 20,
      jitter: 2,
      packet_loss: 0,
      availability: 0,
    };
    const score = calculateNetworkScore(offlineMetric);
    assert.strictEqual(score.totalScore, 0, 'Unavailable network score must be 0');
    assert.strictEqual(score.isAvailable, false, 'isAvailable must be false');

    const decision = evaluateHandoverDecision({
      currentNetwork: 'Mobile Data',
      candidateNetwork: 'Wi-Fi',
      currentScore: 70,
      candidateScore: 0,
      candidateAvailable: false,
      handoverThreshold: 10,
    });
    assert.strictEqual(decision.recommendHandover, false, 'Must not recommend handover to unavailable network');
    assert.strictEqual(decision.recommendedNetwork, 'Mobile Data');
  });

  test('Handover Decision Logic: Threshold check', () => {
    // Case 1: Candidate score > current score + threshold -> Recommend Handover
    const d1 = evaluateHandoverDecision({
      currentNetwork: 'Wi-Fi',
      candidateNetwork: 'Mobile Data',
      currentScore: 60,
      candidateScore: 75, // +15 pts > threshold of 10
      candidateAvailable: true,
      handoverThreshold: 10,
      cooldownPeriod: 30,
    });
    assert.strictEqual(d1.recommendHandover, true, 'Should recommend handover when scoreDiff > threshold');
    assert.strictEqual(d1.recommendedNetwork, 'Mobile Data');

    // Case 2: Candidate score > current score, but within threshold -> Maintain current
    const d2 = evaluateHandoverDecision({
      currentNetwork: 'Wi-Fi',
      candidateNetwork: 'Mobile Data',
      currentScore: 70,
      candidateScore: 75, // +5 pts <= threshold of 10
      candidateAvailable: true,
      handoverThreshold: 10,
      cooldownPeriod: 30,
    });
    assert.strictEqual(d2.recommendHandover, false, 'Should maintain current when scoreDiff <= threshold');
    assert.strictEqual(d2.recommendedNetwork, 'Wi-Fi');
  });

  test('Handover Decision Logic: Cooldown period check', () => {
    // Recent handover occurred 5 seconds ago, cooldown is 30s
    const recentHandoverTime = new Date(Date.now() - 5000).toISOString();
    const d3 = evaluateHandoverDecision({
      currentNetwork: 'Wi-Fi',
      candidateNetwork: 'Mobile Data',
      currentScore: 50,
      candidateScore: 85, // +35 pts
      candidateAvailable: true,
      handoverThreshold: 10,
      cooldownPeriod: 30,
      lastHandoverTimestamp: recentHandoverTime,
    });
    assert.strictEqual(d3.recommendHandover, false, 'Cooldown must block handover');
    assert.strictEqual(d3.inCooldown, true, 'inCooldown must be true');
    assert(d3.secondsRemainingInCooldown > 0, 'Seconds remaining must be positive');
  });

  // --- MODULE 3 TESTS: HANDOVER MANAGEMENT & ANALYTICS ---
  console.log('\n--- TESTING MODULE 3: HANDOVER SIMULATION, LOGGING & ANALYTICS ---');

  await asyncTest('Simulate successful handover', async () => {
    const res = await executeHandoverSimulation({
      sourceNetwork: 'Wi-Fi',
      destinationNetwork: 'Mobile Data',
      forceFailure: false,
    });
    assert.strictEqual(res.status, 'SUCCESS');
    assert(res.handoverDelay >= 100 && res.handoverDelay <= 600, 'Handover delay should be realistic');
    assert.strictEqual(res.previousNetwork, 'Wi-Fi');
    assert.strictEqual(res.destinationNetwork, 'Mobile Data');

    // Verify active_network was updated in settings
    const settings = db.prepare('SELECT * FROM application_settings ORDER BY id DESC LIMIT 1').get();
    assert.strictEqual(settings.active_network, 'Mobile Data');
  });

  await asyncTest('Simulate failed handover', async () => {
    const res = await executeHandoverSimulation({
      sourceNetwork: 'Mobile Data',
      destinationNetwork: 'Wi-Fi',
      forceFailure: true,
      failureReasonOverride: 'Carrier core authentication timeout',
    });
    assert.strictEqual(res.status, 'FAILED');
    assert.strictEqual(res.failure_reason, 'Carrier core authentication timeout');

    // Verify active_network remained Mobile Data
    const settings = db.prepare('SELECT * FROM application_settings ORDER BY id DESC LIMIT 1').get();
    assert.strictEqual(settings.active_network, 'Mobile Data');
  });

  test('Handover history retrieval and filtering', () => {
    const all = getHandoverHistory({ limit: 50 });
    assert(all.logs.length > 0, 'Handover history should have records');
    assert(all.total > 0, 'Total should be positive');

    const successOnly = getHandoverHistory({ status: 'SUCCESS' });
    successOnly.logs.forEach(l => assert.strictEqual(l.status, 'SUCCESS'));

    const failedOnly = getHandoverHistory({ status: 'FAILED' });
    failedOnly.logs.forEach(l => assert.strictEqual(l.status, 'FAILED'));
  });

  test('Handover statistics calculations', () => {
    const stats = getHandoverStatistics();
    assert(stats.totalAttempts >= stats.successfulHandovers + stats.failedHandovers);
    assert(stats.successRate >= 0 && stats.successRate <= 100);
    assert(stats.averageDelay > 0);
  });

  test('Performance analytics summary', () => {
    const summary = getAnalyticsSummary();
    assert(summary.handovers.totalAttempts > 0);
    assert(summary.averages.avgSignal !== undefined);
    assert(summary.averages.avgLatency !== undefined);
    assert(summary.averages.avgPacketLoss !== undefined);
    assert(summary.averages.avgScore !== undefined);
  });

  test('Time-series data generation for Recharts', () => {
    const series = getNetworkPerformanceSeries({ limit: 20 });
    assert(Array.isArray(series), 'Series must be an array');
    assert(series.length > 0, 'Series must have data points');
    const pt = series[0];
    assert(pt.time, 'Point must have time property');
  });

  test('CSV export generation for all 3 datasets', () => {
    const metricsCsv = generateCsvExport('metrics');
    assert(metricsCsv.filename.includes('network_metrics'));
    assert(metricsCsv.content.includes('signal_strength'));

    const handoversCsv = generateCsvExport('handovers');
    assert(handoversCsv.filename.includes('handover_history'));
    assert(handoversCsv.content.includes('handover_delay'));

    const statsCsv = generateCsvExport('statistics');
    assert(statsCsv.filename.includes('performance_statistics'));
    assert(statsCsv.content.includes('Total Handover Attempts'));
  });

  console.log('\n====================================================');
  console.log(`TEST SUMMARY: ${passed} PASSED, ${failed} FAILED`);
  console.log('====================================================');

  if (failed > 0) {
    process.exit(1);
  } else {
    process.exit(0);
  }
}

runTests();
