import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import { AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import express from 'express';
import jwt from 'jsonwebtoken';
import { DashboardService, FindingsRepository } from '../services/dashboardService';
import { ReportService } from '../services/reportService';
import { createDashboardRouter } from './dashboard';
import { createReportsRouter } from './reports';

const TEST_JWT_SECRET = 'test-only-jwt-secret';

function createMemoryRepo(initial: any[]): FindingsRepository {
  const items = [...initial];
  return {
    async findMany() {
      return [...items];
    },
    async findByIdOrFindingId(id: string) {
      return items.find((i) => i.id === id || i.findingId === id) || null;
    },
    async updateFinding(id: string, data: Record<string, any>) {
      const idx = items.findIndex((i) => i.id === id);
      if (idx === -1) throw new Error('Not found');
      items[idx] = { ...items[idx], ...data };
      return items[idx];
    },
  };
}

function createTestApp(dashboardService: DashboardService, reportService: ReportService) {
  const app = express();
  app.use(express.json());

  const authMiddleware = (req: any, res: any, next: any) => {
    const authHeader = req.headers.authorization;
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      return res.status(401).json({ error: 'Missing token' });
    }
    try {
      req.user = jwt.verify(authHeader.split(' ')[1], TEST_JWT_SECRET);
      return next();
    } catch {
      return res.status(401).json({ error: 'Invalid token' });
    }
  };

  app.use('/api/dashboard', authMiddleware, createDashboardRouter(dashboardService));
  app.use('/api/reports', authMiddleware, createReportsRouter(reportService));
  return app;
}

async function listenApp(app: express.Express): Promise<{ server: http.Server; baseUrl: string }> {
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;
  return { server, baseUrl: `http://127.0.0.1:${port}` };
}

async function runTests() {
  console.log('--- RUNNING PHASE 6 DASHBOARD & REPORTS TESTS ---');
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'nexusai-p6-'));
  const enrichmentPath = path.join(tmpDir, 'enrichments.json');

  const aliceToken = jwt.sign({ username: 'alice' }, TEST_JWT_SECRET);
  const bobToken = jwt.sign({ username: 'bob' }, TEST_JWT_SECRET);
  const charlieToken = jwt.sign({ username: 'charlie' }, TEST_JWT_SECRET);

  const repo = createMemoryRepo([
    {
      id: 'f-1',
      findingId: 'SAST-1',
      title: '=CMD("malicious") SQL Injection',
      description: 'Raw SQL query.',
      severity: 'CRITICAL',
      status: 'OPEN',
      source: 'SAST',
      cwe: 'CWE-89',
      cve: 'CVE-2024-1111',
      file: 'src/auth.ts',
      line: 10,
      createdAt: '2026-12-01T10:00:00Z',
    },
    {
      id: 'f-2',
      findingId: 'SAST-2',
      title: 'Unscored Low Finding',
      description: 'Minor issue.',
      severity: 'LOW',
      status: 'RESOLVED',
      humanDecision: 'ACCEPTED',
      source: 'MANUAL',
      cwe: 'CWE-200',
      file: 'src/info.ts',
      line: 5,
      createdAt: '2026-12-02T10:00:00Z',
    },
    {
      id: 'f-3',
      findingId: 'BOB-1',
      title: 'Bob Private Secret',
      description: 'Hardcoded key.',
      severity: 'HIGH',
      status: 'OPEN',
      source: 'SAST',
      createdAt: '2026-12-02T12:00:00Z',
    },
  ]);

  const dashboardService = new DashboardService(repo, { enrichmentPath });
  dashboardService.setFindingOwner('f-1', 'alice');
  dashboardService.setFindingOwner('f-2', 'alice');
  dashboardService.setFindingOwner('f-3', 'bob');

  // Seed enrichment for f-1 with risk assessment
  const enrichments = JSON.parse(fs.readFileSync(enrichmentPath, 'utf-8'));
  enrichments['f-1'].riskAssessment = {
    cvss: { available: true, base_score: 9.8, version: '3.1', severity: 'CRITICAL' },
    epss: { available: true, epss_probability: 0.75, percentile: 0.95 },
    internal_risk_score: 91.2,
    overall_priority: 'CRITICAL',
    completeness: { status: 'COMPLETE' },
  };
  fs.writeFileSync(enrichmentPath, JSON.stringify(enrichments));

  const reportService = new ReportService(dashboardService);
  const app = createTestApp(dashboardService, reportService);
  const { server, baseUrl } = await listenApp(app);

  try {
    // 1. Auth required
    const unauth = await fetch(`${baseUrl}/api/dashboard/summary`);
    assert.equal(unauth.status, 401);
    console.log('✓ 1. Unauthenticated dashboard request rejected (401)');

    // 2. Summary aggregation & missing risk data
    const sumRes = await fetch(`${baseUrl}/api/dashboard/summary`, {
      headers: { Authorization: `Bearer ${aliceToken}` },
    });
    assert.equal(sumRes.status, 200);
    const sum: any = await sumRes.json();
    assert.equal(sum.total, 2);
    assert.equal(sum.critical, 1);
    assert.equal(sum.low, 1);
    assert.equal(sum.unknownOrUnassessed, 1);
    assert.equal(sum.resolvedCount, 1);
    console.log('✓ 2. Dashboard summary aggregation and missing-risk tracking passed');

    // 3. Analytics & trends
    const anaRes = await fetch(`${baseUrl}/api/dashboard/analytics`, {
      headers: { Authorization: `Bearer ${aliceToken}` },
    });
    assert.equal(anaRes.status, 200);
    const ana: any = await anaRes.json();
    assert.equal(ana.trendsOverTime.length, 2);
    assert.equal(ana.cvssDistribution['9.0-10.0'], 1);
    assert.equal(ana.cvssDistribution.Unscored, 1);
    console.log('✓ 3. Dashboard analytics and real trend grouping passed');

    // 4. Filters, pagination & owner isolation
    const filtRes = await fetch(`${baseUrl}/api/dashboard/findings?severity=CRITICAL&page=1&pageSize=10`, {
      headers: { Authorization: `Bearer ${aliceToken}` },
    });
    assert.equal(filtRes.status, 200);
    const filt: any = await filtRes.json();
    assert.equal(filt.total, 1);
    assert.equal(filt.data[0].findingId, 'SAST-1');

    const crossRes = await fetch(`${baseUrl}/api/dashboard/findings/f-3`, {
      headers: { Authorization: `Bearer ${aliceToken}` },
    });
    assert.equal(crossRes.status, 404);

    const bobRes = await fetch(`${baseUrl}/api/dashboard/summary`, {
      headers: { Authorization: `Bearer ${bobToken}` },
    });
    const bobSum: any = await bobRes.json();
    assert.equal(bobSum.total, 1);
    console.log('✓ 4. Filtering, pagination, and owner-level isolation passed');

    // 5. Empty findings handling (charlie has 0 findings)
    const emptyRes = await fetch(`${baseUrl}/api/reports/security`, {
      headers: { Authorization: `Bearer ${charlieToken}` },
    });
    assert.equal(emptyRes.status, 200);
    const emptyRep: any = await emptyRes.json();
    assert.equal(emptyRep.executiveSummary.totalFindings, 0);
    console.log('✓ 5. Empty findings report handled safely');

    // 6. Invalid report filters rejected (400)
    const badFilter = await fetch(`${baseUrl}/api/reports/security/export?format=xml`, {
      headers: { Authorization: `Bearer ${aliceToken}` },
    });
    assert.equal(badFilter.status, 400);

    const badSev = await fetch(`${baseUrl}/api/reports/security?severity=BOGUS`, {
      headers: { Authorization: `Bearer ${aliceToken}` },
    });
    assert.equal(badSev.status, 400);
    console.log('✓ 6. Invalid report format and severity filters rejected (400)');

    // 7. CSV export + formula injection neutralization
    const csvRes = await fetch(`${baseUrl}/api/reports/security/export?format=csv`, {
      headers: { Authorization: `Bearer ${aliceToken}` },
    });
    assert.equal(csvRes.status, 200);
    const csvText = await csvRes.text();
    assert.ok(csvText.includes(`"'=CMD(""malicious"") SQL Injection"`));
    assert.ok(!csvText.includes('Bob Private Secret'));
    console.log('✓ 7. CSV export with formula-injection neutralization and owner isolation passed');

    // 8. PDF export returns valid PDF header
    const pdfRes = await fetch(`${baseUrl}/api/reports/security/export?format=pdf`, {
      headers: { Authorization: `Bearer ${aliceToken}` },
    });
    assert.equal(pdfRes.status, 200);
    const pdfBuf = Buffer.from(await pdfRes.arrayBuffer());
    assert.ok(pdfBuf.subarray(0, 5).toString('ascii') === '%PDF-');
    console.log('✓ 8. PDF export returned valid %PDF- binary');

    console.log('--- ALL PHASE 6 DASHBOARD & REPORTS TESTS PASSED! ---');
  } finally {
    server.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

runTests().catch((err) => {
  console.error('Phase 6 Tests Failed:', err);
  process.exit(1);
});

