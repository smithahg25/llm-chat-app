import assert from 'node:assert/strict';
import http from 'node:http';
import { AddressInfo } from 'node:net';
import express from 'express';
import jwt from 'jsonwebtoken';
import { AIServiceClient } from '../services/aiClient';
import { createWorkflowRouter } from './workflow';
import { createRemediationRouter } from './remediation';
import { createRagRouter } from './rag';
import { createReportsRouter } from './reports';
import { DashboardService } from '../services/dashboardService';
import { ReportService } from '../services/reportService';

const TEST_JWT_SECRET = 'hardening-test-jwt-secret';

function createHardenedTestApp(aiClient: AIServiceClient) {
  const app = express();
  app.disable('x-powered-by');
  app.use((_req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Referrer-Policy', 'no-referrer');
    next();
  });
  app.use(express.json({ limit: '2mb' }));

  const authMiddleware = (req: any, res: any, next: any) => {
    const authHeader = req.headers.authorization;
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      return res.status(401).json({ error: 'Missing token' });
    }
    try {
      req.user = jwt.verify(authHeader.split(' ')[1], TEST_JWT_SECRET);
      return next();
    } catch {
      return res.status(401).json({ error: 'Invalid or expired token' });
    }
  };

  const mockDashboardService = {
    async queryFindings() {
      return {
        data: [
          {
            id: '1',
            findingId: 'FIND-CSV-1',
            title: '=cmd|" /C calc"!A0',
            description: '+SUM(1,2)',
            severity: 'HIGH',
            priority: 'HIGH',
            status: 'OPEN',
            source: 'SAST',
            cwe: 'CWE-79',
            cve: null,
            file: '@evil.ts',
            line: 10,
            aiConfidence: 90,
            remediation: '-escape()',
            remediationStatus: 'READY',
            remediationRecommendations: ['-escape()'],
            completenessStatus: 'COMPLETE',
            cvssScore: 7.5,
            epssProbability: 0.25,
            internalRiskScore: 75,
            humanDecision: null,
            updatedAt: new Date().toISOString(),
          },
        ],
        total: 1,
        page: 1,
        pageSize: 100,
      };
    },
  } as unknown as DashboardService;

  app.use('/api/workflows', authMiddleware, createWorkflowRouter(aiClient));
  app.use('/api/remediation', authMiddleware, createRemediationRouter(aiClient));
  app.use('/api/rag', authMiddleware, createRagRouter(aiClient));
  app.use('/api/reports', authMiddleware, createReportsRouter(new ReportService(mockDashboardService)));
  return app;
}

async function listenApp(app: express.Express): Promise<{ server: http.Server; baseUrl: string }> {
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;
  return { server, baseUrl: `http://127.0.0.1:${port}` };
}

async function startMockPython(
  handler: (req: http.IncomingMessage, res: http.ServerResponse, body: string) => void
): Promise<{ server: http.Server; baseUrl: string }> {
  const server = http.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => (body += c));
    req.on('end', () => handler(req, res, body));
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;
  return { server, baseUrl: `http://127.0.0.1:${port}` };
}

async function runTests() {
  console.log('--- RUNNING NODE.JS SECURITY HARDENING TESTS ---');
  const aliceToken = jwt.sign({ username: 'alice' }, TEST_JWT_SECRET, { expiresIn: '1h' });
  const bobToken = jwt.sign({ username: 'bob' }, TEST_JWT_SECRET, { expiresIn: '1h' });
  const expiredToken = jwt.sign({ username: 'alice' }, TEST_JWT_SECRET, { expiresIn: -10 });

  // 1. Expired and invalid JWTs rejected + security headers present
  {
    const app = createHardenedTestApp(new AIServiceClient({ baseUrl: 'http://127.0.0.1:1', apiKey: 'k' }));
    const { server, baseUrl } = await listenApp(app);
    try {
      const expRes = await fetch(`${baseUrl}/api/workflows`, {
        headers: { Authorization: `Bearer ${expiredToken}` },
      });
      assert.equal(expRes.status, 401);
      assert.equal(expRes.headers.get('x-content-type-options'), 'nosniff');
      assert.equal(expRes.headers.get('x-frame-options'), 'DENY');
      assert.equal(expRes.headers.get('x-powered-by'), null);

      const badRes = await fetch(`${baseUrl}/api/workflows`, {
        headers: { Authorization: 'Bearer not-a-jwt' },
      });
      assert.equal(badRes.status, 401);
      console.log('✓ 1. Expired/invalid JWTs rejected (401) and security headers verified');
    } finally {
      server.close();
    }
  }

  // 2. Missing X-Service-Key / unreachable Python service fails safely without leaking secrets
  {
    const app = createHardenedTestApp(new AIServiceClient({ baseUrl: 'http://127.0.0.1:59998', apiKey: '' }));
    const { server, baseUrl } = await listenApp(app);
    try {
      const res = await fetch(`${baseUrl}/api/workflows`, {
        headers: { Authorization: `Bearer ${aliceToken}` },
      });
      assert.equal(res.status, 503);
      const data: any = await res.json();
      assert.equal(data.code, 'MISSING_CREDENTIALS');
      console.log('✓ 2. Missing service key handled cleanly (503)');
    } finally {
      server.close();
    }
  }

  // 3. Cross-user isolation on GET /api/workflows/:id and POST /api/remediation/generate
  {
    const workflowsById = new Map<string, { workflow_id: string; owner_id: string }>([
      ['wf-alice-1', { workflow_id: 'wf-alice-1', owner_id: 'alice' }],
    ]);
    const py = await startMockPython((req, res, body) => {
      assert.equal(req.headers['x-service-key'], 'svc-secret');
      const url = new URL(req.url || '/', 'http://127.0.0.1');
      if (req.method === 'GET' && url.pathname.startsWith('/api/v1/workflows/')) {
        const wfId = url.pathname.split('/').pop() || '';
        const owner = url.searchParams.get('owner_id');
        const found = workflowsById.get(wfId);
        if (!found || found.owner_id !== owner) {
          res.writeHead(404, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ detail: 'Workflow run not found.' }));
          return;
        }
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(found));
        return;
      }
      if (req.method === 'POST' && url.pathname === '/api/v1/remediation/generate') {
        const parsed = JSON.parse(body);
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ echoed_owner: parsed.owner_id }));
        return;
      }
      res.writeHead(404).end();
    });

    const app = createHardenedTestApp(new AIServiceClient({ baseUrl: py.baseUrl, apiKey: 'svc-secret' }));
    const { server, baseUrl } = await listenApp(app);
    try {
      const aliceGet = await fetch(`${baseUrl}/api/workflows/wf-alice-1`, {
        headers: { Authorization: `Bearer ${aliceToken}` },
      });
      assert.equal(aliceGet.status, 200);

      const bobGet = await fetch(`${baseUrl}/api/workflows/wf-alice-1`, {
        headers: { Authorization: `Bearer ${bobToken}` },
      });
      assert.equal(bobGet.status, 404);

      const remRes = await fetch(`${baseUrl}/api/remediation/generate`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${bobToken}` },
        body: JSON.stringify({
          title: 'XSS',
          description: 'Reflected XSS',
          owner_id: 'alice',
        }),
      });
      // owner_id in request body is rejected or overwritten; either 400 or owner_id='bob'
      assert.ok(remRes.status === 400 || remRes.status === 200);
      if (remRes.status === 200) {
        const body: any = await remRes.json();
        assert.equal(body.echoed_owner, 'bob');
      }
      console.log('✓ 3. Cross-user isolation enforced across workflows and remediation');
    } finally {
      server.close();
      py.server.close();
    }
  }

  // 4. CSV export formula injection sanitization & RAG upload validation
  {
    const app = createHardenedTestApp(new AIServiceClient({ baseUrl: 'http://127.0.0.1:8000', apiKey: 'k' }));
    const { server, baseUrl } = await listenApp(app);
    try {
      const csvRes = await fetch(`${baseUrl}/api/reports/security/export?format=csv`, {
        headers: { Authorization: `Bearer ${aliceToken}` },
      });
      assert.equal(csvRes.status, 200);
      const csvText = await csvRes.text();
      assert.ok(csvText.includes("'=cmd"), 'Formula starting with = must be prefixed with single quote');
      assert.ok(csvText.includes("'@evil.ts"), 'Formula starting with @ must be prefixed with single quote');

      const form = new FormData();
      form.append('file', new Blob(['#!/bin/sh\necho hi'], { type: 'application/x-sh' }), 'exploit.sh');
      const uploadRes = await fetch(`${baseUrl}/api/rag/documents/upload`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${aliceToken}` },
        body: form,
      });
      assert.equal(uploadRes.status, 400);
      console.log('✓ 4. CSV formula neutralization and disallowed upload extension rejection verified');
    } finally {
      server.close();
    }
  }

  console.log('\nALL NODE.JS SECURITY HARDENING TESTS PASSED!');
}

runTests().catch((err) => {
  console.error(err);
  process.exit(1);
});
