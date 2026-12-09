import assert from 'node:assert/strict';
import http from 'node:http';
import { AddressInfo } from 'node:net';
import express from 'express';
import jwt from 'jsonwebtoken';
import { AIServiceClient } from '../services/aiClient';
import { createRiskRouter } from './risk';

const TEST_JWT_SECRET = 'test-only-jwt-secret';

function createTestApp(aiClient: AIServiceClient) {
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

  app.use('/api/risk', authMiddleware, createRiskRouter(aiClient));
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
    req.on('data', (c) => {
      body += c;
    });
    req.on('end', () => handler(req, res, body));
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;
  return { server, baseUrl: `http://127.0.0.1:${port}` };
}

async function runTests() {
  console.log('--- RUNNING NODE.JS RISK ROUTE TESTS ---');
  const token = jwt.sign({ username: 'admin' }, TEST_JWT_SECRET);

  // 1. Unauthenticated request rejected (401)
  {
    const app = createTestApp(new AIServiceClient({ baseUrl: 'http://127.0.0.1:8000', apiKey: 'k' }));
    const { server, baseUrl } = await listenApp(app);
    try {
      const res = await fetch(`${baseUrl}/api/risk/assess`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ title: 'SQLi', description: 'Raw SQL' }),
      });
      assert.equal(res.status, 401);
      console.log('✓ 1. Unauthenticated risk request rejected (401)');
    } finally {
      server.close();
    }
  }

  // 2. Invalid input rejected (400)
  {
    const app = createTestApp(new AIServiceClient({ baseUrl: 'http://127.0.0.1:8000', apiKey: 'k' }));
    const { server, baseUrl } = await listenApp(app);
    try {
      const res = await fetch(`${baseUrl}/api/risk/assess`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
        body: JSON.stringify({ title: '', description: 'Raw SQL', cvss_score: 15 }),
      });
      assert.equal(res.status, 400);
      console.log('✓ 2. Invalid risk input rejected (400)');
    } finally {
      server.close();
    }
  }

  // 3. Single and batch risk assessment forwarding
  {
    const py = await startMockPython((req, res) => {
      assert.equal(req.headers['x-service-key'], 'shared-key');
      if (req.url === '/api/v1/risk/assess') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ finding_title: 'SQLi', overall_priority: 'CRITICAL' }));
        return;
      }
      if (req.url === '/api/v1/risk/batch-assess') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ total: 1, highest_priority: 'HIGH', assessments: [] }));
        return;
      }
      res.writeHead(404);
      res.end();
    });

    const app = createTestApp(new AIServiceClient({ baseUrl: py.baseUrl, apiKey: 'shared-key' }));
    const node = await listenApp(app);
    try {
      const r1 = await fetch(`${node.baseUrl}/api/risk/assess`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
        body: JSON.stringify({ title: 'SQLi', description: 'Raw SQL' }),
      });
      assert.equal(r1.status, 200);

      const r2 = await fetch(`${node.baseUrl}/api/risk/batch-assess`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
        body: JSON.stringify({ findings: [{ title: 'SQLi', description: 'Raw SQL' }] }),
      });
      assert.equal(r2.status, 200);
      console.log('✓ 3. Single and batch risk forwarding passed');
    } finally {
      node.server.close();
      py.server.close();
    }
  }

  console.log('--- ALL NODE.JS RISK ROUTE TESTS PASSED! ---');
}

runTests().catch((err) => {
  console.error('Risk Route Tests Failed:', err);
  process.exit(1);
});

