import assert from 'node:assert/strict';
import http from 'node:http';
import { AddressInfo } from 'node:net';
import express from 'express';
import jwt from 'jsonwebtoken';
import { AIServiceClient } from '../services/aiClient';
import { createWorkflowRouter } from './workflow';

const TEST_JWT_SECRET = 'test-only-jwt-secret';

function createTestApp(aiClient: AIServiceClient, auditEntries: any[] = []) {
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

  app.use(
    '/api/workflows',
    authMiddleware,
    createWorkflowRouter(aiClient, {
      async logWorkflowExecution(entry) {
        auditEntries.push(entry);
      },
    })
  );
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
  console.log('--- RUNNING NODE.JS WORKFLOW ROUTE TESTS ---');
  const aliceToken = jwt.sign({ username: 'alice' }, TEST_JWT_SECRET);

  // 1. Unauthenticated request rejected (401)
  {
    const app = createTestApp(new AIServiceClient({ baseUrl: 'http://127.0.0.1:8000', apiKey: 'k' }));
    const { server, baseUrl } = await listenApp(app);
    try {
      const res = await fetch(`${baseUrl}/api/workflows/security-analysis`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ title: 'SQLi', description: 'Raw SQL' }),
      });
      assert.equal(res.status, 401);
      console.log('✓ 1. Unauthenticated workflow request rejected (401)');
    } finally {
      server.close();
    }
  }

  // 2. Client-supplied owner_id spoofing & invalid input rejected (400)
  {
    const app = createTestApp(new AIServiceClient({ baseUrl: 'http://127.0.0.1:8000', apiKey: 'k' }));
    const { server, baseUrl } = await listenApp(app);
    try {
      const spoof = await fetch(`${baseUrl}/api/workflows/security-analysis`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${aliceToken}` },
        body: JSON.stringify({ title: 'SQLi', description: 'Raw SQL', owner_id: 'bob' }),
      });
      assert.equal(spoof.status, 400);

      const bad = await fetch(`${baseUrl}/api/workflows/security-analysis`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${aliceToken}` },
        body: JSON.stringify({ title: '', description: 'Raw SQL' }),
      });
      assert.equal(bad.status, 400);
      console.log('✓ 2. Spoofed owner_id and invalid workflow input rejected (400)');
    } finally {
      server.close();
    }
  }

  // 3. Successful forwarding + partial workflow response + audit logging
  {
    const auditEntries: any[] = [];
    const py = await startMockPython((req, res, body) => {
      assert.equal(req.url, '/api/v1/workflows/security-analysis');
      assert.equal(req.headers['x-service-key'], 'shared-key');
      const parsed = JSON.parse(body);
      assert.equal(parsed.owner_id, 'alice');
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          workflow_id: 'wf-abc123',
          owner_id: 'alice',
          status: 'NEEDS_REVIEW',
          stages: {},
          errors: ['Remediation timed out'],
        })
      );
    });

    const app = createTestApp(
      new AIServiceClient({ baseUrl: py.baseUrl, apiKey: 'shared-key' }),
      auditEntries
    );
    const node = await listenApp(app);
    try {
      const res = await fetch(`${node.baseUrl}/api/workflows/security-analysis`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${aliceToken}` },
        body: JSON.stringify({ finding_id: 'SAST-1', title: 'SQLi', description: 'Raw SQL' }),
      });
      assert.equal(res.status, 200);
      const data: any = await res.json();
      assert.equal(data.status, 'NEEDS_REVIEW');
      assert.equal(auditEntries.length, 1);
      assert.equal(auditEntries[0].workflowId, 'wf-abc123');
      console.log('✓ 3. Workflow forwarding, partial NEEDS_REVIEW response, and audit log passed');
    } finally {
      node.server.close();
      py.server.close();
    }
  }

  // 4. Python service failure mapped cleanly (503)
  {
    const py = await startMockPython((_req, res) => res.end());
    py.server.close();
    const app = createTestApp(new AIServiceClient({ baseUrl: py.baseUrl, apiKey: 'shared-key' }));
    const node = await listenApp(app);
    try {
      const res = await fetch(`${node.baseUrl}/api/workflows/security-analysis`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${aliceToken}` },
        body: JSON.stringify({ title: 'SQLi', description: 'Raw SQL' }),
      });
      assert.equal(res.status, 503);
      console.log('✓ 4. Python service unavailability mapped to 503');
    } finally {
      node.server.close();
    }
  }

  console.log('--- ALL NODE.JS WORKFLOW ROUTE TESTS PASSED! ---');
}

runTests().catch((err) => {
  console.error('Workflow Route Tests Failed:', err);
  process.exit(1);
});

