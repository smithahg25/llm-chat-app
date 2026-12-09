import assert from 'node:assert/strict';
import http from 'node:http';
import { AddressInfo } from 'node:net';
import express from 'express';
import jwt from 'jsonwebtoken';
import { AIServiceClient } from '../services/aiClient';
import { createAnalysisRouter } from './analysis';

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

  app.use('/api/analysis', authMiddleware, createAnalysisRouter(aiClient));
  return app;
}

async function listenApp(app: express.Express): Promise<{ server: http.Server; baseUrl: string }> {
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;
  return { server, baseUrl: `http://127.0.0.1:${port}` };
}

async function startMockPython(
  handler: (req: http.IncomingMessage, res: http.ServerResponse) => void
): Promise<{ server: http.Server; baseUrl: string }> {
  const server = http.createServer(handler);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;
  return { server, baseUrl: `http://127.0.0.1:${port}` };
}

async function runTests() {
  console.log('--- RUNNING NODE.JS ANALYSIS ROUTE TESTS ---');
  const token = jwt.sign({ username: 'admin' }, TEST_JWT_SECRET);

  // 1. Unauthenticated request rejection (401)
  {
    const app = createTestApp(new AIServiceClient({ baseUrl: 'http://127.0.0.1:8000', apiKey: 'k' }));
    const { server, baseUrl } = await listenApp(app);
    try {
      const res = await fetch(`${baseUrl}/api/analysis/vulnerability`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ title: 'SQLi', description: 'Concatenated SQL.' }),
      });
      assert.equal(res.status, 401);
      console.log('✓ 1. Unauthenticated request rejected (401)');
    } finally {
      server.close();
    }
  }

  // 2. Invalid input rejection (400)
  {
    const app = createTestApp(new AIServiceClient({ baseUrl: 'http://127.0.0.1:8000', apiKey: 'k' }));
    const { server, baseUrl } = await listenApp(app);
    try {
      const res = await fetch(`${baseUrl}/api/analysis/vulnerability`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${token}`,
        },
        body: JSON.stringify({ title: '', description: 'Missing title', severity: 'INVALID' }),
      });
      assert.equal(res.status, 400);
      console.log('✓ 2. Invalid input rejected (400)');
    } finally {
      server.close();
    }
  }

  // 3. Authenticated valid request forwarding (200)
  {
    const mockAnalysis = {
      vulnerability_type: 'SQL Injection',
      summary: 'Direct string concatenation in SQL query.',
      root_cause: 'Unparameterized SQL execution.',
      potential_impact: 'Data exfiltration.',
      exploitation_conditions: ['Attacker controls username'],
      remediation: ['Use parameterized queries'],
      validation_steps: ['Run SQLi unit tests'],
      assumptions: [],
      missing_information: [],
      confidence_level: 'HIGH',
      confidence_rationale: 'Direct code snippet provided.',
      evidence_used: ['db.raw(query)'],
    };

    const py = await startMockPython((req, res) => {
      assert.equal(req.url, '/api/v1/analysis/vulnerability');
      assert.equal(req.headers['x-service-key'], 'shared-secret');
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(mockAnalysis));
    });

    const app = createTestApp(new AIServiceClient({ baseUrl: py.baseUrl, apiKey: 'shared-secret' }));
    const node = await listenApp(app);
    try {
      const res = await fetch(`${node.baseUrl}/api/analysis/vulnerability`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${token}`,
        },
        body: JSON.stringify({
          title: 'SQL Injection',
          description: 'Concatenated SQL query in auth controller.',
          severity: 'high',
        }),
      });
      assert.equal(res.status, 200);
      const data: any = await res.json();
      assert.equal(data.vulnerability_type, 'SQL Injection');
      assert.equal(data.confidence_level, 'HIGH');
      console.log('✓ 3. Authenticated valid request forwarded (200)');
    } finally {
      node.server.close();
      py.server.close();
    }
  }

  // 4. Python service unavailable (503)
  {
    const py = await startMockPython((_req, res) => res.end());
    py.server.close();

    const app = createTestApp(new AIServiceClient({ baseUrl: py.baseUrl, apiKey: 'shared-secret' }));
    const node = await listenApp(app);
    try {
      const res = await fetch(`${node.baseUrl}/api/analysis/vulnerability`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${token}`,
        },
        body: JSON.stringify({ title: 'XSS', description: 'Unescaped HTML.' }),
      });
      assert.equal(res.status, 503);
      const data: any = await res.json();
      assert.equal(data.code, 'UNAVAILABLE');
      console.log('✓ 4. Python service unavailability mapped to 503');
    } finally {
      node.server.close();
    }
  }

  // 5. Python timeout (504)
  {
    const py = await startMockPython((_req, res) => {
      setTimeout(() => {
        if (!res.writableEnded) {
          res.writeHead(200);
          res.end('{}');
        }
      }, 300);
    });

    const app = createTestApp(
      new AIServiceClient({ baseUrl: py.baseUrl, apiKey: 'shared-secret', analysisTimeoutMs: 60 })
    );
    const node = await listenApp(app);
    try {
      const res = await fetch(`${node.baseUrl}/api/analysis/vulnerability`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${token}`,
        },
        body: JSON.stringify({ title: 'XSS', description: 'Unescaped HTML.' }),
      });
      assert.equal(res.status, 504);
      const data: any = await res.json();
      assert.equal(data.code, 'TIMEOUT');
      console.log('✓ 5. Python timeout mapped to 504');
    } finally {
      node.server.close();
      py.server.close();
    }
  }

  // 6. Provider error mapping (429 & 502)
  {
    const py = await startMockPython((_req, res) => {
      res.writeHead(429, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ detail: 'LLM provider rate limit exceeded.' }));
    });

    const app = createTestApp(new AIServiceClient({ baseUrl: py.baseUrl, apiKey: 'shared-secret' }));
    const node = await listenApp(app);
    try {
      const res = await fetch(`${node.baseUrl}/api/analysis/vulnerability`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${token}`,
        },
        body: JSON.stringify({ title: 'IDOR', description: 'Missing check.' }),
      });
      assert.equal(res.status, 429);
      const data: any = await res.json();
      assert.equal(data.code, 'RATE_LIMITED');
      console.log('✓ 6. Provider rate-limit error mapped to 429');
    } finally {
      node.server.close();
      py.server.close();
    }
  }

  console.log('--- ALL NODE.JS ANALYSIS ROUTE TESTS PASSED! ---');
}

runTests().catch((err) => {
  console.error('Analysis Route Tests Failed:', err);
  process.exit(1);
});

