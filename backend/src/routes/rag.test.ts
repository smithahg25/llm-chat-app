import assert from 'node:assert/strict';
import http from 'node:http';
import { AddressInfo } from 'node:net';
import express from 'express';
import jwt from 'jsonwebtoken';
import { AIServiceClient } from '../services/aiClient';
import { createRagChatHandler, createRagRouter } from './rag';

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

  app.use('/api/v2/rag', authMiddleware, createRagRouter(aiClient));
  app.post('/api/rag/chat', authMiddleware, createRagChatHandler(aiClient));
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
    req.on('data', (chunk) => {
      body += chunk;
    });
    req.on('end', () => handler(req, res, body));
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;
  return { server, baseUrl: `http://127.0.0.1:${port}` };
}

async function runTests() {
  console.log('--- RUNNING NODE.JS RAG ROUTE TESTS ---');
  const aliceToken = jwt.sign({ username: 'alice' }, TEST_JWT_SECRET);

  // 1. Rejects unauthenticated requests
  {
    const app = createTestApp(new AIServiceClient({ baseUrl: 'http://127.0.0.1:8000', apiKey: 'k' }));
    const { server, baseUrl } = await listenApp(app);
    try {
      const res = await fetch(`${baseUrl}/api/v2/rag/search`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ query: 'SQLi' }),
      });
      assert.equal(res.status, 401);
      console.log('✓ 1. Unauthenticated RAG request rejected (401)');
    } finally {
      server.close();
    }
  }

  // 2. Rejects client-supplied owner_id spoofing attempt
  {
    const app = createTestApp(new AIServiceClient({ baseUrl: 'http://127.0.0.1:8000', apiKey: 'k' }));
    const { server, baseUrl } = await listenApp(app);
    try {
      const res = await fetch(`${baseUrl}/api/v2/rag/documents`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${aliceToken}` },
        body: JSON.stringify({ title: 'T', source: 'S', content: 'C', owner_id: 'bob' }),
      });
      assert.equal(res.status, 400);
      console.log('✓ 2. Client-supplied owner_id rejected (400)');
    } finally {
      server.close();
    }
  }

  // 3. Injects trusted JWT owner_id when forwarding ingest/search/delete
  {
    const py = await startMockPython((req, res, body) => {
      assert.equal(req.headers['x-service-key'], 'shared-key');
      if (req.url === '/api/v1/rag/documents' && req.method === 'POST') {
        const parsed = JSON.parse(body);
        assert.equal(parsed.owner_id, 'alice');
        res.writeHead(201, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ document_id: 'doc-1', owner_id: 'alice', chunk_count: 1 }));
        return;
      }
      if (req.url === '/api/v1/rag/search' && req.method === 'POST') {
        const parsed = JSON.parse(body);
        assert.equal(parsed.owner_id, 'alice');
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ query: parsed.query, top_k: 5, total_results: 0, results: [] }));
        return;
      }
      if (req.url?.startsWith('/api/v1/rag/documents/doc-1') && req.method === 'DELETE') {
        assert.ok(req.url.includes('owner_id=alice'));
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ deleted: true, document_id: 'doc-1', deleted_chunks: 1 }));
        return;
      }
      res.writeHead(404);
      res.end();
    });

    const app = createTestApp(new AIServiceClient({ baseUrl: py.baseUrl, apiKey: 'shared-key' }));
    const node = await listenApp(app);
    try {
      const r1 = await fetch(`${node.baseUrl}/api/v2/rag/documents`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${aliceToken}` },
        body: JSON.stringify({ title: 'OWASP', source: 'Guide', content: 'Use prepared statements.' }),
      });
      assert.equal(r1.status, 201);

      const r2 = await fetch(`${node.baseUrl}/api/v2/rag/search`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${aliceToken}` },
        body: JSON.stringify({ query: 'prepared statements', top_k: 5 }),
      });
      assert.equal(r2.status, 200);

      const r3 = await fetch(`${node.baseUrl}/api/v2/rag/documents/doc-1`, {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${aliceToken}` },
      });
      assert.equal(r3.status, 200);
      console.log('✓ 3. Ingest, search, and delete forward trusted JWT owner_id');
    } finally {
      node.server.close();
      py.server.close();
    }
  }

  // 4. POST /api/rag/chat forwards authenticated question and rejects invalid/unauthenticated requests
  {
    const py = await startMockPython((req, res, body) => {
      assert.equal(req.url, '/api/v1/rag/chat');
      assert.equal(req.headers['x-service-key'], 'shared-key');
      const parsed = JSON.parse(body);
      assert.equal(parsed.owner_id, 'alice');
      assert.equal(parsed.question, 'How do I fix SQLi?');
      assert.equal(parsed.top_k, 3);
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          answer: 'Use parameterized queries.',
          sources: [],
          retrieved_chunks_count: 1,
          evidence_status: 'SUFFICIENT',
        })
      );
    });

    const app = createTestApp(new AIServiceClient({ baseUrl: py.baseUrl, apiKey: 'shared-key' }));
    const node = await listenApp(app);
    try {
      const unauth = await fetch(`${node.baseUrl}/api/rag/chat`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ question: 'How do I fix SQLi?' }),
      });
      assert.equal(unauth.status, 401);

      const spoof = await fetch(`${node.baseUrl}/api/rag/chat`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${aliceToken}` },
        body: JSON.stringify({ question: 'How do I fix SQLi?', owner_id: 'bob' }),
      });
      assert.equal(spoof.status, 400);

      const ok = await fetch(`${node.baseUrl}/api/rag/chat`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${aliceToken}` },
        body: JSON.stringify({ question: 'How do I fix SQLi?', top_k: 3 }),
      });
      assert.equal(ok.status, 200);
      const data: any = await ok.json();
      assert.equal(data.evidence_status, 'SUFFICIENT');
      console.log('✓ 4. POST /api/rag/chat auth, anti-spoofing, and forwarding passed');
    } finally {
      node.server.close();
      py.server.close();
    }
  }

  // 5. Phase 3C routes: GET /documents, POST /documents/sarif, POST /sources/nvd/sync, POST /sources/github/sync
  {
    const py = await startMockPython((req, res, body) => {
      assert.equal(req.headers['x-service-key'], 'shared-key');
      if (req.url?.startsWith('/api/v1/rag/documents?owner_id=alice') && req.method === 'GET') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ owner_id: 'alice', total: 0, documents: [] }));
        return;
      }
      if (req.url === '/api/v1/rag/documents/sarif' && req.method === 'POST') {
        const parsed = JSON.parse(body);
        assert.equal(parsed.owner_id, 'alice');
        res.writeHead(201, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ document_id: 'doc-sarif', status: 'indexed', owner_id: 'alice' }));
        return;
      }
      if (req.url === '/api/v1/rag/sources/nvd/sync' && req.method === 'POST') {
        const parsed = JSON.parse(body);
        assert.equal(parsed.owner_id, 'alice');
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ source: 'NVD', fetched_count: 1, indexed_count: 1, skipped_duplicates: 0, failed_count: 0, documents: [] }));
        return;
      }
      if (req.url === '/api/v1/rag/sources/github/sync' && req.method === 'POST') {
        const parsed = JSON.parse(body);
        assert.equal(parsed.owner_id, 'alice');
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ source: 'GitHub Advisory', fetched_count: 1, indexed_count: 1, skipped_duplicates: 0, failed_count: 0, documents: [] }));
        return;
      }
      res.writeHead(404);
      res.end();
    });

    const app = createTestApp(new AIServiceClient({ baseUrl: py.baseUrl, apiKey: 'shared-key' }));
    const node = await listenApp(app);
    try {
      const rList = await fetch(`${node.baseUrl}/api/v2/rag/documents`, {
        headers: { Authorization: `Bearer ${aliceToken}` },
      });
      assert.equal(rList.status, 200);

      const rSarif = await fetch(`${node.baseUrl}/api/v2/rag/documents/sarif`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${aliceToken}` },
        body: JSON.stringify({ title: 'Scan', sarif_report: { version: '2.1.0', runs: [] } }),
      });
      assert.equal(rSarif.status, 201);

      const rNvd = await fetch(`${node.baseUrl}/api/v2/rag/sources/nvd/sync`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${aliceToken}` },
        body: JSON.stringify({ cve_id: 'CVE-2024-37890' }),
      });
      assert.equal(rNvd.status, 200);

      const rGh = await fetch(`${node.baseUrl}/api/v2/rag/sources/github/sync`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${aliceToken}` },
        body: JSON.stringify({ ghsa_id: 'GHSA-qw6h-vgh9-j6wx' }),
      });
      assert.equal(rGh.status, 200);
      console.log('✓ 5. Phase 3C list, SARIF, NVD sync, and GitHub sync forwarding passed');
    } finally {
      node.server.close();
      py.server.close();
    }
  }

  console.log('--- ALL NODE.JS RAG ROUTE TESTS PASSED! ---');
}

runTests().catch((err) => {
  console.error('RAG Route Tests Failed:', err);
  process.exit(1);
});

