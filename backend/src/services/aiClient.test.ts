import assert from 'node:assert/strict';
import http from 'node:http';
import { AddressInfo } from 'node:net';
import { AIServiceClient } from './aiClient';

async function startMockServer(
  handler: (req: http.IncomingMessage, res: http.ServerResponse) => void
): Promise<{ server: http.Server; baseUrl: string }> {
  const server = http.createServer(handler);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;
  return { server, baseUrl: `http://127.0.0.1:${port}` };
}

async function runTests() {
  console.log('--- RUNNING NODE.JS AI SERVICE CLIENT TESTS ---');

  // 1. Missing credentials
  {
    const client = new AIServiceClient({ baseUrl: 'http://127.0.0.1:8000', apiKey: '' });
    const res = await client.getStatus();
    assert.equal(res.reachable, false);
    assert.equal(res.code, 'MISSING_CREDENTIALS');
    console.log('✓ 1. Missing credentials handled safely');
  }

  // 2. Successful authenticated communication
  {
    const expectedKey = 'unit-test-shared-secret';
    const { server, baseUrl } = await startMockServer((req, res) => {
      assert.equal(req.url, '/api/v1/internal/status');
      assert.equal(req.headers['x-service-key'], expectedKey);
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          status: 'ok',
          authenticated: true,
          service: 'nexusai-ai-service',
          environment: 'test',
          timestamp: new Date().toISOString(),
        })
      );
    });

    try {
      const client = new AIServiceClient({ baseUrl, apiKey: expectedKey, timeoutMs: 2000 });
      const res = await client.getStatus();
      assert.equal(res.reachable, true);
      assert.equal(res.statusCode, 200);
      assert.equal(res.data?.authenticated, true);
      console.log('✓ 2. Successful authenticated request passed');
    } finally {
      server.close();
    }
  }

  // 3. Invalid credentials (403)
  {
    const { server, baseUrl } = await startMockServer((_req, res) => {
      res.writeHead(403, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ detail: 'Invalid X-Service-Key header.' }));
    });

    try {
      const client = new AIServiceClient({ baseUrl, apiKey: 'wrong-key', timeoutMs: 2000 });
      const res = await client.getStatus();
      assert.equal(res.reachable, false);
      assert.equal(res.statusCode, 403);
      assert.equal(res.code, 'UNAUTHORIZED');
      console.log('✓ 3. Invalid credentials rejected (403)');
    } finally {
      server.close();
    }
  }

  // 4. Timeout handling
  {
    const { server, baseUrl } = await startMockServer((_req, res) => {
      setTimeout(() => {
        if (!res.writableEnded) {
          res.writeHead(200);
          res.end('{}');
        }
      }, 400);
    });

    try {
      const client = new AIServiceClient({ baseUrl, apiKey: 'some-key', timeoutMs: 80 });
      const res = await client.getStatus();
      assert.equal(res.reachable, false);
      assert.equal(res.code, 'TIMEOUT');
      console.log('✓ 4. Timeout handled cleanly');
    } finally {
      server.close();
    }
  }

  // 5. Python service unavailable (connection refused)
  {
    const { server, baseUrl } = await startMockServer((_req, res) => res.end());
    server.close(); // Close immediately to guarantee an unused port

    const client = new AIServiceClient({ baseUrl, apiKey: 'some-key', timeoutMs: 1000 });
    const res = await client.getStatus();
    assert.equal(res.reachable, false);
    assert.equal(res.code, 'UNAVAILABLE');
    console.log('✓ 5. Service unavailability handled cleanly');
  }

  console.log('--- ALL NODE.JS AI CLIENT TESTS PASSED! ---');
}

runTests().catch((err) => {
  console.error('AI Client Tests Failed:', err);
  process.exit(1);
});

