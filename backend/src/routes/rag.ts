import { Router, Request, Response } from 'express';
import multer from 'multer';
import { aiServiceClient, AIServiceClient } from '../services/aiClient';

const VALID_FORMATS = ['text', 'markdown', 'json'] as const;
const INGEST_ALLOWED_FIELDS = new Set(['title', 'source', 'content', 'format', 'document_id']);
const SEARCH_ALLOWED_FIELDS = new Set(['query', 'top_k']);
const CHAT_ALLOWED_FIELDS = new Set(['question', 'top_k']);
const SARIF_ALLOWED_FIELDS = new Set(['title', 'source', 'sarif_report', 'document_id']);
const NVD_SYNC_ALLOWED_FIELDS = new Set(['cve_id', 'keyword_search', 'results_per_page', 'start_index']);
const GITHUB_SYNC_ALLOWED_FIELDS = new Set(['ghsa_id', 'cve_id', 'ecosystem', 'severity', 'per_page']);

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 5 * 1024 * 1024 },
});

function getAuthenticatedOwnerId(req: Request): string | null {
  const user = (req as any).user;
  if (!user || typeof user.username !== 'string' || !user.username.trim()) {
    return null;
  }
  return user.username.trim();
}

export function createRagChatHandler(client: AIServiceClient = aiServiceClient) {
  return async (req: Request, res: Response) => {
    const ownerId = getAuthenticatedOwnerId(req);
    if (!ownerId) {
      return res.status(401).json({ error: 'Authenticated user context missing.' });
    }

    const body = req.body;
    if (!body || typeof body !== 'object' || Array.isArray(body)) {
      return res.status(400).json({ error: 'Request body must be a JSON object.' });
    }

    for (const key of Object.keys(body)) {
      if (!CHAT_ALLOWED_FIELDS.has(key)) {
        return res.status(400).json({ error: `Unexpected field: ${key}` });
      }
    }

    const question = typeof body.question === 'string' ? body.question.trim() : '';
    if (!question) {
      return res.status(400).json({ error: 'Field "question" is required.' });
    }
    if (question.length > 2000) {
      return res.status(400).json({ error: 'Field "question" must not exceed 2000 characters.' });
    }

    const topK = body.top_k !== undefined ? Number(body.top_k) : 5;
    if (!Number.isInteger(topK) || topK < 1 || topK > 20) {
      return res.status(400).json({ error: 'Field "top_k" must be an integer between 1 and 20.' });
    }

    const result = await client.chatRag({
      question,
      top_k: topK,
      owner_id: ownerId,
    });

    if (result.success) {
      return res.status(200).json(result.data);
    }
    return res.status(result.statusCode).json({ error: result.error, code: result.code });
  };
}

export function createRagRouter(client: AIServiceClient = aiServiceClient): Router {
  const router = Router();

  router.post('/documents', async (req: Request, res: Response) => {
    const ownerId = getAuthenticatedOwnerId(req);
    if (!ownerId) {
      return res.status(401).json({ error: 'Authenticated user context missing.' });
    }

    const body = req.body;
    if (!body || typeof body !== 'object' || Array.isArray(body)) {
      return res.status(400).json({ error: 'Request body must be a JSON object.' });
    }

    for (const key of Object.keys(body)) {
      if (!INGEST_ALLOWED_FIELDS.has(key)) {
        return res.status(400).json({ error: `Unexpected field: ${key}` });
      }
    }

    const title = typeof body.title === 'string' ? body.title.trim() : '';
    const source = typeof body.source === 'string' ? body.source.trim() : '';
    const content = typeof body.content === 'string' ? body.content : '';

    if (!title) return res.status(400).json({ error: 'Field "title" is required.' });
    if (!source) return res.status(400).json({ error: 'Field "source" is required.' });
    if (!content.trim()) return res.status(400).json({ error: 'Field "content" is required.' });

    let format: 'text' | 'markdown' | 'json' = 'text';
    if (body.format !== undefined) {
      const fmt = String(body.format).trim().toLowerCase();
      if (!VALID_FORMATS.includes(fmt as any)) {
        return res.status(400).json({ error: `Invalid format. Allowed: ${VALID_FORMATS.join(', ')}` });
      }
      format = fmt as 'text' | 'markdown' | 'json';
    }

    const documentId =
      typeof body.document_id === 'string' && body.document_id.trim()
        ? body.document_id.trim()
        : undefined;

    const result = await client.ingestRagDocument({
      title,
      source,
      content,
      format,
      ...(documentId ? { document_id: documentId } : {}),
      owner_id: ownerId,
    });

    if (result.success) {
      return res.status(result.statusCode).json(result.data);
    }
    return res.status(result.statusCode).json({ error: result.error, code: result.code });
  });

  router.post('/search', async (req: Request, res: Response) => {
    const ownerId = getAuthenticatedOwnerId(req);
    if (!ownerId) {
      return res.status(401).json({ error: 'Authenticated user context missing.' });
    }

    const body = req.body;
    if (!body || typeof body !== 'object' || Array.isArray(body)) {
      return res.status(400).json({ error: 'Request body must be a JSON object.' });
    }

    for (const key of Object.keys(body)) {
      if (!SEARCH_ALLOWED_FIELDS.has(key)) {
        return res.status(400).json({ error: `Unexpected field: ${key}` });
      }
    }

    const query = typeof body.query === 'string' ? body.query.trim() : '';
    if (!query) {
      return res.status(400).json({ error: 'Field "query" is required.' });
    }

    const topK = body.top_k !== undefined ? Number(body.top_k) : 5;
    if (!Number.isInteger(topK) || topK < 1 || topK > 50) {
      return res.status(400).json({ error: 'Field "top_k" must be an integer between 1 and 50.' });
    }

    const result = await client.searchRagDocuments({
      query,
      top_k: topK,
      owner_id: ownerId,
    });

    if (result.success) {
      return res.status(200).json(result.data);
    }
    return res.status(result.statusCode).json({ error: result.error, code: result.code });
  });

  router.delete('/documents/:documentId', async (req: Request, res: Response) => {
    const ownerId = getAuthenticatedOwnerId(req);
    if (!ownerId) {
      return res.status(401).json({ error: 'Authenticated user context missing.' });
    }

    const documentId = String(req.params.documentId || '').trim();
    if (!documentId) {
      return res.status(400).json({ error: 'Document ID is required.' });
    }

    const result = await client.deleteRagDocument(documentId, ownerId);
    if (result.success) {
      return res.status(200).json(result.data);
    }
    return res.status(result.statusCode).json({ error: result.error, code: result.code });
  });

  router.get('/documents', async (req: Request, res: Response) => {
    const ownerId = getAuthenticatedOwnerId(req);
    if (!ownerId) {
      return res.status(401).json({ error: 'Authenticated user context missing.' });
    }

    const result = await client.listRagDocuments(ownerId);
    if (result.success) {
      return res.status(200).json(result.data);
    }
    return res.status(result.statusCode).json({ error: result.error, code: result.code });
  });

  router.post('/documents/upload', upload.single('file'), async (req: Request, res: Response) => {
    const ownerId = getAuthenticatedOwnerId(req);
    if (!ownerId) {
      return res.status(401).json({ error: 'Authenticated user context missing.' });
    }

    if (req.body && req.body.owner_id !== undefined) {
      return res.status(400).json({ error: 'Unexpected field: owner_id' });
    }

    const file = (req as any).file as Express.Multer.File | undefined;
    if (!file) {
      return res.status(400).json({ error: 'File upload is required (field "file").' });
    }

    const title = typeof req.body?.title === 'string' ? req.body.title.trim() : '';
    const source = typeof req.body?.source === 'string' ? req.body.source.trim() : '';
    if (!title) return res.status(400).json({ error: 'Field "title" is required.' });
    if (!source) return res.status(400).json({ error: 'Field "source" is required.' });

    const documentId =
      typeof req.body?.document_id === 'string' && req.body.document_id.trim()
        ? req.body.document_id.trim()
        : undefined;

    const result = await client.uploadRagDocument({
      buffer: file.buffer,
      filename: file.originalname,
      mimetype: file.mimetype,
      title,
      source,
      owner_id: ownerId,
      ...(documentId ? { document_id: documentId } : {}),
    });

    if (result.success) {
      return res.status(201).json(result.data);
    }
    return res.status(result.statusCode).json({ error: result.error, code: result.code });
  });

  router.post('/documents/sarif', async (req: Request, res: Response) => {
    const ownerId = getAuthenticatedOwnerId(req);
    if (!ownerId) {
      return res.status(401).json({ error: 'Authenticated user context missing.' });
    }

    const body = req.body;
    if (!body || typeof body !== 'object' || Array.isArray(body)) {
      return res.status(400).json({ error: 'Request body must be a JSON object.' });
    }
    for (const key of Object.keys(body)) {
      if (!SARIF_ALLOWED_FIELDS.has(key)) {
        return res.status(400).json({ error: `Unexpected field: ${key}` });
      }
    }

    const title = typeof body.title === 'string' ? body.title.trim() : '';
    const source = typeof body.source === 'string' && body.source.trim() ? body.source.trim() : 'SARIF Scanner Report';
    if (!title) return res.status(400).json({ error: 'Field "title" is required.' });
    if (!body.sarif_report || typeof body.sarif_report !== 'object' || Array.isArray(body.sarif_report)) {
      return res.status(400).json({ error: 'Field "sarif_report" must be a SARIF JSON object.' });
    }

    const result = await client.importSarifReport({
      title,
      source,
      sarif_report: body.sarif_report,
      owner_id: ownerId,
      ...(typeof body.document_id === 'string' && body.document_id.trim()
        ? { document_id: body.document_id.trim() }
        : {}),
    });

    if (result.success) {
      return res.status(201).json(result.data);
    }
    return res.status(result.statusCode).json({ error: result.error, code: result.code });
  });

  router.post('/sources/nvd/sync', async (req: Request, res: Response) => {
    const ownerId = getAuthenticatedOwnerId(req);
    if (!ownerId) {
      return res.status(401).json({ error: 'Authenticated user context missing.' });
    }

    const body = req.body || {};
    if (typeof body !== 'object' || Array.isArray(body)) {
      return res.status(400).json({ error: 'Request body must be a JSON object.' });
    }
    for (const key of Object.keys(body)) {
      if (!NVD_SYNC_ALLOWED_FIELDS.has(key)) {
        return res.status(400).json({ error: `Unexpected field: ${key}` });
      }
    }

    const result = await client.syncNvdAdvisories({
      ...(body.cve_id ? { cve_id: String(body.cve_id) } : {}),
      ...(body.keyword_search ? { keyword_search: String(body.keyword_search) } : {}),
      ...(body.results_per_page !== undefined ? { results_per_page: Number(body.results_per_page) } : {}),
      ...(body.start_index !== undefined ? { start_index: Number(body.start_index) } : {}),
      owner_id: ownerId,
    });

    if (result.success) {
      return res.status(200).json(result.data);
    }
    return res.status(result.statusCode).json({ error: result.error, code: result.code });
  });

  router.post('/sources/github/sync', async (req: Request, res: Response) => {
    const ownerId = getAuthenticatedOwnerId(req);
    if (!ownerId) {
      return res.status(401).json({ error: 'Authenticated user context missing.' });
    }

    const body = req.body || {};
    if (typeof body !== 'object' || Array.isArray(body)) {
      return res.status(400).json({ error: 'Request body must be a JSON object.' });
    }
    for (const key of Object.keys(body)) {
      if (!GITHUB_SYNC_ALLOWED_FIELDS.has(key)) {
        return res.status(400).json({ error: `Unexpected field: ${key}` });
      }
    }

    const result = await client.syncGithubAdvisories({
      ...(body.ghsa_id ? { ghsa_id: String(body.ghsa_id) } : {}),
      ...(body.cve_id ? { cve_id: String(body.cve_id) } : {}),
      ...(body.ecosystem ? { ecosystem: String(body.ecosystem) } : {}),
      ...(body.severity ? { severity: String(body.severity) } : {}),
      ...(body.per_page !== undefined ? { per_page: Number(body.per_page) } : {}),
      owner_id: ownerId,
    });

    if (result.success) {
      return res.status(200).json(result.data);
    }
    return res.status(result.statusCode).json({ error: result.error, code: result.code });
  });

  router.post('/chat', createRagChatHandler(client));

  return router;
}

