import { Router, Request, Response } from 'express';
import { aiServiceClient, AIServiceClient } from '../services/aiClient';

const ALLOWED_FIELDS = new Set([
  'finding_id',
  'title',
  'description',
  'cwe_id',
  'cve_id',
  'affected_file',
  'line_number',
  'code_snippet',
  'language',
  'framework',
  'existing_analysis',
  'existing_risk_assessment',
  'top_k',
]);

function getAuthenticatedOwnerId(req: Request): string | null {
  const user = (req as any).user;
  if (!user || typeof user.username !== 'string' || !user.username.trim()) {
    return null;
  }
  return user.username.trim();
}

export function createRemediationRouter(client: AIServiceClient = aiServiceClient): Router {
  const router = Router();

  router.post('/generate', async (req: Request, res: Response) => {
    const ownerId = getAuthenticatedOwnerId(req);
    if (!ownerId) {
      return res.status(401).json({ error: 'Authenticated user context missing.' });
    }

    const body = req.body;
    if (!body || typeof body !== 'object' || Array.isArray(body)) {
      return res.status(400).json({ error: 'Request body must be a JSON object.' });
    }

    for (const key of Object.keys(body)) {
      if (!ALLOWED_FIELDS.has(key)) {
        return res.status(400).json({ error: `Unexpected field: ${key}` });
      }
    }

    const title = typeof body.title === 'string' ? body.title.trim() : '';
    const description = typeof body.description === 'string' ? body.description.trim() : '';
    if (!title) return res.status(400).json({ error: 'Field "title" is required and cannot be empty.' });
    if (!description) return res.status(400).json({ error: 'Field "description" is required and cannot be empty.' });

    if (body.top_k !== undefined) {
      const topK = Number(body.top_k);
      if (!Number.isInteger(topK) || topK < 1 || topK > 15) {
        return res.status(400).json({ error: 'Field "top_k" must be an integer between 1 and 15.' });
      }
    }

    const result = await client.generateRemediation({
      ...body,
      title,
      description,
      owner_id: ownerId,
    });

    if (result.success) {
      return res.status(200).json(result.data);
    }
    return res.status(result.statusCode).json({ error: result.error, code: result.code });
  });

  return router;
}

