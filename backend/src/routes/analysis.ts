import { Router, Request, Response } from 'express';
import { aiServiceClient, AIServiceClient, VulnerabilityAnalysisInput } from '../services/aiClient';

const VALID_SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'];
const ALLOWED_FIELDS = new Set([
  'title',
  'description',
  'severity',
  'cwe',
  'cve',
  'affected_component',
  'evidence',
]);

function validateAnalysisBody(body: any): { payload?: VulnerabilityAnalysisInput; error?: string } {
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    return { error: 'Request body must be a JSON object.' };
  }

  for (const key of Object.keys(body)) {
    if (!ALLOWED_FIELDS.has(key)) {
      return { error: `Unexpected field: ${key}` };
    }
  }

  const title = typeof body.title === 'string' ? body.title.trim() : '';
  const description = typeof body.description === 'string' ? body.description.trim() : '';

  if (!title) {
    return { error: 'Field "title" is required and cannot be empty.' };
  }
  if (title.length > 300) {
    return { error: 'Field "title" must not exceed 300 characters.' };
  }
  if (!description) {
    return { error: 'Field "description" is required and cannot be empty.' };
  }
  if (description.length > 10000) {
    return { error: 'Field "description" must not exceed 10000 characters.' };
  }

  const payload: VulnerabilityAnalysisInput = { title, description };

  if (body.severity !== undefined && body.severity !== null && String(body.severity).trim() !== '') {
    const sev = String(body.severity).trim().toUpperCase();
    if (!VALID_SEVERITIES.includes(sev)) {
      return { error: `Invalid severity. Allowed: ${VALID_SEVERITIES.join(', ')}` };
    }
    payload.severity = sev;
  }

  const optionalStringFields: Array<keyof Pick<VulnerabilityAnalysisInput, 'cwe' | 'cve' | 'affected_component' | 'evidence'>> = [
    'cwe',
    'cve',
    'affected_component',
    'evidence',
  ];

  for (const field of optionalStringFields) {
    if (body[field] !== undefined && body[field] !== null) {
      if (typeof body[field] !== 'string') {
        return { error: `Field "${field}" must be a string.` };
      }
      const trimmed = body[field].trim();
      if (trimmed) {
        payload[field] = trimmed;
      }
    }
  }

  return { payload };
}

export function createAnalysisRouter(client: AIServiceClient = aiServiceClient): Router {
  const router = Router();

  router.post('/vulnerability', async (req: Request, res: Response) => {
    const { payload, error } = validateAnalysisBody(req.body);
    if (error || !payload) {
      return res.status(400).json({ error: error || 'Invalid request payload.' });
    }

    const result = await client.analyzeVulnerability(payload);
    if (result.success && result.data) {
      return res.status(200).json(result.data);
    }

    return res.status(result.statusCode).json({
      error: result.error || 'Vulnerability analysis failed.',
      code: result.code,
    });
  });

  return router;
}

