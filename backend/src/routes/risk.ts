import { Router, Request, Response } from 'express';
import { aiServiceClient, AIServiceClient } from '../services/aiClient';

const ALLOWED_ASSESS_FIELDS = new Set([
  'title',
  'description',
  'cve_id',
  'cwe_id',
  'cvss_vector',
  'cvss_score',
  'business_context',
  'include_llm_explanation',
]);

function validateSingleRiskItem(body: any): string | null {
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    return 'Risk assessment item must be a JSON object.';
  }
  for (const key of Object.keys(body)) {
    if (!ALLOWED_ASSESS_FIELDS.has(key)) {
      return `Unexpected field: ${key}`;
    }
  }
  if (typeof body.title !== 'string' || !body.title.trim()) {
    return 'Field "title" is required and cannot be empty.';
  }
  if (typeof body.description !== 'string' || !body.description.trim()) {
    return 'Field "description" is required and cannot be empty.';
  }
  if (body.cvss_score !== undefined && body.cvss_score !== null) {
    const score = Number(body.cvss_score);
    if (Number.isNaN(score) || score < 0 || score > 10) {
      return 'Field "cvss_score" must be between 0.0 and 10.0.';
    }
  }
  return null;
}

export function createRiskRouter(client: AIServiceClient = aiServiceClient): Router {
  const router = Router();

  router.post('/assess', async (req: Request, res: Response) => {
    const err = validateSingleRiskItem(req.body);
    if (err) {
      return res.status(400).json({ error: err });
    }

    const result = await client.assessRisk(req.body);
    if (result.success) {
      return res.status(200).json(result.data);
    }
    return res.status(result.statusCode).json({ error: result.error, code: result.code });
  });

  router.post('/batch-assess', async (req: Request, res: Response) => {
    const body = req.body;
    if (!body || typeof body !== 'object' || Array.isArray(body)) {
      return res.status(400).json({ error: 'Request body must be a JSON object.' });
    }
    if (!Array.isArray(body.findings) || body.findings.length === 0) {
      return res.status(400).json({ error: 'Field "findings" must be a non-empty array.' });
    }
    if (body.findings.length > 25) {
      return res.status(400).json({ error: 'Batch size cannot exceed 25 findings.' });
    }
    for (let i = 0; i < body.findings.length; i++) {
      const itemErr = validateSingleRiskItem(body.findings[i]);
      if (itemErr) {
        return res.status(400).json({ error: `findings[${i}]: ${itemErr}` });
      }
    }

    const result = await client.batchAssessRisk({ findings: body.findings });
    if (result.success) {
      return res.status(200).json(result.data);
    }
    return res.status(result.statusCode).json({ error: result.error, code: result.code });
  });

  return router;
}

