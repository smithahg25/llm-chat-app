import { Router, Request, Response } from 'express';
import { aiServiceClient, AIServiceClient } from '../services/aiClient';

const ALLOWED_FIELDS = new Set([
  'finding_id',
  'title',
  'description',
  'severity',
  'cwe_id',
  'cve_id',
  'affected_file',
  'line_number',
  'code_snippet',
  'language',
  'framework',
  'cvss_vector',
  'cvss_score',
  'business_context',
  'top_k',
  'idempotency_key',
]);

const VALID_SEVERITIES = new Set(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']);

function getAuthenticatedOwnerId(req: Request): string | null {
  const user = (req as any).user;
  if (!user || typeof user.username !== 'string' || !user.username.trim()) {
    return null;
  }
  return user.username.trim();
}

export interface WorkflowAuditLogger {
  logWorkflowExecution(entry: {
    findingId?: string | undefined;
    userId: string;
    workflowId: string;
    status: string;
  }): Promise<void>;
}

export function createWorkflowRouter(
  client: AIServiceClient = aiServiceClient,
  auditLogger?: WorkflowAuditLogger
): Router {
  const router = Router();

  router.post('/security-analysis', async (req: Request, res: Response) => {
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

    if (body.severity !== undefined && body.severity !== null && String(body.severity).trim() !== '') {
      const sev = String(body.severity).trim().toUpperCase();
      if (!VALID_SEVERITIES.has(sev)) {
        return res.status(400).json({ error: 'Invalid severity value.' });
      }
    }

    if (body.top_k !== undefined) {
      const topK = Number(body.top_k);
      if (!Number.isInteger(topK) || topK < 1 || topK > 15) {
        return res.status(400).json({ error: 'Field "top_k" must be an integer between 1 and 15.' });
      }
    }

    const result = await client.runSecurityWorkflow({
      ...body,
      title,
      description,
      owner_id: ownerId,
    });

    if (result.success && result.data) {
      if (auditLogger) {
        try {
          await auditLogger.logWorkflowExecution({
            findingId: typeof body.finding_id === 'string' ? body.finding_id : undefined,
            userId: ownerId,
            workflowId: String(result.data.workflow_id || ''),
            status: String(result.data.status || 'UNKNOWN'),
          });
        } catch {
          // Do not fail workflow response if audit write fails
        }
      }
      return res.status(200).json(result.data);
    }

    return res.status(result.statusCode).json({ error: result.error, code: result.code });
  });

  router.get('/', async (req: Request, res: Response) => {
    const ownerId = getAuthenticatedOwnerId(req);
    if (!ownerId) {
      return res.status(401).json({ error: 'Authenticated user context missing.' });
    }

    const rawLimit = req.query.limit;
    let limit = 50;
    if (rawLimit !== undefined) {
      const parsed = Number(rawLimit);
      if (!Number.isInteger(parsed) || parsed < 1 || parsed > 200) {
        return res.status(400).json({ error: 'Query parameter "limit" must be an integer between 1 and 200.' });
      }
      limit = parsed;
    }

    const result = await client.listWorkflows(ownerId, limit);
    if (result.success) {
      return res.status(200).json(result.data);
    }
    return res.status(result.statusCode).json({ error: result.error, code: result.code });
  });

  router.get('/:workflowId', async (req: Request, res: Response) => {
    const ownerId = getAuthenticatedOwnerId(req);
    if (!ownerId) {
      return res.status(401).json({ error: 'Authenticated user context missing.' });
    }

    const workflowId = String(req.params.workflowId || '').trim();
    if (!workflowId) {
      return res.status(400).json({ error: 'Workflow ID is required.' });
    }

    const result = await client.getWorkflow(workflowId, ownerId);
    if (result.success) {
      return res.status(200).json(result.data);
    }
    return res.status(result.statusCode).json({ error: result.error, code: result.code });
  });

  return router;
}

