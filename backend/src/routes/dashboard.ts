import { Router, Request, Response } from 'express';
import { DashboardService } from '../services/dashboardService';

const VALID_SEVERITIES = new Set(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']);
const VALID_PRIORITIES = new Set(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN']);
const VALID_STATUSES = new Set(['OPEN', 'TRIAGED', 'RESOLVED', 'FALSE_POSITIVE']);
const VALID_SORT_BY = new Set(['riskScore', 'severity', 'createdAt']);

function getOwnerId(req: Request): string | null {
  const user = (req as any).user;
  if (!user || typeof user.username !== 'string' || !user.username.trim()) {
    return null;
  }
  return user.username.trim();
}

export function createDashboardRouter(dashboardService: DashboardService): Router {
  const router = Router();

  router.get('/summary', async (req: Request, res: Response) => {
    const ownerId = getOwnerId(req);
    if (!ownerId) return res.status(401).json({ error: 'Authenticated user context missing.' });

    try {
      const summary = await dashboardService.getSummary(ownerId);
      return res.json(summary);
    } catch {
      return res.status(500).json({ error: 'Failed to load dashboard summary.' });
    }
  });

  router.get('/analytics', async (req: Request, res: Response) => {
    const ownerId = getOwnerId(req);
    if (!ownerId) return res.status(401).json({ error: 'Authenticated user context missing.' });

    try {
      const analytics = await dashboardService.getAnalytics(ownerId);
      return res.json(analytics);
    } catch {
      return res.status(500).json({ error: 'Failed to load dashboard analytics.' });
    }
  });

  router.get('/findings', async (req: Request, res: Response) => {
    const ownerId = getOwnerId(req);
    if (!ownerId) return res.status(401).json({ error: 'Authenticated user context missing.' });

    const severity = req.query.severity ? String(req.query.severity).toUpperCase() : undefined;
    const priority = req.query.priority ? String(req.query.priority).toUpperCase() : undefined;
    const status = req.query.status ? String(req.query.status).toUpperCase() : undefined;
    const sortBy = req.query.sortBy ? String(req.query.sortBy) : 'riskScore';
    const sortOrder = req.query.sortOrder === 'asc' ? 'asc' : 'desc';

    if (severity && !VALID_SEVERITIES.has(severity)) {
      return res.status(400).json({ error: 'Invalid severity filter.' });
    }
    if (priority && !VALID_PRIORITIES.has(priority)) {
      return res.status(400).json({ error: 'Invalid priority filter.' });
    }
    if (status && !VALID_STATUSES.has(status)) {
      return res.status(400).json({ error: 'Invalid status filter.' });
    }
    if (!VALID_SORT_BY.has(sortBy)) {
      return res.status(400).json({ error: 'Invalid sortBy parameter.' });
    }

    const page = req.query.page ? Number(req.query.page) : 1;
    const pageSize = req.query.pageSize ? Number(req.query.pageSize) : 15;

    try {
      const result = await dashboardService.queryFindings(ownerId, {
        q: req.query.q ? String(req.query.q) : undefined,
        severity,
        priority,
        status,
        sortBy: sortBy as any,
        sortOrder,
        page: Number.isFinite(page) ? page : 1,
        pageSize: Number.isFinite(pageSize) ? pageSize : 15,
      });
      return res.json(result);
    } catch {
      return res.status(500).json({ error: 'Failed to query dashboard findings.' });
    }
  });

  router.get('/findings/:id', async (req: Request, res: Response) => {
    const ownerId = getOwnerId(req);
    if (!ownerId) return res.status(401).json({ error: 'Authenticated user context missing.' });

    try {
      const finding = await dashboardService.getOwnerFindingById(String(req.params.id), ownerId);
      if (!finding) {
        return res.status(404).json({ error: 'Finding not found.' });
      }
      return res.json(finding);
    } catch {
      return res.status(500).json({ error: 'Failed to load finding details.' });
    }
  });

  router.post('/findings/:id/risk', async (req: Request, res: Response) => {
    const ownerId = getOwnerId(req);
    if (!ownerId) return res.status(401).json({ error: 'Authenticated user context missing.' });

    const body = req.body || {};
    const outcome = await dashboardService.runRiskAssessmentForFinding(String(req.params.id), ownerId, {
      cvss_vector: typeof body.cvss_vector === 'string' ? body.cvss_vector : undefined,
      cvss_score: body.cvss_score !== undefined ? Number(body.cvss_score) : undefined,
      business_context: body.business_context,
      include_llm_explanation: Boolean(body.include_llm_explanation),
    });

    if ('notFound' in outcome) return res.status(404).json({ error: 'Finding not found.' });
    if ('error' in outcome) return res.status(outcome.statusCode || 502).json({ error: outcome.error });
    return res.json(outcome.finding);
  });

  router.post('/findings/:id/remediate', async (req: Request, res: Response) => {
    const ownerId = getOwnerId(req);
    if (!ownerId) return res.status(401).json({ error: 'Authenticated user context missing.' });

    const outcome = await dashboardService.runRemediationForFinding(String(req.params.id), ownerId);
    if ('notFound' in outcome) return res.status(404).json({ error: 'Finding not found.' });
    if ('error' in outcome) return res.status(outcome.statusCode || 502).json({ error: outcome.error });
    return res.json(outcome.finding);
  });

  return router;
}

