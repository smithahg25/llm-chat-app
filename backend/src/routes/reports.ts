import { Router, Request, Response } from 'express';
import { ReportService, SecurityReportFilters } from '../services/reportService';

const VALID_SEVERITIES = new Set(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']);
const VALID_PRIORITIES = new Set(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN']);
const VALID_STATUSES = new Set(['OPEN', 'TRIAGED', 'RESOLVED', 'FALSE_POSITIVE']);

function getOwnerId(req: Request): string | null {
  const user = (req as any).user;
  if (!user || typeof user.username !== 'string' || !user.username.trim()) {
    return null;
  }
  return user.username.trim();
}

function parseReportFilters(req: Request): { filters?: SecurityReportFilters; error?: string } {
  const severity = req.query.severity ? String(req.query.severity).toUpperCase() : undefined;
  const priority = req.query.priority ? String(req.query.priority).toUpperCase() : undefined;
  const status = req.query.status ? String(req.query.status).toUpperCase() : undefined;

  if (severity && !VALID_SEVERITIES.has(severity)) {
    return { error: 'Invalid severity filter.' };
  }
  if (priority && !VALID_PRIORITIES.has(priority)) {
    return { error: 'Invalid priority filter.' };
  }
  if (status && !VALID_STATUSES.has(status)) {
    return { error: 'Invalid status filter.' };
  }

  return { filters: { severity, priority, status } };
}

export function createReportsRouter(reportService: ReportService): Router {
  const router = Router();

  router.get('/security', async (req: Request, res: Response) => {
    const ownerId = getOwnerId(req);
    if (!ownerId) return res.status(401).json({ error: 'Authenticated user context missing.' });

    const { filters, error } = parseReportFilters(req);
    if (error || !filters) {
      return res.status(400).json({ error: error || 'Invalid report filters.' });
    }

    try {
      const report = await reportService.generateReport(ownerId, filters);
      return res.json(report);
    } catch {
      return res.status(500).json({ error: 'Failed to generate security report.' });
    }
  });

  router.get('/security/export', async (req: Request, res: Response) => {
    const ownerId = getOwnerId(req);
    if (!ownerId) return res.status(401).json({ error: 'Authenticated user context missing.' });

    const format = String(req.query.format || '').toLowerCase();
    if (format !== 'pdf' && format !== 'csv') {
      return res.status(400).json({ error: 'Invalid export format. Allowed: pdf, csv.' });
    }

    const { filters, error } = parseReportFilters(req);
    if (error || !filters) {
      return res.status(400).json({ error: error || 'Invalid report filters.' });
    }

    try {
      const report = await reportService.generateReport(ownerId, filters);
      if (format === 'csv') {
        const csv = reportService.exportCsv(report);
        res.setHeader('Content-Type', 'text/csv; charset=utf-8');
        res.setHeader('Content-Disposition', 'attachment; filename="nexusai-security-report.csv"');
        return res.status(200).send(csv);
      }

      const pdfBuffer = await reportService.exportPdf(report);
      res.setHeader('Content-Type', 'application/pdf');
      res.setHeader('Content-Disposition', 'attachment; filename="nexusai-security-report.pdf"');
      return res.status(200).send(pdfBuffer);
    } catch {
      return res.status(500).json({ error: 'Failed to export security report.' });
    }
  });

  return router;
}

