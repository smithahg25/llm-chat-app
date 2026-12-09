import PDFDocument from 'pdfkit';
import { DashboardService, EnrichedFinding } from './dashboardService';

export interface SecurityReportFilters {
  severity?: string | undefined;
  priority?: string | undefined;
  status?: string | undefined;
}

export interface SecurityReport {
  generatedAt: string;
  ownerId: string;
  filters: SecurityReportFilters;
  executiveSummary: {
    totalFindings: number;
    outstandingCriticalAndHigh: number;
    resolvedCount: number;
    unassessedCount: number;
    resolutionNote: string;
  };
  severityDistribution: Record<string, number>;
  priorityDistribution: Record<string, number>;
  highestPriorityFindings: Array<{
    findingId: string;
    title: string;
    severity: string;
    priority: string;
    cvssScore: number | null;
    epssProbability: number | null;
    internalRiskScore: number | null;
  }>;
  vulnerabilityInventory: Array<{
    findingId: string;
    title: string;
    cve: string;
    cwe: string;
    affectedFile: string;
    severity: string;
    cvss: string;
    epss: string;
    internalRiskScore: string;
    priority: string;
    completeness: string;
    remediationStatus: string;
  }>;
  remediationRecommendations: Array<{
    findingId: string;
    title: string;
    requiresManualReview: boolean;
    recommendations: string[];
  }>;
  outstandingIssues: Array<{
    findingId: string;
    title: string;
    severity: string;
    priority: string;
    status: string;
  }>;
  assessmentLimitations: string[];
}

/**
 * Neutralize CSV formula injection (=, +, -, @, tab, CR) and escape quotes.
 */
export function escapeCsvCell(value: unknown): string {
  let str = value === null || value === undefined ? '' : String(value);
  // Remove control characters except newline/tab
  str = str.replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/g, '');
  if (/^[=+\-@\t\r]/.test(str)) {
    str = `'${str}`;
  }
  return `"${str.replace(/"/g, '""')}"`;
}

/**
 * Sanitize untrusted text before rendering into PDF so control characters cannot corrupt layout.
 */
export function sanitizePdfText(value: unknown): string {
  if (value === null || value === undefined) return 'N/A';
  return String(value)
    .replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/g, '')
    .replace(/\r\n/g, '\n')
    .trim() || 'N/A';
}

export class ReportService {
  constructor(private readonly dashboardService: DashboardService) {}

  async generateReport(ownerId: string, filters: SecurityReportFilters = {}): Promise<SecurityReport> {
    const queryRes = await this.dashboardService.queryFindings(ownerId, {
      severity: filters.severity,
      priority: filters.priority,
      status: filters.status,
      sortBy: 'riskScore',
      sortOrder: 'desc',
      page: 1,
      pageSize: 100,
    });

    const findings: EnrichedFinding[] = queryRes.data;
    const severityDistribution: Record<string, number> = {
      CRITICAL: 0,
      HIGH: 0,
      MEDIUM: 0,
      LOW: 0,
      INFO: 0,
    };
    const priorityDistribution: Record<string, number> = {
      CRITICAL: 0,
      HIGH: 0,
      MEDIUM: 0,
      LOW: 0,
      UNKNOWN: 0,
    };

    let unassessedCount = 0;
    let resolvedCount = 0;
    let outstandingCriticalAndHigh = 0;

    for (const f of findings) {
      if (f.severity in severityDistribution) {
        severityDistribution[f.severity] = (severityDistribution[f.severity] ?? 0) + 1;
      }
      if (f.priority in priorityDistribution) {
        priorityDistribution[f.priority] = (priorityDistribution[f.priority] ?? 0) + 1;
      }
      if (f.completenessStatus === 'UNASSESSED' || f.priority === 'UNKNOWN') unassessedCount++;
      if (f.status === 'RESOLVED' && f.humanDecision === 'ACCEPTED') {
        resolvedCount++;
      } else if (
        f.severity === 'CRITICAL' ||
        f.severity === 'HIGH' ||
        f.priority === 'CRITICAL' ||
        f.priority === 'HIGH'
      ) {
        outstandingCriticalAndHigh++;
      }
    }

    const limitations: string[] = [];
    if (findings.length === 0) {
      limitations.push('No security findings matched the selected owner and filters.');
    }
    if (unassessedCount > 0) {
      limitations.push(
        `${unassessedCount} finding(s) lack complete CVSS/EPSS/business-context risk assessments.`
      );
    }
    const manualReviewCount = findings.filter((f) => f.remediationStatus === 'MANUAL_REVIEW').length;
    if (manualReviewCount > 0) {
      limitations.push(
        `${manualReviewCount} remediation recommendation(s) are flagged for manual security review.`
      );
    }
    limitations.push(
      'Findings are only counted as resolved when explicitly verified with an ACCEPTED human decision.'
    );

    return {
      generatedAt: new Date().toISOString(),
      ownerId,
      filters,
      executiveSummary: {
        totalFindings: findings.length,
        outstandingCriticalAndHigh,
        resolvedCount,
        unassessedCount,
        resolutionNote:
          'Only human-verified ACCEPTED resolutions are counted as resolved; all other findings remain outstanding.',
      },
      severityDistribution,
      priorityDistribution,
      highestPriorityFindings: findings.slice(0, 10).map((f) => ({
        findingId: f.findingId,
        title: f.title,
        severity: f.severity,
        priority: f.priority,
        cvssScore: f.cvssScore,
        epssProbability: f.epssProbability,
        internalRiskScore: f.internalRiskScore,
      })),
      vulnerabilityInventory: findings.map((f) => ({
        findingId: f.findingId,
        title: f.title,
        cve: f.cve && f.cve !== 'N/A' ? f.cve : 'Unavailable',
        cwe: f.cwe || 'Unavailable',
        affectedFile: f.file ? `${f.file}${f.line ? `:${f.line}` : ''}` : 'Unavailable',
        severity: f.severity,
        cvss: f.cvssScore !== null ? String(f.cvssScore) : 'Unavailable',
        epss: f.epssProbability !== null ? f.epssProbability.toFixed(4) : 'Unavailable',
        internalRiskScore: f.internalRiskScore !== null ? String(f.internalRiskScore) : 'Unavailable',
        priority: f.priority,
        completeness: f.completenessStatus,
        remediationStatus: f.remediationStatus,
      })),
      remediationRecommendations: findings
        .filter((f) => f.remediationStatus !== 'PENDING')
        .map((f) => ({
          findingId: f.findingId,
          title: f.title,
          requiresManualReview: f.remediationStatus === 'MANUAL_REVIEW',
          recommendations: Array.isArray(f.structuredRemediation?.recommended_remediation)
            ? f.structuredRemediation.recommended_remediation.map(String)
            : f.remediation
              ? [f.remediation]
              : [],
        })),
      outstandingIssues: findings
        .filter((f) => !(f.status === 'RESOLVED' && f.humanDecision === 'ACCEPTED'))
        .map((f) => ({
          findingId: f.findingId,
          title: f.title,
          severity: f.severity,
          priority: f.priority,
          status: f.status,
        })),
      assessmentLimitations: limitations,
    };
  }

  exportCsv(report: SecurityReport): string {
    const headers = [
      'Finding ID',
      'Title',
      'CVE',
      'CWE',
      'Affected File',
      'Severity',
      'CVSS',
      'EPSS',
      'Internal Risk Score',
      'Priority',
      'Completeness',
      'Remediation Status',
      'Generated At',
    ];
    const rows = [headers.map(escapeCsvCell).join(',')];

    for (const item of report.vulnerabilityInventory) {
      rows.push(
        [
          item.findingId,
          item.title,
          item.cve,
          item.cwe,
          item.affectedFile,
          item.severity,
          item.cvss,
          item.epss,
          item.internalRiskScore,
          item.priority,
          item.completeness,
          item.remediationStatus,
          report.generatedAt,
        ]
          .map(escapeCsvCell)
          .join(',')
      );
    }
    return rows.join('\n');
  }

  async exportPdf(report: SecurityReport): Promise<Buffer> {
    return new Promise((resolve, reject) => {
      const doc = new PDFDocument({ margin: 40, size: 'A4' });
      const chunks: Buffer[] = [];
      doc.on('data', (c: Buffer) => chunks.push(c));
      doc.on('end', () => resolve(Buffer.concat(chunks)));
      doc.on('error', reject);

      doc.fontSize(18).text('NexusAI Security Assessment Report', { align: 'left' });
      doc
        .fontSize(9)
        .fillColor('#555555')
        .text(`Generated: ${sanitizePdfText(report.generatedAt)} | Owner: ${sanitizePdfText(report.ownerId)}`);
      doc.moveDown();

      doc.fillColor('#000000').fontSize(13).text('1. Executive Summary');
      doc
        .fontSize(10)
        .text(`Total Findings: ${report.executiveSummary.totalFindings}`)
        .text(`Outstanding Critical/High: ${report.executiveSummary.outstandingCriticalAndHigh}`)
        .text(`Verified Resolved: ${report.executiveSummary.resolvedCount}`)
        .text(`Unassessed Findings: ${report.executiveSummary.unassessedCount}`)
        .text(`Note: ${sanitizePdfText(report.executiveSummary.resolutionNote)}`);
      doc.moveDown();

      doc.fontSize(13).text('2. Severity & Priority Distribution');
      doc
        .fontSize(10)
        .text(`Severity: ${JSON.stringify(report.severityDistribution)}`)
        .text(`Priority: ${JSON.stringify(report.priorityDistribution)}`);
      doc.moveDown();

      doc.fontSize(13).text('3. Vulnerability Inventory');
      if (report.vulnerabilityInventory.length === 0) {
        doc.fontSize(10).text('No vulnerability findings matched the selected criteria.');
      } else {
        for (const item of report.vulnerabilityInventory) {
          doc
            .fontSize(10)
            .text(
              `[${sanitizePdfText(item.findingId)}] ${sanitizePdfText(item.title)} | Sev: ${sanitizePdfText(item.severity)} | Priority: ${sanitizePdfText(item.priority)} | CVSS: ${sanitizePdfText(item.cvss)} | EPSS: ${sanitizePdfText(item.epss)} | Internal Risk: ${sanitizePdfText(item.internalRiskScore)} | Rem: ${sanitizePdfText(item.remediationStatus)}`
            );
        }
      }
      doc.moveDown();

      doc.fontSize(13).text('4. Remediation Recommendations');
      if (report.remediationRecommendations.length === 0) {
        doc.fontSize(10).text('No remediation recommendations generated yet.');
      } else {
        for (const rec of report.remediationRecommendations) {
          doc
            .fontSize(10)
            .text(
              `[${sanitizePdfText(rec.findingId)}] ${sanitizePdfText(rec.title)} (Manual Review: ${rec.requiresManualReview ? 'Yes' : 'No'})`
            );
          for (const step of rec.recommendations.slice(0, 3)) {
            doc.fontSize(9).text(`  - ${sanitizePdfText(step)}`);
          }
        }
      }
      doc.moveDown();

      doc.fontSize(13).text('5. Assessment Limitations');
      for (const lim of report.assessmentLimitations) {
        doc.fontSize(9).text(`- ${sanitizePdfText(lim)}`);
      }

      doc.end();
    });
  }
}
