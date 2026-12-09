import fs from 'node:fs';
import path from 'node:path';
import { AIServiceClient, aiServiceClient } from './aiClient';

export type RiskPriority = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'UNKNOWN';

export interface FindingEnrichment {
  findingId: string;
  ownerId: string;
  businessContext?: Record<string, any> | undefined;
  riskAssessment?: Record<string, any> | undefined;
  structuredRemediation?: Record<string, any> | undefined;
  updatedAt: string;
}

export interface EnrichedFinding {
  id: string;
  findingId: string;
  ownerId: string;
  title: string;
  description: string;
  severity: string;
  status: string;
  source: string;
  ruleId?: string | null;
  cwe?: string | null;
  cve?: string | null;
  file?: string | null;
  line?: number | null;
  codeSnippet?: string | null;
  repository?: string | null;
  branch?: string | null;
  createdAt: string;
  assignedUser?: string | null;
  aiAnalysis?: string | null;
  aiConfidence?: number | null;
  aiConfidenceReason?: string | null;
  remediation?: string | null;
  humanDecision?: string | null;
  humanDecisionBy?: string | null;
  humanDecisionAt?: string | null;
  // Phase 4A.1 & Phase 5 derived fields (null when unavailable, never faked as 0)
  cvssScore: number | null;
  cvssVersion: string | null;
  cvssVector: string | null;
  epssProbability: number | null;
  epssPercentile: number | null;
  internalRiskScore: number | null;
  priority: RiskPriority;
  completenessStatus: 'COMPLETE' | 'PROVISIONAL' | 'INSUFFICIENT' | 'UNASSESSED';
  remediationStatus: 'AVAILABLE' | 'MANUAL_REVIEW' | 'PENDING';
  riskAssessment: Record<string, any> | null;
  structuredRemediation: Record<string, any> | null;
  businessContext: Record<string, any> | null;
}

export interface FindingsRepository {
  findMany(): Promise<any[]>;
  findByIdOrFindingId(id: string): Promise<any | null>;
  updateFinding(id: string, data: Record<string, any>): Promise<any>;
}

const PRIORITY_RANK: Record<RiskPriority, number> = {
  CRITICAL: 4,
  HIGH: 3,
  MEDIUM: 2,
  LOW: 1,
  UNKNOWN: 0,
};

const SEVERITY_RANK: Record<string, number> = {
  CRITICAL: 4,
  HIGH: 3,
  MEDIUM: 2,
  LOW: 1,
  INFO: 0,
};

export class DashboardService {
  private readonly enrichmentPath: string;
  private readonly repo: FindingsRepository;
  private readonly aiClient: AIServiceClient;

  constructor(
    repo: FindingsRepository,
    options: { enrichmentPath?: string; aiClient?: AIServiceClient } = {}
  ) {
    this.repo = repo;
    this.enrichmentPath =
      options.enrichmentPath || path.resolve(process.cwd(), 'data', 'finding_enrichments.json');
    this.aiClient = options.aiClient || aiServiceClient;
  }

  private readEnrichments(): Record<string, FindingEnrichment> {
    try {
      if (!fs.existsSync(this.enrichmentPath)) return {};
      const raw = fs.readFileSync(this.enrichmentPath, 'utf-8');
      const parsed = raw.trim() ? JSON.parse(raw) : {};
      return parsed && typeof parsed === 'object' ? parsed : {};
    } catch {
      return {};
    }
  }

  private writeEnrichments(data: Record<string, FindingEnrichment>): void {
    fs.mkdirSync(path.dirname(this.enrichmentPath), { recursive: true });
    fs.writeFileSync(this.enrichmentPath, JSON.stringify(data, null, 2), 'utf-8');
  }

  setFindingOwner(findingDbId: string, ownerId: string): void {
    const all = this.readEnrichments();
    const existing = all[findingDbId];
    all[findingDbId] = {
      ...(existing || { findingId: findingDbId }),
      ownerId,
      updatedAt: new Date().toISOString(),
    };
    this.writeEnrichments(all);
  }

  private resolveOwner(rawFinding: any, enrichment?: FindingEnrichment): string {
    if (enrichment?.ownerId) return enrichment.ownerId;
    // Seeded legacy findings without an explicit owner belong to 'admin'
    return 'admin';
  }

  private toEnriched(raw: any, enrichment?: FindingEnrichment): EnrichedFinding {
    const risk = enrichment?.riskAssessment || null;
    const rem = enrichment?.structuredRemediation || null;

    const cvssScore =
      risk?.cvss?.available && typeof risk.cvss.base_score === 'number'
        ? risk.cvss.base_score
        : null;
    const cvssVersion = risk?.cvss?.version ?? null;
    const cvssVector = risk?.cvss?.normalized_vector ?? null;
    const epssProbability =
      risk?.epss?.available && typeof risk.epss.epss_probability === 'number'
        ? risk.epss.epss_probability
        : null;
    const epssPercentile =
      risk?.epss?.available && typeof risk.epss.percentile === 'number'
        ? risk.epss.percentile
        : null;
    const internalRiskScore =
      typeof risk?.internal_risk_score === 'number' ? risk.internal_risk_score : null;
    const priority: RiskPriority = risk?.overall_priority || 'UNKNOWN';
    const completenessStatus = risk?.completeness?.status || 'UNASSESSED';

    let remediationStatus: 'AVAILABLE' | 'MANUAL_REVIEW' | 'PENDING' = 'PENDING';
    if (rem) {
      remediationStatus = rem.requires_manual_review ? 'MANUAL_REVIEW' : 'AVAILABLE';
    } else if (raw.remediation && !String(raw.remediation).startsWith('- Retry triage')) {
      remediationStatus = 'AVAILABLE';
    }

    return {
      id: raw.id,
      findingId: raw.findingId,
      ownerId: this.resolveOwner(raw, enrichment),
      title: raw.title,
      description: raw.description,
      severity: raw.severity,
      status: raw.status,
      source: raw.source,
      ruleId: raw.ruleId,
      cwe: raw.cwe,
      cve: raw.cve,
      file: raw.file,
      line: raw.line,
      codeSnippet: raw.codeSnippet,
      repository: raw.repository,
      branch: raw.branch,
      createdAt:
        raw.createdAt instanceof Date ? raw.createdAt.toISOString() : String(raw.createdAt),
      assignedUser: raw.assignedUser,
      aiAnalysis: raw.aiAnalysis,
      aiConfidence: raw.aiConfidence,
      aiConfidenceReason: raw.aiConfidenceReason,
      remediation: raw.remediation,
      humanDecision: raw.humanDecision,
      humanDecisionBy: raw.humanDecisionBy,
      humanDecisionAt: raw.humanDecisionAt
        ? raw.humanDecisionAt instanceof Date
          ? raw.humanDecisionAt.toISOString()
          : String(raw.humanDecisionAt)
        : null,
      cvssScore,
      cvssVersion,
      cvssVector,
      epssProbability,
      epssPercentile,
      internalRiskScore,
      priority,
      completenessStatus,
      remediationStatus,
      riskAssessment: risk,
      structuredRemediation: rem,
      businessContext: enrichment?.businessContext || null,
    };
  }

  async getOwnerFindings(ownerId: string): Promise<EnrichedFinding[]> {
    const allRaw = await this.repo.findMany();
    const enrichments = this.readEnrichments();
    return allRaw
      .map((raw) => this.toEnriched(raw, enrichments[raw.id]))
      .filter((f) => f.ownerId === ownerId);
  }

  async getOwnerFindingById(id: string, ownerId: string): Promise<EnrichedFinding | null> {
    const raw = await this.repo.findByIdOrFindingId(id);
    if (!raw) return null;
    const enrichments = this.readEnrichments();
    const enriched = this.toEnriched(raw, enrichments[raw.id]);
    if (enriched.ownerId !== ownerId) return null;
    return enriched;
  }

  async getSummary(ownerId: string) {
    const findings = await this.getOwnerFindings(ownerId);
    const bySeverity = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 };
    const byPriority = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, UNKNOWN: 0 };

    let unknownOrUnassessed = 0;
    let awaitingRemediation = 0;
    let withRemediation = 0;
    let awaitingManualReview = 0;
    let resolvedCount = 0;
    let outstandingCriticalAndHigh = 0;

    for (const f of findings) {
      if (f.severity in bySeverity) {
        bySeverity[f.severity as keyof typeof bySeverity]++;
      }
      if (f.priority in byPriority) {
        byPriority[f.priority]++;
      }
      if (f.completenessStatus === 'UNASSESSED' || f.priority === 'UNKNOWN') {
        unknownOrUnassessed++;
      }
      if (f.remediationStatus === 'PENDING') {
        awaitingRemediation++;
      } else {
        withRemediation++;
      }
      if (f.remediationStatus === 'MANUAL_REVIEW') {
        awaitingManualReview++;
      }
      // Only count as resolved when explicitly marked RESOLVED with human verification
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

    return {
      total: findings.length,
      critical: bySeverity.CRITICAL,
      high: bySeverity.HIGH,
      medium: bySeverity.MEDIUM,
      low: bySeverity.LOW,
      info: bySeverity.INFO,
      unknownOrUnassessed,
      awaitingRemediation,
      withRemediation,
      awaitingManualReview,
      resolvedCount,
      outstandingCriticalAndHigh,
      bySeverity,
      byPriority,
    };
  }

  async getAnalytics(ownerId: string) {
    const findings = await this.getOwnerFindings(ownerId);
    const summary = await this.getSummary(ownerId);

    const cvssDistribution = {
      '9.0-10.0': 0,
      '7.0-8.9': 0,
      '4.0-6.9': 0,
      '0.1-3.9': 0,
      Unscored: 0,
    };

    const epssOverview = {
      high: 0,
      medium: 0,
      low: 0,
      unavailable: 0,
    };

    const trendMap: Record<string, { date: string; count: number; criticalOrHigh: number }> = {};

    for (const f of findings) {
      if (f.cvssScore === null) {
        cvssDistribution.Unscored++;
      } else if (f.cvssScore >= 9.0) {
        cvssDistribution['9.0-10.0']++;
      } else if (f.cvssScore >= 7.0) {
        cvssDistribution['7.0-8.9']++;
      } else if (f.cvssScore >= 4.0) {
        cvssDistribution['4.0-6.9']++;
      } else {
        cvssDistribution['0.1-3.9']++;
      }

      if (f.epssProbability === null) {
        epssOverview.unavailable++;
      } else if (f.epssProbability >= 0.5) {
        epssOverview.high++;
      } else if (f.epssProbability >= 0.1) {
        epssOverview.medium++;
      } else {
        epssOverview.low++;
      }

      const dateKey = f.createdAt.slice(0, 10);
      if (!trendMap[dateKey]) {
        trendMap[dateKey] = { date: dateKey, count: 0, criticalOrHigh: 0 };
      }
      trendMap[dateKey].count++;
      if (f.severity === 'CRITICAL' || f.severity === 'HIGH') {
        trendMap[dateKey].criticalOrHigh++;
      }
    }

    const topPriorityFindings = [...findings]
      .sort((a, b) => {
        const pDiff = PRIORITY_RANK[b.priority] - PRIORITY_RANK[a.priority];
        if (pDiff !== 0) return pDiff;
        const rDiff = (b.internalRiskScore ?? -1) - (a.internalRiskScore ?? -1);
        if (rDiff !== 0) return rDiff;
        return (SEVERITY_RANK[b.severity] ?? 0) - (SEVERITY_RANK[a.severity] ?? 0);
      })
      .slice(0, 10);

    const trendsOverTime = Object.values(trendMap).sort((a, b) => a.date.localeCompare(b.date));

    return {
      bySeverity: summary.bySeverity,
      byPriority: summary.byPriority,
      cvssDistribution,
      epssOverview,
      topPriorityFindings,
      trendsOverTime,
      remediationAnalytics: {
        generatedCount: summary.withRemediation,
        awaitingRemediation: summary.awaitingRemediation,
        awaitingManualReview: summary.awaitingManualReview,
        resolvedCount: summary.resolvedCount,
        outstandingCriticalAndHigh: summary.outstandingCriticalAndHigh,
      },
    };
  }

  async queryFindings(
    ownerId: string,
    params: {
      q?: string | undefined;
      severity?: string | undefined;
      priority?: string | undefined;
      status?: string | undefined;
      sortBy?: 'riskScore' | 'severity' | 'createdAt' | undefined;
      sortOrder?: 'asc' | 'desc' | undefined;
      page?: number | undefined;
      pageSize?: number | undefined;
    }
  ) {
    let items = await this.getOwnerFindings(ownerId);

    if (params.q && params.q.trim()) {
      const q = params.q.trim().toLowerCase();
      items = items.filter(
        (f) =>
          f.title.toLowerCase().includes(q) ||
          f.findingId.toLowerCase().includes(q) ||
          (f.cve && f.cve.toLowerCase().includes(q)) ||
          (f.cwe && f.cwe.toLowerCase().includes(q)) ||
          (f.file && f.file.toLowerCase().includes(q))
      );
    }

    if (params.severity) {
      const sev = params.severity.toUpperCase();
      items = items.filter((f) => f.severity === sev);
    }

    if (params.priority) {
      const pri = params.priority.toUpperCase();
      items = items.filter((f) => f.priority === pri);
    }

    if (params.status) {
      const st = params.status.toUpperCase();
      items = items.filter((f) => f.status === st);
    }

    const order = params.sortOrder === 'asc' ? 1 : -1;
    const sortBy = params.sortBy || 'riskScore';

    items.sort((a, b) => {
      if (sortBy === 'riskScore') {
        const aScore = a.internalRiskScore ?? -1;
        const bScore = b.internalRiskScore ?? -1;
        if (aScore !== bScore) return (aScore - bScore) * order;
        return (PRIORITY_RANK[a.priority] - PRIORITY_RANK[b.priority]) * order;
      }
      if (sortBy === 'severity') {
        return ((SEVERITY_RANK[a.severity] ?? 0) - (SEVERITY_RANK[b.severity] ?? 0)) * order;
      }
      return a.createdAt.localeCompare(b.createdAt) * order;
    });

    const page = Math.max(1, params.page || 1);
    const pageSize = Math.min(100, Math.max(1, params.pageSize || 15));
    const total = items.length;
    const start = (page - 1) * pageSize;
    const data = items.slice(start, start + pageSize);

    return {
      data,
      total,
      page,
      pageSize,
      totalPages: Math.max(1, Math.ceil(total / pageSize)),
    };
  }

  async runRiskAssessmentForFinding(
    id: string,
    ownerId: string,
    input: {
      cvss_vector?: string | undefined;
      cvss_score?: number | undefined;
      business_context?: Record<string, any> | undefined;
      include_llm_explanation?: boolean | undefined;
    }
  ) {
    const finding = await this.getOwnerFindingById(id, ownerId);
    if (!finding) return { notFound: true as const };

    const payload: Record<string, any> = {
      title: finding.title,
      description: finding.description,
      ...(finding.cve && finding.cve !== 'N/A' ? { cve_id: finding.cve } : {}),
      ...(finding.cwe ? { cwe_id: finding.cwe } : {}),
      ...(input.cvss_vector ? { cvss_vector: input.cvss_vector } : {}),
      ...(input.cvss_score !== undefined ? { cvss_score: input.cvss_score } : {}),
      ...(input.business_context ? { business_context: input.business_context } : {}),
      include_llm_explanation: Boolean(input.include_llm_explanation),
    };

    const result = await this.aiClient.assessRisk(payload);
    if (!result.success || !result.data) {
      return { error: result.error || 'Risk assessment failed', statusCode: result.statusCode };
    }

    const enrichments = this.readEnrichments();
    const existing = enrichments[finding.id] || {
      findingId: finding.id,
      ownerId,
      updatedAt: new Date().toISOString(),
    };
    enrichments[finding.id] = {
      ...existing,
      ownerId,
      businessContext: input.business_context ?? existing.businessContext,
      riskAssessment: result.data,
      updatedAt: new Date().toISOString(),
    };
    this.writeEnrichments(enrichments);

    const updated = await this.getOwnerFindingById(finding.id, ownerId);
    return { success: true as const, finding: updated };
  }

  async runRemediationForFinding(id: string, ownerId: string) {
    const finding = await this.getOwnerFindingById(id, ownerId);
    if (!finding) return { notFound: true as const };

    const payload: Record<string, any> = {
      owner_id: ownerId,
      finding_id: finding.findingId,
      title: finding.title,
      description: finding.description,
      ...(finding.cwe ? { cwe_id: finding.cwe } : {}),
      ...(finding.cve && finding.cve !== 'N/A' ? { cve_id: finding.cve } : {}),
      ...(finding.file ? { affected_file: finding.file } : {}),
      ...(finding.line ? { line_number: finding.line } : {}),
      ...(finding.codeSnippet ? { code_snippet: finding.codeSnippet } : {}),
      ...(finding.riskAssessment ? { existing_risk_assessment: finding.riskAssessment } : {}),
    };

    const result = await this.aiClient.generateRemediation(payload);
    if (!result.success || !result.data) {
      return { error: result.error || 'Remediation generation failed', statusCode: result.statusCode };
    }

    const enrichments = this.readEnrichments();
    const existing = enrichments[finding.id] || {
      findingId: finding.id,
      ownerId,
      updatedAt: new Date().toISOString(),
    };
    enrichments[finding.id] = {
      ...existing,
      ownerId,
      structuredRemediation: result.data,
      updatedAt: new Date().toISOString(),
    };
    this.writeEnrichments(enrichments);

    const summaryText = Array.isArray(result.data.recommended_remediation)
      ? result.data.recommended_remediation.join('\n')
      : String(result.data.vulnerability_summary || '');
    if (summaryText) {
      await this.repo.updateFinding(finding.id, { remediation: summaryText });
    }

    const updated = await this.getOwnerFindingById(finding.id, ownerId);
    return { success: true as const, finding: updated };
  }
}
