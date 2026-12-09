export interface Conversation {
  id: string;
  title: string;
  status: string;
  createdAt: string;
  updatedAt: string;
}

export interface Message {
  id: string;
  conversationId: string;
  role: 'user' | 'assistant';
  content: string;
  timestamp: string;
}

export interface InferenceLog {
  id: string;
  conversationId: string;
  provider: string;
  model: string;
  latency: number;
  promptTokens: number;
  completionTokens: number;
  totalTokens: number;
  status: string;
  error?: string;
  requestPreview?: string;
  responsePreview?: string;
  timestamp: string;
  requestId?: string;
  sessionId?: string;
}

export interface PaginatedResponse<T> {
  data: T[];
  total: number;
  page: number;
  pageSize: number;
  totalPages: number;
}

export type SeverityType = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';
export type StatusType = 'OPEN' | 'TRIAGED' | 'RESOLVED' | 'FALSE_POSITIVE';
export type SourceType = 'SAST' | 'DEPENDENCY' | 'API' | 'MANUAL';
export type DecisionType = 'ACCEPTED' | 'REJECTED' | 'MODIFIED';

export interface SecurityFinding {
  id: string;
  findingId: string;
  title: string;
  description: string;
  severity: SeverityType;
  status: StatusType;
  source: SourceType;
  ruleId?: string;
  cwe?: string;
  cve?: string;
  file?: string;
  line?: number;
  codeSnippet?: string;
  repository?: string;
  branch?: string;
  createdAt: string;
  assignedUser?: string;
  aiAnalysis?: string;
  aiConfidence?: number;
  aiConfidenceReason?: string;
  remediation?: string;
  humanDecision?: DecisionType;
  humanDecisionBy?: string;
  humanDecisionAt?: string;
  auditLogs?: AuditLog[];
}

export interface AuditLog {
  id: string;
  findingId?: string;
  userId: string;
  action: string;
  details: string;
  timestamp: string;
  finding?: { findingId: string; title: string };
}

export interface FindingStats {
  total: number;
  open: number;
  triaged: number;
  resolved: number;
  falsePositive: number;
  bySeverity: Record<SeverityType, number>;
  bySource: Record<SourceType, number>;
  recentFindings: SecurityFinding[];
}

export interface SecurityKnowledgeDoc {
  id: string;
  title: string;
  source: string;
  category: string;
  cwe?: string;
  cve?: string;
  version?: string;
  uploadedAt: string;
  chunks?: { id: string; content: string; chunkIndex: number; metadata?: string }[];
}

export type RiskPriorityType = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'UNKNOWN';
export type CompletenessType = 'COMPLETE' | 'PROVISIONAL' | 'INSUFFICIENT' | 'UNASSESSED';
export type RemediationStatusType = 'AVAILABLE' | 'MANUAL_REVIEW' | 'PENDING';

export interface EnrichedFinding extends SecurityFinding {
  ownerId: string;
  cvssScore: number | null;
  cvssVersion: string | null;
  cvssVector: string | null;
  epssProbability: number | null;
  epssPercentile: number | null;
  internalRiskScore: number | null;
  priority: RiskPriorityType;
  completenessStatus: CompletenessType;
  remediationStatus: RemediationStatusType;
  riskAssessment: Record<string, any> | null;
  structuredRemediation: Record<string, any> | null;
  businessContext: Record<string, any> | null;
}

export interface DashboardSummary {
  total: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
  unknownOrUnassessed: number;
  awaitingRemediation: number;
  withRemediation: number;
  awaitingManualReview: number;
  resolvedCount: number;
  outstandingCriticalAndHigh: number;
  bySeverity: Record<string, number>;
  byPriority: Record<string, number>;
}

export interface DashboardAnalytics {
  bySeverity: Record<string, number>;
  byPriority: Record<string, number>;
  cvssDistribution: Record<string, number>;
  epssOverview: { high: number; medium: number; low: number; unavailable: number };
  topPriorityFindings: EnrichedFinding[];
  trendsOverTime: Array<{ date: string; count: number; criticalOrHigh: number }>;
  remediationAnalytics: {
    generatedCount: number;
    awaitingRemediation: number;
    awaitingManualReview: number;
    resolvedCount: number;
    outstandingCriticalAndHigh: number;
  };
}
