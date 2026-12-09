import axios, { AxiosInstance } from 'axios';

export interface AIServiceStatusResponse {
  status: string;
  authenticated: boolean;
  service: string;
  environment: string;
  timestamp: string;
}

export interface AIServiceDiagnostic {
  reachable: boolean;
  statusCode?: number;
  data?: AIServiceStatusResponse;
  error?: string;
  code?: 'MISSING_CREDENTIALS' | 'UNAUTHORIZED' | 'TIMEOUT' | 'UNAVAILABLE' | 'UNKNOWN_ERROR';
}

export interface VulnerabilityAnalysisInput {
  title: string;
  description: string;
  severity?: string;
  cwe?: string;
  cve?: string;
  affected_component?: string;
  evidence?: string;
}

export interface VulnerabilityAnalysisOutput {
  vulnerability_type: string;
  summary: string;
  root_cause: string;
  potential_impact: string;
  exploitation_conditions: string[];
  remediation: string[];
  validation_steps: string[];
  assumptions: string[];
  missing_information: string[];
  confidence_level: 'LOW' | 'MEDIUM' | 'HIGH';
  confidence_rationale: string;
  evidence_used: string[];
}

export interface VulnerabilityAnalysisResult {
  success: boolean;
  statusCode: number;
  data?: VulnerabilityAnalysisOutput;
  error?: string;
  code?: 'MISSING_CREDENTIALS' | 'UNAUTHORIZED' | 'VALIDATION_ERROR' | 'RATE_LIMITED' | 'TIMEOUT' | 'UNAVAILABLE' | 'PROVIDER_ERROR';
}

export interface RagIngestInput {
  title: string;
  source: string;
  content: string;
  format?: 'text' | 'markdown' | 'json';
  document_id?: string;
  owner_id: string;
}

export interface RagSearchInput {
  query: string;
  top_k?: number;
  owner_id: string;
}

export interface RagChatInput {
  question: string;
  top_k?: number;
  owner_id: string;
}

export interface RagOperationResult<T = any> {
  success: boolean;
  statusCode: number;
  data?: T;
  error?: string;
  code?: 'MISSING_CREDENTIALS' | 'UNAUTHORIZED' | 'VALIDATION_ERROR' | 'FORBIDDEN' | 'NOT_FOUND' | 'RATE_LIMITED' | 'TIMEOUT' | 'UNAVAILABLE' | 'PROVIDER_ERROR';
}

export interface AIServiceClientOptions {
  baseUrl?: string;
  apiKey?: string;
  timeoutMs?: number;
  analysisTimeoutMs?: number;
}

/**
 * Reusable HTTP client for server-to-server communication with the Python FastAPI AI service.
 * Sends the shared X-Service-Key header and handles timeouts and connection errors safely.
 */
export class AIServiceClient {
  private readonly client: AxiosInstance;
  private readonly apiKey: string;
  private readonly analysisTimeoutMs: number;

  constructor(options: AIServiceClientOptions = {}) {
    const baseUrl = (options.baseUrl ?? process.env.AI_SERVICE_URL ?? 'http://127.0.0.1:8000').replace(/\/+$/, '');
    this.apiKey = options.apiKey ?? process.env.AI_SERVICE_API_KEY ?? '';
    const timeoutMs = options.timeoutMs ?? 3000;
    this.analysisTimeoutMs = options.analysisTimeoutMs ?? 35000;

    this.client = axios.create({
      baseURL: baseUrl,
      timeout: timeoutMs,
      headers: {
        'Content-Type': 'application/json',
      },
    });
  }

  /**
   * Calls GET /api/v1/internal/status on the Python AI service.
   * Never exposes internal API keys in returned objects or error messages.
   */
  async getStatus(): Promise<AIServiceDiagnostic> {
    if (!this.apiKey) {
      return {
        reachable: false,
        code: 'MISSING_CREDENTIALS',
        error: 'AI_SERVICE_API_KEY is not configured in the Node.js backend.',
      };
    }

    try {
      const response = await this.client.get<AIServiceStatusResponse>('/api/v1/internal/status', {
        headers: {
          'X-Service-Key': this.apiKey,
        },
      });

      return {
        reachable: true,
        statusCode: response.status,
        data: response.data,
      };
    } catch (error: any) {
      if (axios.isAxiosError(error)) {
        if (error.code === 'ECONNABORTED' || error.code === 'ETIMEDOUT') {
          return {
            reachable: false,
            code: 'TIMEOUT',
            error: 'Python AI service request timed out.',
          };
        }

        if (error.response) {
          const status = error.response.status;
          if (status === 401 || status === 403) {
            return {
              reachable: false,
              statusCode: status,
              code: 'UNAUTHORIZED',
              error: 'Python AI service rejected service credentials.',
            };
          }

          return {
            reachable: false,
            statusCode: status,
            code: 'UNKNOWN_ERROR',
            error: `Python AI service returned HTTP ${status}.`,
          };
        }

        return {
          reachable: false,
          code: 'UNAVAILABLE',
          error: 'Python AI service is unreachable.',
        };
      }

      return {
        reachable: false,
        code: 'UNKNOWN_ERROR',
        error: 'Unexpected error communicating with Python AI service.',
      };
    }
  }

  /**
   * Calls POST /api/v1/analysis/vulnerability on the Python AI service.
   * Maps timeouts, unavailable service, credential failures, and provider errors safely.
   */
  async analyzeVulnerability(payload: VulnerabilityAnalysisInput): Promise<VulnerabilityAnalysisResult> {
    if (!this.apiKey) {
      return {
        success: false,
        statusCode: 503,
        code: 'MISSING_CREDENTIALS',
        error: 'AI_SERVICE_API_KEY is not configured in the Node.js backend.',
      };
    }

    try {
      const response = await this.client.post<VulnerabilityAnalysisOutput>(
        '/api/v1/analysis/vulnerability',
        payload,
        {
          timeout: this.analysisTimeoutMs,
          headers: {
            'X-Service-Key': this.apiKey,
          },
        }
      );

      return {
        success: true,
        statusCode: response.status,
        data: response.data,
      };
    } catch (error: any) {
      if (axios.isAxiosError(error)) {
        if (error.code === 'ECONNABORTED' || error.code === 'ETIMEDOUT') {
          return {
            success: false,
            statusCode: 504,
            code: 'TIMEOUT',
            error: 'AI vulnerability analysis timed out.',
          };
        }

        if (error.response) {
          const status = error.response.status;
          const detail =
            typeof error.response.data?.detail === 'string'
              ? error.response.data.detail
              : undefined;

          if (status === 401 || status === 403) {
            return {
              success: false,
              statusCode: 502,
              code: 'UNAUTHORIZED',
              error: 'Python AI service rejected internal service credentials.',
            };
          }

          if (status === 400 || status === 422) {
            return {
              success: false,
              statusCode: 400,
              code: 'VALIDATION_ERROR',
              error: detail || 'Invalid vulnerability analysis input.',
            };
          }

          if (status === 429) {
            return {
              success: false,
              statusCode: 429,
              code: 'RATE_LIMITED',
              error: detail || 'AI provider rate limit exceeded. Please retry shortly.',
            };
          }

          return {
            success: false,
            statusCode: status >= 500 ? status : 502,
            code: 'PROVIDER_ERROR',
            error: detail || 'AI vulnerability analysis failed.',
          };
        }

        return {
          success: false,
          statusCode: 503,
          code: 'UNAVAILABLE',
          error: 'Python AI service is unreachable.',
        };
      }

      return {
        success: false,
        statusCode: 500,
        code: 'PROVIDER_ERROR',
        error: 'Unexpected error communicating with Python AI service.',
      };
    }
  }

  private mapRagError<T>(error: unknown): RagOperationResult<T> {
    if (axios.isAxiosError(error)) {
      if (error.code === 'ECONNABORTED' || error.code === 'ETIMEDOUT') {
        return {
          success: false,
          statusCode: 504,
          code: 'TIMEOUT',
          error: 'RAG service request timed out.',
        };
      }

      if (error.response) {
        const status = error.response.status;
        const detail = typeof error.response.data?.detail === 'string' ? error.response.data.detail : undefined;

        if (status === 401) {
          return {
            success: false,
            statusCode: 502,
            code: 'UNAUTHORIZED',
            error: 'Python AI service rejected internal service credentials.',
          };
        }
        if (status === 403) {
          return {
            success: false,
            statusCode: 403,
            code: 'FORBIDDEN',
            error: detail || 'Access denied for this document.',
          };
        }
        if (status === 404) {
          return {
            success: false,
            statusCode: 404,
            code: 'NOT_FOUND',
            error: detail || 'Document not found.',
          };
        }
        if (status === 400 || status === 422) {
          return {
            success: false,
            statusCode: 400,
            code: 'VALIDATION_ERROR',
            error: detail || 'Invalid RAG request input.',
          };
        }
        if (status === 429) {
          return {
            success: false,
            statusCode: 429,
            code: 'RATE_LIMITED',
            error: detail || 'AI provider rate limit exceeded. Please retry shortly.',
          };
        }

        return {
          success: false,
          statusCode: status >= 500 ? status : 502,
          code: 'PROVIDER_ERROR',
          error: detail || 'RAG operation failed.',
        };
      }

      return {
        success: false,
        statusCode: 503,
        code: 'UNAVAILABLE',
        error: 'Python AI service is unreachable.',
      };
    }

    return {
      success: false,
      statusCode: 500,
      code: 'PROVIDER_ERROR',
      error: 'Unexpected error communicating with Python AI service.',
    };
  }

  async ingestRagDocument(payload: RagIngestInput): Promise<RagOperationResult> {
    if (!this.apiKey) {
      return {
        success: false,
        statusCode: 503,
        code: 'MISSING_CREDENTIALS',
        error: 'AI_SERVICE_API_KEY is not configured in the Node.js backend.',
      };
    }

    try {
      const response = await this.client.post('/api/v1/rag/documents', payload, {
        timeout: this.analysisTimeoutMs,
        headers: { 'X-Service-Key': this.apiKey },
      });
      return { success: true, statusCode: response.status, data: response.data };
    } catch (error) {
      return this.mapRagError(error);
    }
  }

  async searchRagDocuments(payload: RagSearchInput): Promise<RagOperationResult> {
    if (!this.apiKey) {
      return {
        success: false,
        statusCode: 503,
        code: 'MISSING_CREDENTIALS',
        error: 'AI_SERVICE_API_KEY is not configured in the Node.js backend.',
      };
    }

    try {
      const response = await this.client.post('/api/v1/rag/search', payload, {
        timeout: this.analysisTimeoutMs,
        headers: { 'X-Service-Key': this.apiKey },
      });
      return { success: true, statusCode: response.status, data: response.data };
    } catch (error) {
      return this.mapRagError(error);
    }
  }

  async deleteRagDocument(documentId: string, ownerId: string): Promise<RagOperationResult> {
    if (!this.apiKey) {
      return {
        success: false,
        statusCode: 503,
        code: 'MISSING_CREDENTIALS',
        error: 'AI_SERVICE_API_KEY is not configured in the Node.js backend.',
      };
    }

    try {
      const response = await this.client.delete(
        `/api/v1/rag/documents/${encodeURIComponent(documentId)}`,
        {
          params: { owner_id: ownerId },
          timeout: this.analysisTimeoutMs,
          headers: { 'X-Service-Key': this.apiKey },
        }
      );
      return { success: true, statusCode: response.status, data: response.data };
    } catch (error) {
      return this.mapRagError(error);
    }
  }

  async chatRag(payload: RagChatInput): Promise<RagOperationResult> {
    if (!this.apiKey) {
      return {
        success: false,
        statusCode: 503,
        code: 'MISSING_CREDENTIALS',
        error: 'AI_SERVICE_API_KEY is not configured in the Node.js backend.',
      };
    }

    try {
      const response = await this.client.post('/api/v1/rag/chat', payload, {
        timeout: this.analysisTimeoutMs,
        headers: { 'X-Service-Key': this.apiKey },
      });
      return { success: true, statusCode: response.status, data: response.data };
    } catch (error) {
      return this.mapRagError(error);
    }
  }

  async listRagDocuments(ownerId: string): Promise<RagOperationResult> {
    if (!this.apiKey) {
      return {
        success: false,
        statusCode: 503,
        code: 'MISSING_CREDENTIALS',
        error: 'AI_SERVICE_API_KEY is not configured in the Node.js backend.',
      };
    }

    try {
      const response = await this.client.get('/api/v1/rag/documents', {
        params: { owner_id: ownerId },
        timeout: this.analysisTimeoutMs,
        headers: { 'X-Service-Key': this.apiKey },
      });
      return { success: true, statusCode: response.status, data: response.data };
    } catch (error) {
      return this.mapRagError(error);
    }
  }

  async uploadRagDocument(params: {
    buffer: Buffer;
    filename: string;
    mimetype: string;
    title: string;
    source: string;
    owner_id: string;
    document_id?: string;
  }): Promise<RagOperationResult> {
    if (!this.apiKey) {
      return {
        success: false,
        statusCode: 503,
        code: 'MISSING_CREDENTIALS',
        error: 'AI_SERVICE_API_KEY is not configured in the Node.js backend.',
      };
    }

    try {
      const form = new FormData();
      const blob = new Blob([new Uint8Array(params.buffer)], {
        type: params.mimetype || 'application/octet-stream',
      });
      form.append('file', blob, params.filename);
      form.append('title', params.title);
      form.append('source', params.source);
      form.append('owner_id', params.owner_id);
      if (params.document_id) {
        form.append('document_id', params.document_id);
      }

      const response = await fetch(`${this.client.defaults.baseURL}/api/v1/rag/documents/upload`, {
        method: 'POST',
        headers: { 'X-Service-Key': this.apiKey },
        body: form,
        signal: AbortSignal.timeout(this.analysisTimeoutMs),
      });

      const data: any = await response.json().catch(() => ({}));
      if (!response.ok) {
        return {
          success: false,
          statusCode: response.status,
          code: response.status === 400 ? 'VALIDATION_ERROR' : 'PROVIDER_ERROR',
          error: typeof data?.detail === 'string' ? data.detail : `Upload failed (HTTP ${response.status}).`,
        };
      }
      return { success: true, statusCode: response.status, data };
    } catch (error: any) {
      if (error?.name === 'TimeoutError' || error?.name === 'AbortError') {
        return { success: false, statusCode: 504, code: 'TIMEOUT', error: 'Document upload timed out.' };
      }
      return { success: false, statusCode: 503, code: 'UNAVAILABLE', error: 'Python AI service is unreachable.' };
    }
  }

  async importSarifReport(payload: {
    title: string;
    source?: string;
    sarif_report: Record<string, any>;
    owner_id: string;
    document_id?: string;
  }): Promise<RagOperationResult> {
    if (!this.apiKey) {
      return {
        success: false,
        statusCode: 503,
        code: 'MISSING_CREDENTIALS',
        error: 'AI_SERVICE_API_KEY is not configured in the Node.js backend.',
      };
    }

    try {
      const response = await this.client.post('/api/v1/rag/documents/sarif', payload, {
        timeout: this.analysisTimeoutMs,
        headers: { 'X-Service-Key': this.apiKey },
      });
      return { success: true, statusCode: response.status, data: response.data };
    } catch (error) {
      return this.mapRagError(error);
    }
  }

  async syncNvdAdvisories(payload: {
    cve_id?: string;
    keyword_search?: string;
    results_per_page?: number;
    start_index?: number;
    owner_id: string;
  }): Promise<RagOperationResult> {
    if (!this.apiKey) {
      return {
        success: false,
        statusCode: 503,
        code: 'MISSING_CREDENTIALS',
        error: 'AI_SERVICE_API_KEY is not configured in the Node.js backend.',
      };
    }

    try {
      const response = await this.client.post('/api/v1/rag/sources/nvd/sync', payload, {
        timeout: this.analysisTimeoutMs,
        headers: { 'X-Service-Key': this.apiKey },
      });
      return { success: true, statusCode: response.status, data: response.data };
    } catch (error) {
      return this.mapRagError(error);
    }
  }

  async syncGithubAdvisories(payload: {
    ghsa_id?: string;
    cve_id?: string;
    ecosystem?: string;
    severity?: string;
    per_page?: number;
    owner_id: string;
  }): Promise<RagOperationResult> {
    if (!this.apiKey) {
      return {
        success: false,
        statusCode: 503,
        code: 'MISSING_CREDENTIALS',
        error: 'AI_SERVICE_API_KEY is not configured in the Node.js backend.',
      };
    }

    try {
      const response = await this.client.post('/api/v1/rag/sources/github/sync', payload, {
        timeout: this.analysisTimeoutMs,
        headers: { 'X-Service-Key': this.apiKey },
      });
      return { success: true, statusCode: response.status, data: response.data };
    } catch (error) {
      return this.mapRagError(error);
    }
  }

  async assessRisk(payload: Record<string, any>): Promise<RagOperationResult> {
    if (!this.apiKey) {
      return {
        success: false,
        statusCode: 503,
        code: 'MISSING_CREDENTIALS',
        error: 'AI_SERVICE_API_KEY is not configured in the Node.js backend.',
      };
    }

    try {
      const response = await this.client.post('/api/v1/risk/assess', payload, {
        timeout: this.analysisTimeoutMs,
        headers: { 'X-Service-Key': this.apiKey },
      });
      return { success: true, statusCode: response.status, data: response.data };
    } catch (error) {
      return this.mapRagError(error);
    }
  }

  async batchAssessRisk(payload: { findings: Record<string, any>[] }): Promise<RagOperationResult> {
    if (!this.apiKey) {
      return {
        success: false,
        statusCode: 503,
        code: 'MISSING_CREDENTIALS',
        error: 'AI_SERVICE_API_KEY is not configured in the Node.js backend.',
      };
    }

    try {
      const response = await this.client.post('/api/v1/risk/batch-assess', payload, {
        timeout: this.analysisTimeoutMs,
        headers: { 'X-Service-Key': this.apiKey },
      });
      return { success: true, statusCode: response.status, data: response.data };
    } catch (error) {
      return this.mapRagError(error);
    }
  }

  async generateRemediation(payload: Record<string, any>): Promise<RagOperationResult> {
    if (!this.apiKey) {
      return {
        success: false,
        statusCode: 503,
        code: 'MISSING_CREDENTIALS',
        error: 'AI_SERVICE_API_KEY is not configured in the Node.js backend.',
      };
    }

    try {
      const response = await this.client.post('/api/v1/remediation/generate', payload, {
        timeout: this.analysisTimeoutMs,
        headers: { 'X-Service-Key': this.apiKey },
      });
      return { success: true, statusCode: response.status, data: response.data };
    } catch (error) {
      return this.mapRagError(error);
    }
  }

  async runSecurityWorkflow(payload: Record<string, any>): Promise<RagOperationResult> {
    if (!this.apiKey) {
      return {
        success: false,
        statusCode: 503,
        code: 'MISSING_CREDENTIALS',
        error: 'AI_SERVICE_API_KEY is not configured in the Node.js backend.',
      };
    }

    try {
      const response = await this.client.post('/api/v1/workflows/security-analysis', payload, {
        // Multi-stage workflow runs multiple LLM + API steps, allow up to 60s
        timeout: Math.max(this.analysisTimeoutMs, 60000),
        headers: { 'X-Service-Key': this.apiKey },
      });
      return { success: true, statusCode: response.status, data: response.data };
    } catch (error) {
      return this.mapRagError(error);
    }
  }

  async listWorkflows(ownerId: string, limit: number = 50): Promise<RagOperationResult> {
    if (!this.apiKey) {
      return {
        success: false,
        statusCode: 503,
        code: 'MISSING_CREDENTIALS',
        error: 'AI_SERVICE_API_KEY is not configured in the Node.js backend.',
      };
    }

    try {
      const response = await this.client.get('/api/v1/workflows', {
        params: { owner_id: ownerId, limit },
        timeout: this.analysisTimeoutMs,
        headers: { 'X-Service-Key': this.apiKey },
      });
      return { success: true, statusCode: response.status, data: response.data };
    } catch (error) {
      return this.mapRagError(error);
    }
  }

  async getWorkflow(workflowId: string, ownerId: string): Promise<RagOperationResult> {
    if (!this.apiKey) {
      return {
        success: false,
        statusCode: 503,
        code: 'MISSING_CREDENTIALS',
        error: 'AI_SERVICE_API_KEY is not configured in the Node.js backend.',
      };
    }

    try {
      const response = await this.client.get(
        `/api/v1/workflows/${encodeURIComponent(workflowId)}`,
        {
          params: { owner_id: ownerId },
          timeout: this.analysisTimeoutMs,
          headers: { 'X-Service-Key': this.apiKey },
        }
      );
      return { success: true, statusCode: response.status, data: response.data };
    } catch (error) {
      return this.mapRagError(error);
    }
  }
}

export const aiServiceClient = new AIServiceClient();

