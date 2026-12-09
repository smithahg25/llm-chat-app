import axios from 'axios';
import type {
  Conversation,
  Message,
  InferenceLog,
  PaginatedResponse,
  FindingStats,
  SecurityFinding,
  AuditLog,
  SecurityKnowledgeDoc,
  DashboardSummary,
  DashboardAnalytics,
  EnrichedFinding,
} from './types';



const API_URL = import.meta.env.VITE_API_URL || 'http://localhost:3001';

axios.interceptors.request.use((config) => {
  const token = localStorage.getItem('token');
  if (token) {
    config.headers.Authorization = `Bearer ${token}`;
  }
  return config;
});

export const api = {
  login: async (username: string, password: string) => {
    const res = await axios.post(`${API_URL}/auth/login`, { username, password });
    if (res.data.token) {
      localStorage.setItem('token', res.data.token);
    }
    return res.data;
  },
  
  logout: async () => {
    await axios.post(`${API_URL}/auth/logout`);
    localStorage.removeItem('token');
  },
  
  getMe: async () => {
    const res = await axios.get(`${API_URL}/auth/me`);
    return res.data;
  },
  getConversations: async (q?: string, page = 1, pageSize = 20): Promise<PaginatedResponse<Conversation>> => {
    const url = q && q.trim() 
      ? `${API_URL}/conversations/search?q=${encodeURIComponent(q)}&page=${page}&pageSize=${pageSize}` 
      : `${API_URL}/conversations?page=${page}&pageSize=${pageSize}`;
    const res = await axios.get(url);
    return res.data;
  },

  getMessages: async (id: string, page = 1, pageSize = 50): Promise<PaginatedResponse<Message>> => {
    const res = await axios.get(`${API_URL}/conversations/${id}/messages?page=${page}&pageSize=${pageSize}`);
    return res.data;
  },

  deleteConversation: async (id: string): Promise<void> => {
    await axios.delete(`${API_URL}/conversations/${id}`);
  },

  getLogs: async (conversationId?: string, page = 1, pageSize = 20): Promise<PaginatedResponse<InferenceLog>> => {
    const url = conversationId 
      ? `${API_URL}/logs?conversationId=${conversationId}&page=${page}&pageSize=${pageSize}` 
      : `${API_URL}/logs?page=${page}&pageSize=${pageSize}`;
    const res = await axios.get(url);
    return res.data;
  },

  getIngestMetrics: async () => {
    const res = await axios.get(`${API_URL}/ingest/metrics`);
    return res.data;
  },

  getThroughput: async (timeRange = '1h') => {
    const res = await axios.get(`${API_URL}/throughput?timeRange=${timeRange}`);
    return res.data;
  },

  sendMessage: async (content: string, conversationId: string | null, provider = 'gemini', model = ''): Promise<{ conversationId: string; message: Message }> => {
    const res = await axios.post(`${API_URL}/chat`, { content, conversationId, provider, model });
    return res.data;
  },
  
  streamMessage: async (
    content: string, 
    conversationId: string | null, 
    provider = 'gemini', 
    model = '', 
    onChunk: (chunk: string) => void,
    signal?: AbortSignal
  ): Promise<{ conversationId: string; message: Message }> => {
    return new Promise((resolve, reject) => {
      fetch(`${API_URL}/chat/stream`, {
        method: 'POST',
        headers: { 
          'Content-Type': 'application/json',
          'Authorization': `Bearer ${localStorage.getItem('token')}`
        },
        body: JSON.stringify({ content, conversationId, provider, model }),
        signal
      }).then(async (response) => {
        if (!response.ok) {
          if (response.status === 401) {
             localStorage.removeItem('token');
             window.location.reload();
          }
          return reject(new Error('Failed to stream'));
        }
        if (!response.body) return reject(new Error('No response body'));
        const reader = response.body.getReader();
        const decoder = new TextDecoder('utf-8');
        let done = false;
        let cId = conversationId;
        
        while (!done) {
          const { value, done: doneReading } = await reader.read();
          done = doneReading;
          if (value) {
            const chunkValue = decoder.decode(value, { stream: true });
            const lines = chunkValue.split('\n\n');
            for (const line of lines) {
              if (line.startsWith('data: ')) {
                try {
                  const data = JSON.parse(line.substring(6));
                  if (data.type === 'init') cId = data.conversationId;
                  if (data.type === 'chunk') onChunk(data.content);
                  if (data.type === 'error') reject(new Error(data.error));
                  if (data.type === 'done') resolve({ conversationId: cId as string, message: data.message });
                } catch (e) {}
              }
            }
          }
        }
      }).catch(reject);
    });
  },

  // --- SECURITY PRODUCT API ENDPOINTS ---
  getFindingStats: async (): Promise<FindingStats> => {
    const res = await axios.get(`${API_URL}/findings/stats`);
    return res.data;
  },

  getFindings: async (filters: { severity?: string; status?: string; source?: string; q?: string; page?: number; pageSize?: number }): Promise<PaginatedResponse<SecurityFinding>> => {
    const params = new URLSearchParams();
    if (filters.severity) params.append('severity', filters.severity);
    if (filters.status) params.append('status', filters.status);
    if (filters.source) params.append('source', filters.source);
    if (filters.q) params.append('q', filters.q);
    params.append('page', String(filters.page || 1));
    params.append('pageSize', String(filters.pageSize || 20));

    const res = await axios.get(`${API_URL}/findings?${params.toString()}`);
    return res.data;
  },

  getFinding: async (id: string): Promise<SecurityFinding> => {
    const res = await axios.get(`${API_URL}/findings/${id}`);
    return res.data;
  },

  createFinding: async (payload: Partial<SecurityFinding>): Promise<SecurityFinding> => {
    const res = await axios.post(`${API_URL}/findings`, payload);
    return res.data;
  },

  updateFinding: async (id: string, payload: Partial<SecurityFinding>): Promise<SecurityFinding> => {
    const res = await axios.patch(`${API_URL}/findings/${id}`, payload);
    return res.data;
  },

  deleteFinding: async (id: string): Promise<void> => {
    await axios.delete(`${API_URL}/findings/${id}`);
  },

  triageFinding: async (id: string): Promise<SecurityFinding> => {
    const res = await axios.post(`${API_URL}/findings/${id}/triage`, {});
    return res.data;
  },

  submitDecision: async (id: string, decisionPayload: { decision: string; notes?: string; newSeverity?: string; newStatus?: string }): Promise<SecurityFinding> => {
    const res = await axios.post(`${API_URL}/findings/${id}/decision`, decisionPayload);
    return res.data;
  },

  getAuditLogs: async (findingId?: string, page = 1, pageSize = 20): Promise<PaginatedResponse<AuditLog>> => {
    const url = findingId
      ? `${API_URL}/audit-logs?findingId=${findingId}&page=${page}&pageSize=${pageSize}`
      : `${API_URL}/audit-logs?page=${page}&pageSize=${pageSize}`;
    const res = await axios.get(url);
    return res.data;
  },

  getKnowledgeDocs: async (): Promise<SecurityKnowledgeDoc[]> => {
    const res = await axios.get(`${API_URL}/knowledge-docs`);
    return res.data;
  },

  createKnowledgeDoc: async (doc: { title: string; source?: string; category?: string; cwe?: string; cve?: string; content: string }): Promise<SecurityKnowledgeDoc> => {
    const res = await axios.post(`${API_URL}/knowledge-docs`, doc);
    return res.data;
  },

  deleteKnowledgeDoc: async (id: string): Promise<void> => {
    await axios.delete(`${API_URL}/knowledge-docs/${id}`);
  },

  // --- PHASE 6: SECURITY DASHBOARD & REPORTS ---
  getDashboardSummary: async (): Promise<DashboardSummary> => {
    const res = await axios.get(`${API_URL}/api/dashboard/summary`);
    return res.data;
  },

  getDashboardAnalytics: async (): Promise<DashboardAnalytics> => {
    const res = await axios.get(`${API_URL}/api/dashboard/analytics`);
    return res.data;
  },

  getDashboardFindings: async (filters: {
    q?: string;
    severity?: string;
    priority?: string;
    status?: string;
    sortBy?: 'riskScore' | 'severity' | 'createdAt';
    sortOrder?: 'asc' | 'desc';
    page?: number;
    pageSize?: number;
  }): Promise<PaginatedResponse<EnrichedFinding>> => {
    const params = new URLSearchParams();
    if (filters.q) params.append('q', filters.q);
    if (filters.severity) params.append('severity', filters.severity);
    if (filters.priority) params.append('priority', filters.priority);
    if (filters.status) params.append('status', filters.status);
    if (filters.sortBy) params.append('sortBy', filters.sortBy);
    if (filters.sortOrder) params.append('sortOrder', filters.sortOrder);
    params.append('page', String(filters.page || 1));
    params.append('pageSize', String(filters.pageSize || 15));
    const res = await axios.get(`${API_URL}/api/dashboard/findings?${params.toString()}`);
    return res.data;
  },

  getDashboardFinding: async (id: string): Promise<EnrichedFinding> => {
    const res = await axios.get(`${API_URL}/api/dashboard/findings/${encodeURIComponent(id)}`);
    return res.data;
  },

  runFindingRiskAssessment: async (
    id: string,
    payload: {
      cvss_vector?: string;
      cvss_score?: number;
      business_context?: Record<string, any>;
      include_llm_explanation?: boolean;
    }
  ): Promise<EnrichedFinding> => {
    const res = await axios.post(`${API_URL}/api/dashboard/findings/${encodeURIComponent(id)}/risk`, payload);
    return res.data;
  },

  runFindingRemediation: async (id: string): Promise<EnrichedFinding> => {
    const res = await axios.post(`${API_URL}/api/dashboard/findings/${encodeURIComponent(id)}/remediate`, {});
    return res.data;
  },

  exportSecurityReport: async (
    format: 'pdf' | 'csv',
    filters?: { severity?: string; priority?: string; status?: string }
  ): Promise<Blob> => {
    const params = new URLSearchParams({ format });
    if (filters?.severity) params.append('severity', filters.severity);
    if (filters?.priority) params.append('priority', filters.priority);
    if (filters?.status) params.append('status', filters.status);
    const res = await axios.get(`${API_URL}/api/reports/security/export?${params.toString()}`, {
      responseType: 'blob',
    });
    return res.data;
  },

  runSecurityWorkflow: async (payload: Record<string, any>): Promise<any> => {
    const res = await axios.post(`${API_URL}/api/workflows/security-analysis`, payload);
    return res.data;
  }
};

