export type DocumentFileType = 'PDF' | 'MARKDOWN' | 'TXT' | 'JSON';

export interface ChunkProvenance {
  documentId: string;
  documentTitle: string;
  source: string;
  category: string;
  cwe?: string | undefined;
  cve?: string | undefined;
  version?: string | undefined;
  section?: string | undefined;
  page?: number | undefined;
  chunkIndex: number;
  originalMetadata?: Record<string, any> | undefined;
}

export interface SecurityChunkData {
  id?: string | undefined;
  documentId: string;
  content: string;
  chunkIndex: number;
  metadata: ChunkProvenance;
  embedding?: number[] | undefined;
}

export interface ChunkerConfig {
  chunkSize: number;      // Target character size per chunk (default 500)
  overlap: number;        // Overlap characters between adjacent chunks (default 50)
  sectionAware: boolean;  // Preserve heading boundaries (#, ##, ###)
  preserveHeadings: boolean;
}

export interface ParsedDocument {
  title: string;
  source: string;
  category: string;
  cwe?: string | undefined;
  cve?: string | undefined;
  version?: string | undefined;
  fileType: DocumentFileType;
  content: string;
  metadata: Record<string, any>;
}

export interface SearchFilter {
  cwe?: string | undefined;
  cve?: string | undefined;
  category?: string | undefined;
  source?: string | undefined;
  documentId?: string | undefined;
}


export interface SearchResult {
  docId: string;
  chunkId: string;
  content: string;
  score: number;
  citationId: string;
  vectorScore?: number | undefined;
  bm25Score?: number | undefined;
  rrfScore?: number | undefined;
  rerankScore?: number | undefined;
  finalRank?: number | undefined;
  provenance: ChunkProvenance;
}


export interface EmbeddingProvider {
  name: string;
  dimension: number;
  embedText(text: string): Promise<number[]>;
  embedDocuments(texts: string[]): Promise<number[][]>;
}

export interface Reranker {
  name: string;
  rerank(query: string, candidates: SearchResult[], topK?: number): Promise<SearchResult[]>;
}

export interface RAGSearchOptions {
  query: string;
  topK?: number;
  strategy?: 'vector' | 'bm25' | 'hybrid' | 'hybrid_rerank';
  filters?: SearchFilter;
}

export interface GroundedAnalysisResult {
  factsAndEvidence: string[];
  aiAssessment: string;
  recommendation: string;
  uncertainty: string;
  citations: string[];
  rawResponse: string;
  confidenceScore: number;
  telemetry: {
    embeddingLatencyMs: number;
    retrievalLatencyMs: number;
    rerankLatencyMs: number;
    llmLatencyMs: number;
    totalLatencyMs: number;
  };
  retrievedChunks: SearchResult[];
}

export interface BenchmarkMetrics {
  recallAtK: number;
  precisionAtK: number;
  mrr: number;
  strategy: string;
  sampleCount: number;
}
