import { SearchResult, SearchFilter, GroundedAnalysisResult } from './types';
import { HybridSearchRetriever } from './hybrid_search';
import { VectorSearchRetriever } from './vector_search';
import { BM25SearchRetriever } from './bm25_search';
import { getReranker } from './reranker';
import { CitationValidator } from './citation_validator';
import { buildSecurityAnalysisPrompt } from './prompts';
import { InstrumentLLM } from '../sdk/llm';

export class ProductionRAGPipeline {
  private hybridRetriever: HybridSearchRetriever;
  private vectorRetriever: VectorSearchRetriever;
  private bm25Retriever: BM25SearchRetriever;

  constructor() {
    this.hybridRetriever = new HybridSearchRetriever();
    this.vectorRetriever = new VectorSearchRetriever();
    this.bm25Retriever = new BM25SearchRetriever();
  }

  async runSearch(
    query: string,
    chunks: any[],
    topK: number = 5,
    strategy: 'vector' | 'bm25' | 'hybrid' | 'hybrid_rerank' = 'hybrid_rerank',
    filters?: SearchFilter
  ): Promise<{ results: SearchResult[]; metrics: any }> {
    const startTime = Date.now();
    let candidates: SearchResult[] = [];
    let embedTime = 0;
    let retrievalTime = 0;
    let rerankTime = 0;

    const t0 = Date.now();

    if (strategy === 'vector') {
      candidates = await this.vectorRetriever.search(query, chunks, topK, filters);
      retrievalTime = Date.now() - t0;
    } else if (strategy === 'bm25') {
      candidates = this.bm25Retriever.search(query, chunks, topK, filters);
      retrievalTime = Date.now() - t0;
    } else if (strategy === 'hybrid') {
      candidates = await this.hybridRetriever.search(query, chunks, topK, filters);
      retrievalTime = Date.now() - t0;
    } else {
      // Default: Hybrid + Reranker
      const tHybrid = Date.now();
      const hybridCandidates = await this.hybridRetriever.search(query, chunks, 20, filters);
      retrievalTime = Date.now() - tHybrid;

      const tRerank = Date.now();
      const reranker = getReranker();
      candidates = await reranker.rerank(query, hybridCandidates, topK);
      rerankTime = Date.now() - tRerank;
    }

    const totalTime = Date.now() - startTime;

    return {
      results: candidates,
      metrics: {
        embeddingLatencyMs: embedTime,
        retrievalLatencyMs: retrievalTime,
        rerankLatencyMs: rerankTime,
        totalSearchLatencyMs: totalTime,
        strategy,
        candidateCount: candidates.length
      }
    };
  }

  async executeGroundedTriage(
    finding: any,
    chunks: any[],
    providerName: string = 'groq',
    modelName?: string
  ): Promise<GroundedAnalysisResult> {
    const totalStart = Date.now();

    // 1. Query Construction
    const searchQuery = `${finding.title} ${finding.cwe || ''} ${finding.cve || ''} ${finding.source} ${finding.description}`.trim();

    // 2. Hybrid Retrieval + Reranking
    const searchRes = await this.runSearch(searchQuery, chunks, 5, 'hybrid_rerank', {
      cwe: finding.cwe || undefined
    });

    const retrievedChunks = searchRes.results;
    const formattedSources = CitationValidator.formatSourceContext(retrievedChunks);

    // 3. Grounded Prompt Construction
    const prompt = buildSecurityAnalysisPrompt(finding, formattedSources);

    // 4. LLM Analysis Generation
    const llmStart = Date.now();
    let rawResponse = '';

    try {
      const chatRes = await InstrumentLLM.generateChat({
        provider: providerName,
        model: modelName || (providerName === 'gemini' ? 'gemini-2.0-flash' : 'llama-3.3-70b-versatile'),
        messages: [{ role: 'user', content: prompt }]
      });
      rawResponse = chatRes.text;
    } catch (err: any) {
      console.error('LLM provider execution error:', err);
      rawResponse = `[PROVIDER ERROR]: Failed to generate LLM response: ${err.message || 'Unknown error'}.\n\nFACTS / EVIDENCE:\n- Finding ID: ${finding.findingId}\n- File: ${finding.file || 'N/A'}\n\nAI ASSESSMENT:\n- Unable to complete automated LLM triage due to provider connectivity issue.\n\nRECOMMENDATION:\n- Retry triage or manually review finding.\n\nUNCERTAINTY:\n- LLM execution failed.`;
    }
    const llmLatencyMs = Date.now() - llmStart;

    // 5. Citation Validation
    const citationVal = CitationValidator.validate(rawResponse, retrievedChunks);

    // 6. Parsing response sections safely
    const factsMatch = citationVal.cleanedResponse.match(/FACTS\s*\/\s*EVIDENCE:?([\s\S]*?)(?=AI ASSESSMENT:|$)/i);
    const assessmentMatch = citationVal.cleanedResponse.match(/AI ASSESSMENT:?([\s\S]*?)(?=RECOMMENDATION:|$)/i);
    const recMatch = citationVal.cleanedResponse.match(/RECOMMENDATION:?([\s\S]*?)(?=UNCERTAINTY:|$)/i);
    const uncertMatch = citationVal.cleanedResponse.match(/UNCERTAINTY:?([\s\S]*?)$/i);

    const factsStr = factsMatch && factsMatch[1] ? factsMatch[1].trim() : citationVal.cleanedResponse;
    const assessStr = assessmentMatch && assessmentMatch[1] ? assessmentMatch[1].trim() : 'Detailed AI assessment generated in raw response.';
    const recStr = recMatch && recMatch[1] ? recMatch[1].trim() : finding.remediation || 'Refer to recommended security remediation guidelines.';
    const uncertStr = uncertMatch && uncertMatch[1] ? uncertMatch[1].trim() : 'No explicit uncertainties identified.';

    const totalLatencyMs = Date.now() - totalStart;

    return {
      factsAndEvidence: [factsStr],
      aiAssessment: assessStr,
      recommendation: recStr,
      uncertainty: uncertStr,
      citations: citationVal.verifiedCitations,
      rawResponse: citationVal.cleanedResponse,
      confidenceScore: retrievedChunks.length > 0 ? 0.95 : 0.60,
      telemetry: {
        embeddingLatencyMs: searchRes.metrics.embeddingLatencyMs,
        retrievalLatencyMs: searchRes.metrics.retrievalLatencyMs,
        rerankLatencyMs: searchRes.metrics.rerankLatencyMs,
        llmLatencyMs,
        totalLatencyMs
      },
      retrievedChunks
    };

  }
}
