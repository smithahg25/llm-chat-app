import { SearchResult, SearchFilter, EmbeddingProvider } from './types';
import { VectorSearchRetriever } from './vector_search';
import { BM25SearchRetriever } from './bm25_search';

export class HybridSearchRetriever {
  private vectorRetriever: VectorSearchRetriever;
  private bm25Retriever: BM25SearchRetriever;
  private rrfK: number = 60;

  constructor(embeddingProvider?: EmbeddingProvider) {
    this.vectorRetriever = new VectorSearchRetriever(embeddingProvider);
    this.bm25Retriever = new BM25SearchRetriever();
  }

  async search(
    query: string,
    chunks: any[],
    topK: number = 20,
    filters?: SearchFilter
  ): Promise<SearchResult[]> {
    if (!query.trim() || chunks.length === 0) return [];

    // Execute Vector and BM25 candidate searches in parallel
    const [denseResults, sparseResults] = await Promise.all([
      this.vectorRetriever.search(query, chunks, topK * 2, filters),
      Promise.resolve(this.bm25Retriever.search(query, chunks, topK * 2, filters))
    ]);

    const candidateMap = new Map<string, {
      result: SearchResult;
      vectorRank?: number;
      bm25Rank?: number;
    }>();

    // Map Dense Vector Ranks
    denseResults.forEach((res, rank) => {
      candidateMap.set(res.chunkId, {
        result: res,
        vectorRank: rank + 1
      });
    });

    // Map Sparse BM25 Ranks
    sparseResults.forEach((res, rank) => {
      const existing = candidateMap.get(res.chunkId);
      if (existing) {
        existing.bm25Rank = rank + 1;
        if (res.bm25Score !== undefined) {
          existing.result.bm25Score = res.bm25Score;
        }

      } else {
        candidateMap.set(res.chunkId, {
          result: res,
          bm25Rank: rank + 1
        });
      }
    });

    // Calculate Reciprocal Rank Fusion (RRF) Score for each candidate
    const fusedResults: SearchResult[] = [];

    for (const [_, entry] of candidateMap.entries()) {
      let rrfScore = 0;
      if (entry.vectorRank) {
        rrfScore += 1 / (this.rrfK + entry.vectorRank);
      }
      if (entry.bm25Rank) {
        rrfScore += 1 / (this.rrfK + entry.bm25Rank);
      }

      const res = entry.result;
      res.rrfScore = rrfScore;
      res.score = rrfScore;
      fusedResults.push(res);
    }

    return fusedResults
      .sort((a, b) => (b.rrfScore || 0) - (a.rrfScore || 0))
      .slice(0, topK);
  }
}
