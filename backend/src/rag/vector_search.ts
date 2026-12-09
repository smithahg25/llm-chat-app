import { SearchResult, SearchFilter, EmbeddingProvider, ChunkProvenance } from './types';
import { getEmbeddingProvider, cosineSimilarity } from './embeddings';

export class VectorSearchRetriever {
  private embeddingProvider: EmbeddingProvider;

  constructor(provider?: EmbeddingProvider) {
    this.embeddingProvider = provider || getEmbeddingProvider();
  }

  async search(
    query: string,
    chunks: any[],
    topK: number = 20,
    filters?: SearchFilter
  ): Promise<SearchResult[]> {
    if (!query.trim() || chunks.length === 0) return [];

    const queryVector = await this.embeddingProvider.embedText(query);
    const results: SearchResult[] = [];

    for (const chunk of chunks) {
      const metadata: ChunkProvenance = typeof chunk.metadata === 'string'
        ? JSON.parse(chunk.metadata || '{}')
        : (chunk.metadata || {});

      // Apply metadata filters
      if (filters) {
        if (filters.cwe && metadata.cwe && !metadata.cwe.toLowerCase().includes(filters.cwe.toLowerCase())) continue;
        if (filters.cve && metadata.cve && !metadata.cve.toLowerCase().includes(filters.cve.toLowerCase())) continue;
        if (filters.category && metadata.category && metadata.category.toLowerCase() !== filters.category.toLowerCase()) continue;
        if (filters.source && metadata.source && metadata.source.toLowerCase() !== filters.source.toLowerCase()) continue;
        if (filters.documentId && chunk.documentId !== filters.documentId) continue;
      }

      let chunkVector: number[] = [];
      if (chunk.embedding) {
        chunkVector = typeof chunk.embedding === 'string' ? JSON.parse(chunk.embedding) : chunk.embedding;
      } else {
        // Dynamic fallback embedding generation if unindexed
        chunkVector = await this.embeddingProvider.embedText(chunk.content);
      }

      const score = cosineSimilarity(queryVector, chunkVector);
      if (score > 0.01) {
        const citationId = `SEC-CHUNK-${chunk.id ? chunk.id.slice(0, 6) : chunk.chunkIndex}`;
        results.push({
          docId: chunk.documentId,
          chunkId: chunk.id || `chunk-${chunk.chunkIndex}`,
          content: chunk.content,
          score,
          vectorScore: score,
          citationId,
          provenance: metadata
        });
      }
    }

    return results
      .sort((a, b) => (b.vectorScore || 0) - (a.vectorScore || 0))
      .slice(0, topK);
  }
}
