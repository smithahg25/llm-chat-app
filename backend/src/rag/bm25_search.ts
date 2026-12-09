import { SearchResult, SearchFilter, ChunkProvenance } from './types';

export class BM25SearchRetriever {
  private k1: number = 1.2;
  private b: number = 0.75;

  search(
    query: string,
    chunks: any[],
    topK: number = 20,
    filters?: SearchFilter
  ): SearchResult[] {
    if (!query.trim() || chunks.length === 0) return [];

    const terms = query.toLowerCase().split(/[\s,./:-]+/).filter(t => t.length > 1);
    if (terms.length === 0) return [];

    // Document length statistics
    const docLens = chunks.map(c => c.content.split(/\s+/).length);
    const avgdl = docLens.reduce((sum, len) => sum + len, 0) / (chunks.length || 1);
    const N = chunks.length;

    // Document Frequency (DF) map
    const dfMap: Record<string, number> = {};
    for (const term of terms) {
      dfMap[term] = chunks.filter(c => c.content.toLowerCase().includes(term)).length;
    }

    const results: SearchResult[] = [];

    for (let i = 0; i < chunks.length; i++) {
      const chunk = chunks[i];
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

      const lowerContent = chunk.content.toLowerCase();
      const docWords = lowerContent.split(/[\s,./:-]+/);
      const docLen = docLens[i];

      let bm25Score = 0;

      for (const term of terms) {
        const df = dfMap[term] || 0;
        if (df === 0) continue;

        // Term Frequency in current chunk
        const tf = docWords.filter((w: string) => w === term).length;

        if (tf === 0) continue;

        // Inverse Document Frequency (IDF)
        const idf = Math.log((N - df + 0.5) / (df + 0.5) + 1);

        // BM25 term score
        const termScore = idf * ((tf * (this.k1 + 1)) / (tf + this.k1 * (1 - this.b + this.b * (docLen / avgdl))));
        bm25Score += termScore;
      }

      // Security Exact Identifier Boosting (CWE, CVE, ruleId)
      const exactIdentifiers = query.match(/(CWE-\d+|CVE-\d+-\d+|SEC-[A-Z0-9-]+)/gi) || [];
      for (const identifier of exactIdentifiers) {
        if (lowerContent.includes(identifier.toLowerCase())) {
          bm25Score *= 3.0; // 3x multiplier for exact security identifier match
        }
      }

      if (bm25Score > 0) {
        const citationId = `SEC-CHUNK-${chunk.id ? chunk.id.slice(0, 6) : chunk.chunkIndex}`;
        results.push({
          docId: chunk.documentId,
          chunkId: chunk.id || `chunk-${chunk.chunkIndex}`,
          content: chunk.content,
          score: bm25Score,
          bm25Score,
          citationId,
          provenance: metadata
        });
      }
    }

    return results
      .sort((a, b) => (b.bm25Score || 0) - (a.bm25Score || 0))
      .slice(0, topK);
  }
}
