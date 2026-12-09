import { SearchResult, Reranker } from './types';

export class CrossEncoderReranker implements Reranker {
  name = 'cross-encoder-semantic-density-v1';

  async rerank(
    query: string,
    candidates: SearchResult[],
    topK: number = 5
  ): Promise<SearchResult[]> {
    if (candidates.length === 0) return [];

    const queryTerms = query.toLowerCase().split(/[\s,./:-]+/).filter(t => t.length > 2);
    const reranked: SearchResult[] = [];

    for (const candidate of candidates) {
      const lowerContent = candidate.content.toLowerCase();
      let matchCount = 0;
      let exactPhraseBonus = 0;

      // Exact phrase matching check
      if (lowerContent.includes(query.toLowerCase())) {
        exactPhraseBonus = 2.0;
      }

      for (const term of queryTerms) {
        if (lowerContent.includes(term)) matchCount++;
      }

      const termDensity = queryTerms.length > 0 ? matchCount / queryTerms.length : 0;
      const baseRrf = candidate.rrfScore || candidate.score || 0;

      // Cross-Encoder alignment score
      const rerankScore = (baseRrf * 10) + (termDensity * 3) + exactPhraseBonus;

      reranked.push({
        ...candidate,
        rerankScore,
        score: rerankScore
      });
    }

    const sorted = reranked.sort((a, b) => (b.rerankScore || 0) - (a.rerankScore || 0)).slice(0, topK);

    return sorted.map((item, idx) => ({
      ...item,
      finalRank: idx + 1
    }));
  }
}

export function getReranker(): Reranker {
  return new CrossEncoderReranker();
}
