import { SearchResult, BenchmarkMetrics, SearchFilter } from './types';
import { VectorSearchRetriever } from './vector_search';
import { BM25SearchRetriever } from './bm25_search';
import { HybridSearchRetriever } from './hybrid_search';
import { CrossEncoderReranker } from './reranker';

export interface TestCase {
  id: string;
  query: string;
  expectedCwe?: string;
  expectedSourceKeywords: string[];
  filter?: SearchFilter;
}

export const EVALUATION_DATASET: TestCase[] = [
  {
    id: 'EVAL-01',
    query: 'SQL Injection vulnerabilities in user authentication handler CWE-89',
    expectedCwe: 'CWE-89',
    expectedSourceKeywords: ['SQL', 'Injection', 'CWE-89', 'OWASP']
  },
  {
    id: 'EVAL-02',
    query: 'Broken Object Level Authorization BOLA API1:2023 CWE-639',
    expectedCwe: 'CWE-639',
    expectedSourceKeywords: ['Authorization', 'BOLA', 'API1:2023', 'CWE-639']
  },
  {
    id: 'EVAL-03',
    query: 'CVE-2024-37890 Express dependency prototype pollution upgrade',
    expectedSourceKeywords: ['Express', 'CVE-2024-37890', 'prototype', 'pollution']
  },
  {
    id: 'EVAL-04',
    query: 'Hardcoded JWT secret token verification fallback CWE-798',
    expectedSourceKeywords: ['JWT', 'secret', 'hardcoded', 'CWE-798']
  }
];

export class RAGEvaluationEngine {
  static evaluateResults(
    expectedKeywords: string[],
    expectedCwe: string | undefined,
    retrieved: SearchResult[]
  ): { hits: number; reciprocalRank: number } {
    let hits = 0;
    let firstHitRank = 0;

    retrieved.forEach((item, idx) => {
      const text = (item.content + ' ' + (item.provenance.cwe || '') + ' ' + (item.provenance.documentTitle || '')).toLowerCase();
      const matchesCwe = expectedCwe && item.provenance.cwe?.toLowerCase().includes(expectedCwe.toLowerCase());
      const matchesKeyword = expectedKeywords.some(kw => text.includes(kw.toLowerCase()));

      if (matchesCwe || matchesKeyword) {
        hits++;
        if (firstHitRank === 0) firstHitRank = idx + 1;
      }
    });

    const reciprocalRank = firstHitRank > 0 ? 1 / firstHitRank : 0;
    return { hits, reciprocalRank };
  }

  static async runBenchmark(chunks: any[], k: number = 5): Promise<BenchmarkMetrics[]> {
    if (chunks.length === 0) {
      return [
        { strategy: 'Vector Only', recallAtK: 0, precisionAtK: 0, mrr: 0, sampleCount: 0 },
        { strategy: 'BM25 Only', recallAtK: 0, precisionAtK: 0, mrr: 0, sampleCount: 0 },
        { strategy: 'Hybrid (RRF)', recallAtK: 0, precisionAtK: 0, mrr: 0, sampleCount: 0 },
        { strategy: 'Hybrid + Reranker', recallAtK: 0, precisionAtK: 0, mrr: 0, sampleCount: 0 }
      ];
    }

    const vectorRetriever = new VectorSearchRetriever();
    const bm25Retriever = new BM25SearchRetriever();
    const hybridRetriever = new HybridSearchRetriever();
    const reranker = new CrossEncoderReranker();

    const strategies = ['Vector Only', 'BM25 Only', 'Hybrid (RRF)', 'Hybrid + Reranker'];
    const metricsMap: Record<string, { recallSum: number; precSum: number; mrrSum: number }> = {};

    strategies.forEach(s => {
      metricsMap[s] = { recallSum: 0, precSum: 0, mrrSum: 0 };
    });

    for (const tc of EVALUATION_DATASET) {
      // 1. Vector
      const vecResults = await vectorRetriever.search(tc.query, chunks, k, tc.filter);
      const vecEval = this.evaluateResults(tc.expectedSourceKeywords, tc.expectedCwe, vecResults);
      const vMap = metricsMap['Vector Only']!;
      vMap.recallSum += vecEval.hits > 0 ? 1 : 0;
      vMap.precSum += vecResults.length ? vecEval.hits / vecResults.length : 0;
      vMap.mrrSum += vecEval.reciprocalRank;

      // 2. BM25
      const bm25Results = bm25Retriever.search(tc.query, chunks, k, tc.filter);
      const bm25Eval = this.evaluateResults(tc.expectedSourceKeywords, tc.expectedCwe, bm25Results);
      const bMap = metricsMap['BM25 Only']!;
      bMap.recallSum += bm25Eval.hits > 0 ? 1 : 0;
      bMap.precSum += bm25Results.length ? bm25Eval.hits / bm25Results.length : 0;
      bMap.mrrSum += bm25Eval.reciprocalRank;

      // 3. Hybrid RRF
      const hybridResults = await hybridRetriever.search(tc.query, chunks, k * 2, tc.filter);
      const hybridTopK = hybridResults.slice(0, k);
      const hybridEval = this.evaluateResults(tc.expectedSourceKeywords, tc.expectedCwe, hybridTopK);
      const hMap = metricsMap['Hybrid (RRF)']!;
      hMap.recallSum += hybridEval.hits > 0 ? 1 : 0;
      hMap.precSum += hybridTopK.length ? hybridEval.hits / hybridTopK.length : 0;
      hMap.mrrSum += hybridEval.reciprocalRank;

      // 4. Hybrid + Reranker
      const rerankedResults = await reranker.rerank(tc.query, hybridResults, k);
      const rerankEval = this.evaluateResults(tc.expectedSourceKeywords, tc.expectedCwe, rerankedResults);
      const rMap = metricsMap['Hybrid + Reranker']!;
      rMap.recallSum += rerankEval.hits > 0 ? 1 : 0;
      rMap.precSum += rerankedResults.length ? rerankEval.hits / rerankedResults.length : 0;
      rMap.mrrSum += rerankEval.reciprocalRank;
    }

    const n = EVALUATION_DATASET.length;
    return strategies.map(s => {
      const item = metricsMap[s]!;
      return {
        strategy: s,
        recallAtK: Number((item.recallSum / n).toFixed(4)),
        precisionAtK: Number((item.precSum / n).toFixed(4)),
        mrr: Number((item.mrrSum / n).toFixed(4)),
        sampleCount: n
      };
    });

  }
}
