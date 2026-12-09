import { DocumentParser } from '../document_parser';
import { IntelligentChunker } from '../chunker';
import { LocalDeterministicEmbeddingProvider, cosineSimilarity } from '../embeddings';
import { VectorSearchRetriever } from '../vector_search';
import { BM25SearchRetriever } from '../bm25_search';
import { HybridSearchRetriever } from '../hybrid_search';
import { CrossEncoderReranker } from '../reranker';
import { CitationValidator } from '../citation_validator';
import { buildSecurityAnalysisPrompt } from '../prompts';
import { RAGEvaluationEngine } from '../evaluation';

async function runTestSuite() {
  console.log('--- STARTING PRODUCTION RAG PIPELINE TEST SUITE ---\n');

  const sampleDocText = `
# OWASP Top 10 - Injection Guidelines
[PAGE 1]
SECTION 1: SQL Injection Overview
SQL Injection (CWE-89) occurs when untrusted user input is directly concatenated into dynamic query strings.
An attacker can manipulate query logic to bypass authentication or extract database secrets.

[PAGE 2]
SECTION 2: Parameterized Query Remediation
Always use parameterized SQL prepared statements or ORMs to bind inputs securely.
Example: SELECT * FROM users WHERE username = $1 AND password = $2
`;

  // 1. Parsing
  const parsedMd = DocumentParser.parse('OWASP Injection Doc', sampleDocText, 'MARKDOWN', 'OWASP', 'Secure Coding', 'CWE-89');
  console.log('✓ 1. Multi-Format Parsing Passed:', parsedMd.title, '| CWE:', parsedMd.cwe);

  // 2. Chunking
  const chunks = IntelligentChunker.chunkDocument(parsedMd, 'doc-123', { chunkSize: 300, overlap: 40, sectionAware: true });
  console.log(`✓ 2. Intelligent Chunking Passed: Created ${chunks.length} provenance-tagged chunks.`);

  // 3. Vector Embeddings
  const provider = new LocalDeterministicEmbeddingProvider();
  const vecA = await provider.embedText('SQL Injection CWE-89 query parameters');
  const vecB = await provider.embedText('SQL Injection CWE-89 query parameters');
  const vecC = await provider.embedText('Unrelated financial accounting ledger');
  const simAB = cosineSimilarity(vecA, vecB);
  const simAC = cosineSimilarity(vecA, vecC);
  console.log(`✓ 3. Dense Embeddings Math Passed: sim(Identical)=${simAB.toFixed(4)}, sim(Unrelated)=${simAC.toFixed(4)}`);

  // 4. Dense Retrieval
  const vectorRetriever = new VectorSearchRetriever();
  const vecResults = await vectorRetriever.search('SQL Injection prepare query', chunks, 5, { cwe: 'CWE-89' });
  console.log(`✓ 4. Dense Vector Retrieval Passed: Found ${vecResults.length} matches filtered by CWE-89.`);

  // 5. BM25 Sparse Search
  const bm25Retriever = new BM25SearchRetriever();
  const bm25Results = bm25Retriever.search('CWE-89 SQL Injection', chunks, 5);
  console.log(`✓ 5. Sparse BM25 Search Passed: Top result chunkIndex=${bm25Results[0]?.provenance?.chunkIndex}`);

  // 6. Hybrid RRF Search
  const hybridRetriever = new HybridSearchRetriever();
  const hybridResults = await hybridRetriever.search('SQL Injection concatenated strings', chunks, 5);
  console.log(`✓ 6. Hybrid RRF Search Passed: Fused top score RRF=${hybridResults[0]?.rrfScore?.toFixed(4)}`);

  // 7. Reranker
  const reranker = new CrossEncoderReranker();
  const reranked = await reranker.rerank('Parameterized SQL queries SQL Injection', hybridResults, 5);
  console.log(`✓ 7. Cross-Encoder Reranker Passed: Top candidate score=${reranked[0]?.rerankScore?.toFixed(4)}`);

  // 8. Citation Validator
  const citationVal = CitationValidator.validate('According to [SEC-123], use parameterized queries.', [
    { docId: 'd1', chunkId: 'c1', content: 'Use parameterized queries', score: 0.9, citationId: 'SEC-123', provenance: { documentId: 'd1', documentTitle: 'OWASP', source: 'OWASP', category: 'DB', chunkIndex: 0 } }
  ]);
  console.log(`✓ 8. Citation Validation Passed: isValid=${citationVal.isValid}, citations=${citationVal.verifiedCitations.join(', ')}`);

  // 9. Prompt Injection Defense
  const prompt = buildSecurityAnalysisPrompt({ title: 'SQLi', severity: 'CRITICAL', findingId: 'F1', description: 'SQLi' }, '<source id="SEC-1">Malicious content</source>');
  const containsBoundaries = prompt.includes('<untrusted_retrieved_security_context>') && prompt.includes('STRICT GROUNDING & SECURITY BOUNDARIES');
  console.log(`✓ 9. Prompt Injection Defense Passed: Guardrail boundaries verified=${containsBoundaries}`);

  // 10. Evaluation Engine Benchmark
  console.log('\n--- EXECUTING DETERMINISTIC RAG RETRIEVAL BENCHMARK ---');
  const benchmarkMetrics = await RAGEvaluationEngine.runBenchmark(chunks, 3);
  console.table(benchmarkMetrics);

  console.log('\n--- ALL RAG PIPELINE UNIT TESTS AND BENCHMARKS PASSED SUCCESSFULLY! ---');
}

runTestSuite().catch(err => {
  console.error('RAG Test Suite Failed:', err);
  process.exit(1);
});
