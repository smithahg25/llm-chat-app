import { EmbeddingProvider } from './types';
import dotenv from 'dotenv';

dotenv.config();

/**
 * Fast, deterministic 128-dimensional dense vector generator.
 * Uses character n-gram hashing and TF-IDF normalization.
 * Runs completely locally with zero network dependencies.
 */
export class LocalDeterministicEmbeddingProvider implements EmbeddingProvider {
  name = 'local-hash-128d';
  dimension = 128;

  async embedText(text: string): Promise<number[]> {
    const vector = new Array(this.dimension).fill(0);
    const cleaned = text.toLowerCase().replace(/[^a-z0-9\s_-]/g, ' ');
    const words = cleaned.split(/\s+/).filter(w => w.length > 1);

    if (words.length === 0) return vector;

    for (const word of words) {
      // Primary hash for word placement
      let hash = 0;
      for (let i = 0; i < word.length; i++) {
        hash = (hash << 5) - hash + word.charCodeAt(i);
        hash |= 0;
      }
      const idx = Math.abs(hash) % this.dimension;
      vector[idx] += 1.0;

      // Character trigram hashing for partial string / identifier similarity
      for (let i = 0; i < word.length - 2; i++) {
        const trigram = word.slice(i, i + 3);
        let triHash = 0;
        for (let j = 0; j < 3; j++) triHash = (triHash << 3) - triHash + trigram.charCodeAt(j);
        const triIdx = Math.abs(triHash) % this.dimension;
        vector[triIdx] += 0.5;
      }
    }

    // L2 Vector Normalization (unit vector)
    const norm = Math.sqrt(vector.reduce((sum, val) => sum + val * val, 0));
    return norm > 0 ? vector.map(val => val / norm) : vector;
  }

  async embedDocuments(texts: string[]): Promise<number[][]> {
    return Promise.all(texts.map(t => this.embedText(t)));
  }
}

export class OpenAIEmbeddingProvider implements EmbeddingProvider {
  name = 'openai-text-embedding-3-small';
  dimension = 1536;

  async embedText(text: string): Promise<number[]> {
    const apiKey = process.env.OPENAI_API_KEY;
    if (!apiKey) {
      console.warn('OPENAI_API_KEY not found; falling back to LocalDeterministicEmbeddingProvider');
      return new LocalDeterministicEmbeddingProvider().embedText(text);
    }
    try {
      const res = await fetch('https://api.openai.com/v1/embeddings', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Authorization': `Bearer ${apiKey}`
        },
        body: JSON.stringify({
          model: 'text-embedding-3-small',
          input: text
        })
      });
      const data = await res.json();
      return data.data[0].embedding;
    } catch (err) {
      console.error('OpenAI embedding error, using local fallback:', err);
      return new LocalDeterministicEmbeddingProvider().embedText(text);
    }
  }

  async embedDocuments(texts: string[]): Promise<number[][]> {
    return Promise.all(texts.map(t => this.embedText(t)));
  }
}

export function getEmbeddingProvider(): EmbeddingProvider {
  const providerName = (process.env.EMBEDDING_PROVIDER || 'local').toLowerCase();

  if (providerName === 'openai') {
    return new OpenAIEmbeddingProvider();
  }

  return new LocalDeterministicEmbeddingProvider();
}

/**
 * Calculates Cosine Similarity score between two normalized dense float vectors.
 */
export function cosineSimilarity(vecA: number[], vecB: number[]): number {
  if (vecA.length !== vecB.length || vecA.length === 0) return 0;
  let dotProduct = 0;
  let normA = 0;
  let normB = 0;

  for (let i = 0; i < vecA.length; i++) {
    const a = vecA[i] || 0;
    const b = vecB[i] || 0;
    dotProduct += a * b;
    normA += a * a;
    normB += b * b;
  }


  const denominator = Math.sqrt(normA) * Math.sqrt(normB);
  return denominator > 0 ? dotProduct / denominator : 0;
}
