import { ParsedDocument, SecurityChunkData, ChunkerConfig, ChunkProvenance } from './types';

export const DEFAULT_CHUNKER_CONFIG: ChunkerConfig = {
  chunkSize: 500,
  overlap: 50,
  sectionAware: true,
  preserveHeadings: true
};

export class IntelligentChunker {
  static chunkDocument(
    doc: ParsedDocument,
    docId: string,
    config: Partial<ChunkerConfig> = {}
  ): SecurityChunkData[] {
    const activeConfig: ChunkerConfig = { ...DEFAULT_CHUNKER_CONFIG, ...config };
    const { chunkSize, overlap, sectionAware, preserveHeadings } = activeConfig;

    const rawContent = doc.content;
    const chunks: SecurityChunkData[] = [];

    // Split by sections if Markdown headers (# ## ###) are present and sectionAware is enabled
    let sections: { sectionName: string; page?: number | undefined; content: string }[] = [];

    if (sectionAware) {
      const lines = rawContent.split('\n');
      let currentSection = 'General Overview';
      let currentBuffer: string[] = [];
      let currentPage: number | undefined = undefined;

      for (const line of lines) {
        const pageMatch = line.match(/\[PAGE\s+(\d+)\]/i);
        if (pageMatch && pageMatch[1]) {
          currentPage = parseInt(pageMatch[1], 10);
        }

        const headingMatch = line.match(/^(?:#+\s+|SECTION\s+\d+:?\s*)(.+)$/i);
        if (headingMatch && headingMatch[1] && currentBuffer.length > 0) {
          sections.push({
            sectionName: currentSection,
            page: currentPage,
            content: currentBuffer.join('\n').trim()
          });
          currentSection = headingMatch[1].trim();
          currentBuffer = preserveHeadings ? [line] : [];
        } else {
          currentBuffer.push(line);
        }
      }

      if (currentBuffer.length > 0) {
        sections.push({
          sectionName: currentSection,
          page: currentPage,
          content: currentBuffer.join('\n').trim()
        });
      }
    }
 else {
      sections = [{ sectionName: 'Full Text', content: rawContent }];
    }

    let globalChunkIndex = 0;

    for (const sec of sections) {
      if (sec.content.length === 0) continue;

      // If section is smaller than target chunkSize, keep as single chunk
      if (sec.content.length <= chunkSize) {
        const provenance: ChunkProvenance = {
          documentId: docId,
          documentTitle: doc.title,
          source: doc.source,
          category: doc.category,
          cwe: doc.cwe,
          cve: doc.cve,
          version: doc.version,
          section: sec.sectionName,
          page: sec.page,
          chunkIndex: globalChunkIndex,
          originalMetadata: doc.metadata
        };

        chunks.push({
          documentId: docId,
          content: sec.content,
          chunkIndex: globalChunkIndex++,
          metadata: provenance
        });
        continue;
      }

      // Otherwise sliding window chunking with overlap
      let start = 0;
      while (start < sec.content.length) {
        let end = start + chunkSize;
        if (end < sec.content.length) {
          const lastSpace = sec.content.lastIndexOf(' ', end);
          if (lastSpace > start + chunkSize / 2) {
            end = lastSpace;
          }
        } else {
          end = sec.content.length;
        }

        const chunkText = sec.content.slice(start, end).trim();
        if (chunkText.length > 0) {
          const provenance: ChunkProvenance = {
            documentId: docId,
            documentTitle: doc.title,
            source: doc.source,
            category: doc.category,
            cwe: doc.cwe,
            cve: doc.cve,
            version: doc.version,
            section: sec.sectionName,
            page: sec.page,
            chunkIndex: globalChunkIndex,
            originalMetadata: doc.metadata
          };

          chunks.push({
            documentId: docId,
            content: chunkText,
            chunkIndex: globalChunkIndex++,
            metadata: provenance
          });
        }

        if (end >= sec.content.length) break;
        start = end - overlap;
      }
    }

    return chunks;
  }
}
