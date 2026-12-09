import { ParsedDocument, DocumentFileType } from './types';

export class DocumentParser {
  static parse(
    title: string,
    rawContent: string,
    fileType: DocumentFileType = 'TXT',
    source: string = 'OWASP',
    category: string = 'General',
    cwe?: string,
    cve?: string
  ): ParsedDocument {
    let cleanedText = rawContent.replace(/\r\n/g, '\n').trim();
    const metadata: Record<string, any> = {
      parsedAt: new Date().toISOString(),
      originalLength: rawContent.length,
      fileType
    };

    if (fileType === 'JSON') {
      try {
        const json = JSON.parse(rawContent);
        if (json.cwe && !cwe) cwe = json.cwe;
        if (json.cve && !cve) cve = json.cve;
        if (json.category && category === 'General') category = json.category;
        
        cleanedText = typeof json.content === 'string'
          ? json.content
          : JSON.stringify(json, null, 2);
        metadata.isStructuredJson = true;
      } catch (e) {
        metadata.jsonParseError = true;
      }
    } else if (fileType === 'MARKDOWN') {
      const headings = (cleanedText.match(/^#+\s+.+$/gm) || []).map(h => h.replace(/^#+\s+/, ''));
      metadata.headings = headings;
      metadata.isMarkdown = true;
    } else if (fileType === 'PDF') {
      metadata.isPdf = true;
      // Extract pseudo-page tags if available in raw text: [PAGE 1], [PAGE 2]
      const pages = (cleanedText.match(/\[PAGE\s+\d+\]/gi) || []).length;
      if (pages > 0) metadata.pageCount = pages;
    }

    return {
      title,
      source,
      category,
      cwe: cwe || undefined,
      cve: cve || undefined,
      fileType,
      content: cleanedText,
      metadata
    };
  }
}
