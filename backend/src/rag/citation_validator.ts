import { SearchResult } from './types';

export class CitationValidator {
  /**
   * Formats retrieved search results into structured, unalterable XML source blocks.
   */
  static formatSourceContext(results: SearchResult[]): string {
    if (results.length === 0) {
      return 'No relevant security knowledge documents retrieved.';
    }

    return results.map((r, i) => {
      const citId = r.citationId || `SEC-${i + 1}`;
      const prov = r.provenance;
      const cweInfo = prov.cwe ? ` (CWE: ${prov.cwe})` : '';
      const cveInfo = prov.cve ? ` (CVE: ${prov.cve})` : '';
      const pageInfo = prov.page ? ` [Page ${prov.page}]` : '';
      const secInfo = prov.section ? ` [Section: ${prov.section}]` : '';

      return `<source id="${citId}">
Document: ${prov.documentTitle || 'Security Knowledge Base'}${cweInfo}${cveInfo}
Source: ${prov.source || 'OWASP'} / Category: ${prov.category || 'General'}${secInfo}${pageInfo}
Content:
${r.content}
</source>`;
    }).join('\n\n');
  }

  /**
   * Validates citations in generated response against retrieved sources.
   * Returns cleaned response and array of verified cited sources.
   */
  static validate(response: string, validResults: SearchResult[]): {
    isValid: boolean;
    cleanedResponse: string;
    verifiedCitations: string[];
    invalidCitations: string[];
  } {
    const validCitationIds = new Set(validResults.map(r => r.citationId));

    // Match citation patterns e.g. [SEC-001], [SEC-CHUNK-abc], [Source 1]
    const matches = response.match(/\[(SEC-[A-Za-z0-9-]+|Source\s+\d+)\]/g) || [];
    const verifiedCitations: string[] = [];
    const invalidCitations: string[] = [];

    for (const match of matches) {
      const cleanId = match.slice(1, -1);
      if (validCitationIds.has(cleanId) || validResults.some(r => r.citationId.includes(cleanId))) {
        if (!verifiedCitations.includes(cleanId)) verifiedCitations.push(cleanId);
      } else {
        if (!invalidCitations.includes(cleanId)) invalidCitations.push(cleanId);
      }
    }

    let cleanedResponse = response;
    // Replace invalid/hallucinated citations with explicit warning tag
    for (const invalid of invalidCitations) {
      const regex = new RegExp(`\\[${invalid}\\]`, 'g');
      cleanedResponse = cleanedResponse.replace(regex, `[UNVERIFIED SOURCE: ${invalid}]`);
    }

    return {
      isValid: invalidCitations.length === 0,
      cleanedResponse,
      verifiedCitations,
      invalidCitations
    };
  }
}
