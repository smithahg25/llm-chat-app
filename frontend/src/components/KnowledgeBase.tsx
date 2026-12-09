import { useEffect, useState } from 'react';
import type { SecurityKnowledgeDoc } from '../types';
import { api } from '../api';
import { BookOpen, Upload, Trash2, Layers, X } from 'lucide-react';

import { toast } from 'sonner';

export default function KnowledgeBase() {
  const [docs, setDocs] = useState<SecurityKnowledgeDoc[]>([]);
  const [loading, setLoading] = useState(true);
  const [showUploadModal, setShowUploadModal] = useState(false);
  const [selectedDoc, setSelectedDoc] = useState<SecurityKnowledgeDoc | null>(null);

  // Form State
  const [title, setTitle] = useState('');
  const [source, setSource] = useState('OWASP');
  const [category, setCategory] = useState('Secure Coding');
  const [cwe, setCwe] = useState('');
  const [cve, setCve] = useState('');
  const [content, setContent] = useState('');

  const loadDocs = async () => {
    setLoading(true);
    try {
      const data = await api.getKnowledgeDocs();
      setDocs(data);
    } catch (err) {
      console.error('Failed to load knowledge docs', err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadDocs();
  }, []);

  const handleUpload = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await api.createKnowledgeDoc({
        title, source, category, cwe, cve, content
      });
      toast.success('Document added to Security Knowledge Base');
      setShowUploadModal(false);
      setTitle(''); setContent('');
      loadDocs();
    } catch (err: any) {
      toast.error('Failed to upload document');
    }
  };

  const handleDelete = async (id: string, e: React.MouseEvent) => {
    e.stopPropagation();
    if (!confirm('Delete this security knowledge document?')) return;
    try {
      await api.deleteKnowledgeDoc(id);
      toast.success('Document deleted');
      loadDocs();
    } catch (err) {
      toast.error('Failed to delete document');
    }
  };

  return (
    <div className="p-6 overflow-y-auto h-full space-y-6 bg-gray-950 text-gray-100">
      <div className="flex flex-col md:flex-row justify-between items-start md:items-center gap-4 border-b border-gray-800 pb-4">
        <div>
          <h1 className="text-2xl font-bold flex items-center gap-2">
            <BookOpen className="text-purple-400" size={28} />
            Security Knowledge Base
          </h1>
          <p className="text-sm text-gray-400">OWASP guidelines, CWE registries, internal security policies, and remediation standards for RAG retrieval.</p>
        </div>
        <button
          onClick={() => setShowUploadModal(true)}
          className="bg-purple-600 hover:bg-purple-700 text-white px-3.5 py-2 rounded-lg text-xs flex items-center gap-1.5 font-medium transition-colors"
        >
          <Upload size={14} /> Add Document
        </button>
      </div>

      {/* Document Grid */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
        {loading ? (
          <div className="col-span-full p-8 text-center text-gray-400">Loading Knowledge Documents...</div>
        ) : docs.length === 0 ? (
          <div className="col-span-full p-12 text-center text-gray-400 border border-dashed border-gray-800 rounded-xl">
            No security documents found in Knowledge Base. Add OWASP or internal guidelines.
          </div>
        ) : (
          docs.map(doc => (
            <div
              key={doc.id}
              onClick={() => setSelectedDoc(doc)}
              className="bg-gray-900 border border-gray-800 hover:border-purple-500/50 p-4 rounded-xl space-y-3 cursor-pointer transition-all hover:shadow-lg group"
            >
              <div className="flex justify-between items-start">
                <span className="bg-purple-500/10 text-purple-400 border border-purple-500/20 text-[10px] font-mono px-2 py-0.5 rounded">
                  {doc.source}
                </span>
                <button
                  onClick={(e) => handleDelete(doc.id, e)}
                  className="text-gray-500 hover:text-red-400 opacity-0 group-hover:opacity-100 transition-opacity p-1"
                >
                  <Trash2 size={14} />
                </button>
              </div>

              <div>
                <h3 className="font-semibold text-gray-200 text-sm group-hover:text-purple-300 transition-colors line-clamp-1">{doc.title}</h3>
                <div className="text-xs text-gray-400 mt-1 flex items-center gap-2">
                  <span>Category: {doc.category}</span>
                  {doc.cwe && <span className="font-mono text-purple-400">({doc.cwe})</span>}
                </div>
              </div>

              <div className="pt-2 border-t border-gray-800/80 flex justify-between items-center text-[11px] text-gray-500 font-mono">
                <span className="flex items-center gap-1"><Layers size={12} /> {doc.chunks?.length || 0} Chunks</span>
                <span>{new Date(doc.uploadedAt).toLocaleDateString()}</span>
              </div>
            </div>
          ))
        )}
      </div>

      {/* Selected Doc Chunks Inspection Modal */}
      {selectedDoc && (
        <div className="fixed inset-0 bg-black/80 backdrop-blur-sm z-50 flex items-center justify-center p-4">
          <div className="bg-gray-900 border border-gray-800 rounded-xl w-full max-w-3xl max-h-[85vh] flex flex-col p-6 space-y-4 shadow-2xl">
            <div className="flex justify-between items-center border-b border-gray-800 pb-3">
              <div>
                <span className="text-xs font-mono text-purple-400">{selectedDoc.source} / {selectedDoc.category}</span>
                <h3 className="text-lg font-bold text-white">{selectedDoc.title}</h3>
              </div>
              <button onClick={() => setSelectedDoc(null)} className="text-gray-400 hover:text-white">
                <X size={20} />
              </button>
            </div>

            <div className="overflow-y-auto flex-1 space-y-3">
              <h4 className="text-xs font-semibold text-gray-400 uppercase tracking-wider">Indexed Chunks ({selectedDoc.chunks?.length || 0})</h4>
              {selectedDoc.chunks?.map(chunk => (
                <div key={chunk.id} className="bg-gray-950 p-3 rounded-lg border border-gray-800 text-xs font-mono text-gray-300 space-y-1">
                  <div className="text-purple-400 text-[10px]">Chunk Index #{chunk.chunkIndex}</div>
                  <div className="whitespace-pre-wrap leading-relaxed">{chunk.content}</div>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* Upload Document Modal */}
      {showUploadModal && (
        <div className="fixed inset-0 bg-black/80 backdrop-blur-sm z-50 flex items-center justify-center p-4">
          <form onSubmit={handleUpload} className="bg-gray-900 border border-gray-800 rounded-xl w-full max-w-lg p-6 space-y-4 shadow-2xl">
            <div className="flex justify-between items-center border-b border-gray-800 pb-3">
              <h3 className="text-lg font-bold text-white">Add Security Knowledge Document</h3>
              <button type="button" onClick={() => setShowUploadModal(false)} className="text-gray-400 hover:text-white">
                <X size={18} />
              </button>
            </div>

            <div>
              <label className="text-xs text-gray-400 block mb-1">Document Title *</label>
              <input
                type="text" required
                value={title} onChange={e => setTitle(e.target.value)}
                placeholder="e.g. OWASP API Security Guidelines 2023"
                className="w-full bg-gray-950 border border-gray-800 text-xs text-white p-2 rounded focus:outline-none focus:border-purple-500"
              />
            </div>

            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="text-xs text-gray-400 block mb-1">Source</label>
                <select
                  value={source} onChange={e => setSource(e.target.value)}
                  className="w-full bg-gray-950 border border-gray-800 text-xs text-white p-2 rounded focus:outline-none"
                >
                  <option value="OWASP">OWASP</option>
                  <option value="CWE">CWE Registry</option>
                  <option value="CVE">CVE Registry</option>
                  <option value="INTERNAL_POLICY">Internal Security Policy</option>
                  <option value="MANUAL">Remediation Guide</option>
                </select>
              </div>
              <div>
                <label className="text-xs text-gray-400 block mb-1">Category</label>
                <input
                  type="text" value={category} onChange={e => setCategory(e.target.value)}
                  className="w-full bg-gray-950 border border-gray-800 text-xs text-white p-2 rounded focus:outline-none"
                />
              </div>
            </div>

            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="text-xs text-gray-400 block mb-1">CWE ID</label>
                <input
                  type="text" value={cwe} onChange={e => setCwe(e.target.value)} placeholder="e.g. CWE-89"
                  className="w-full bg-gray-950 border border-gray-800 text-xs text-white p-2 rounded focus:outline-none"
                />
              </div>
              <div>
                <label className="text-xs text-gray-400 block mb-1">CVE ID</label>
                <input
                  type="text" value={cve} onChange={e => setCve(e.target.value)} placeholder="e.g. CVE-2024-1234"
                  className="w-full bg-gray-950 border border-gray-800 text-xs text-white p-2 rounded focus:outline-none"
                />
              </div>
            </div>


            <div>
              <label className="text-xs text-gray-400 block mb-1">Document Content *</label>
              <textarea
                required rows={6}
                value={content} onChange={e => setContent(e.target.value)}
                placeholder="Paste Markdown, TXT, or guidance document content..."
                className="w-full bg-gray-950 border border-gray-800 text-xs text-white p-2.5 rounded font-mono focus:outline-none focus:border-purple-500"
              />
            </div>

            <div className="flex justify-end gap-2 border-t border-gray-800 pt-3">
              <button
                type="button" onClick={() => setShowUploadModal(false)}
                className="px-3 py-1.5 bg-gray-800 hover:bg-gray-700 text-gray-300 rounded text-xs"
              >
                Cancel
              </button>
              <button
                type="submit"
                className="px-4 py-1.5 bg-purple-600 hover:bg-purple-700 text-white rounded text-xs font-medium"
              >
                Index & Save Document
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
}
