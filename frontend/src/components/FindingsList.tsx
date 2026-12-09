import { useEffect, useState } from 'react';
import type { EnrichedFinding, PaginatedResponse } from '../types';
import { api } from '../api';
import FindingDetailModal from './FindingDetailModal';
import {
  Search,
  Plus,
  Filter,
  RefreshCw,
  ShieldAlert,
  ChevronLeft,
  ChevronRight,
  X,
  ArrowUpDown,
} from 'lucide-react';
import { toast } from 'sonner';

export default function FindingsList({ initialSelectedId }: { initialSelectedId?: string | null }) {
  const [data, setData] = useState<PaginatedResponse<EnrichedFinding> | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  // Filters & Sorting
  const [search, setSearch] = useState('');
  const [severity, setSeverity] = useState('');
  const [priority, setPriority] = useState('');
  const [status, setStatus] = useState('');
  const [sortBy, setSortBy] = useState<'riskScore' | 'severity' | 'createdAt'>('riskScore');
  const [sortOrder, setSortOrder] = useState<'desc' | 'asc'>('desc');
  const [page, setPage] = useState(1);

  // Modals
  const [selectedFinding, setSelectedFinding] = useState<EnrichedFinding | null>(null);
  const [showCreateModal, setShowCreateModal] = useState(false);

  // New Finding Form
  const [newTitle, setNewTitle] = useState('');
  const [newSev, setNewSev] = useState('HIGH');
  const [newSource, setNewSource] = useState('SAST');
  const [newCwe, setNewCwe] = useState('CWE-89');
  const [newFile, setNewFile] = useState('src/index.ts');
  const [newSnippet, setNewSnippet] = useState('');

  const loadFindings = async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.getDashboardFindings({
        q: search || undefined,
        severity: severity || undefined,
        priority: priority || undefined,
        status: status || undefined,
        sortBy,
        sortOrder,
        page,
        pageSize: 15,
      });
      setData(res);

      if (initialSelectedId && !selectedFinding) {
        const found = res.data.find(
          (f) => f.id === initialSelectedId || f.findingId === initialSelectedId
        );
        if (found) setSelectedFinding(found);
      }
    } catch (err: any) {
      setError(err?.response?.data?.error || 'Failed to load findings.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadFindings();
  }, [search, severity, priority, status, sortBy, sortOrder, page]);

  const handleCreateFinding = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await api.createFinding({
        title: newTitle,
        description: newTitle,
        severity: newSev as any,
        source: newSource as any,
        cwe: newCwe,
        file: newFile,
        codeSnippet: newSnippet,
      });
      toast.success('Security finding created');
      setShowCreateModal(false);
      setNewTitle('');
      setNewSnippet('');
      loadFindings();
    } catch (err: any) {
      toast.error(err.message || 'Failed to create finding');
    }
  };

  return (
    <div className="p-6 overflow-y-auto h-full space-y-6 bg-gray-950 text-gray-100">
      {/* Top Header */}
      <div className="flex flex-col md:flex-row justify-between items-start md:items-center gap-4 border-b border-gray-800 pb-4">
        <div>
          <h1 className="text-2xl font-bold flex items-center gap-2">
            <ShieldAlert className="text-red-400" size={28} />
            Security Findings Inventory
          </h1>
          <p className="text-sm text-gray-400">
            Searchable findings with official CVSS/EPSS metrics, deterministic risk scores, and AI remediation status.
          </p>
        </div>
        <div className="flex gap-2">
          <button
            onClick={loadFindings}
            className="bg-gray-800 hover:bg-gray-700 text-gray-300 p-2 rounded-lg text-xs flex items-center gap-1.5 font-medium transition-colors"
          >
            <RefreshCw size={14} /> Refresh
          </button>
          <button
            onClick={() => setShowCreateModal(true)}
            className="bg-blue-600 hover:bg-blue-700 text-white px-3 py-2 rounded-lg text-xs flex items-center gap-1.5 font-medium transition-colors"
          >
            <Plus size={14} /> Create Finding
          </button>
        </div>
      </div>

      {/* Filter & Sort Controls */}
      <div className="bg-gray-900 border border-gray-800 p-4 rounded-xl flex flex-wrap gap-3 items-center">
        <div className="relative flex-1 min-w-[220px]">
          <Search className="absolute left-3 top-2.5 text-gray-500" size={16} />
          <input
            type="text"
            placeholder="Search by Title, CVE, CWE, or File..."
            value={search}
            onChange={(e) => {
              setSearch(e.target.value);
              setPage(1);
            }}
            className="w-full bg-gray-950 border border-gray-800 text-xs text-gray-200 rounded-lg pl-9 pr-3 py-2 focus:outline-none focus:border-blue-500"
          />
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <Filter size={14} className="text-gray-400" />
          <select
            value={severity}
            onChange={(e) => {
              setSeverity(e.target.value);
              setPage(1);
            }}
            className="bg-gray-950 text-xs border border-gray-800 text-gray-300 px-3 py-2 rounded-lg focus:outline-none"
          >
            <option value="">All Severities</option>
            <option value="CRITICAL">Critical</option>
            <option value="HIGH">High</option>
            <option value="MEDIUM">Medium</option>
            <option value="LOW">Low</option>
            <option value="INFO">Info</option>
          </select>

          <select
            value={priority}
            onChange={(e) => {
              setPriority(e.target.value);
              setPage(1);
            }}
            className="bg-gray-950 text-xs border border-gray-800 text-gray-300 px-3 py-2 rounded-lg focus:outline-none"
          >
            <option value="">All Priorities</option>
            <option value="CRITICAL">Critical Priority</option>
            <option value="HIGH">High Priority</option>
            <option value="MEDIUM">Medium Priority</option>
            <option value="LOW">Low Priority</option>
            <option value="UNKNOWN">Unknown / Unassessed</option>
          </select>

          <select
            value={status}
            onChange={(e) => {
              setStatus(e.target.value);
              setPage(1);
            }}
            className="bg-gray-950 text-xs border border-gray-800 text-gray-300 px-3 py-2 rounded-lg focus:outline-none"
          >
            <option value="">All Statuses</option>
            <option value="OPEN">Open</option>
            <option value="TRIAGED">Triaged</option>
            <option value="RESOLVED">Resolved</option>
            <option value="FALSE_POSITIVE">False Positive</option>
          </select>

          <button
            onClick={() => {
              setSortBy('riskScore');
              setSortOrder((o) => (o === 'desc' ? 'asc' : 'desc'));
            }}
            className="bg-gray-950 border border-gray-800 hover:border-gray-700 text-gray-300 px-3 py-2 rounded-lg text-xs flex items-center gap-1.5"
            title="Sort by Internal Risk Score"
          >
            <ArrowUpDown size={13} />
            Risk Score ({sortOrder.toUpperCase()})
          </button>
        </div>
      </div>

      {/* Findings Table */}
      <div className="bg-gray-900 border border-gray-800 rounded-xl overflow-hidden shadow-lg">
        {loading ? (
          <div className="p-8 text-center text-gray-400 text-sm">Loading security findings...</div>
        ) : error ? (
          <div className="p-8 text-center text-red-400 text-sm">{error}</div>
        ) : !data || data.data.length === 0 ? (
          <div className="p-12 text-center text-gray-400 text-sm">
            No security findings found matching criteria.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-gray-950/80 text-gray-400 uppercase tracking-wider border-b border-gray-800">
                <tr>
                  <th className="p-3">Finding Title</th>
                  <th className="p-3">CVE / CWE</th>
                  <th className="p-3">Affected File</th>
                  <th className="p-3">Severity</th>
                  <th className="p-3">CVSS</th>
                  <th className="p-3">EPSS</th>
                  <th className="p-3">Internal Risk</th>
                  <th className="p-3">Priority</th>
                  <th className="p-3">Completeness</th>
                  <th className="p-3">Remediation</th>
                  <th className="p-3">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-gray-800">
                {data.data.map((finding) => (
                  <tr
                    key={finding.id}
                    onClick={() => setSelectedFinding(finding)}
                    className="hover:bg-gray-800/60 cursor-pointer transition-colors"
                  >
                    <td className="p-3">
                      <div className="font-mono text-[11px] text-blue-400">{finding.findingId}</div>
                      <div className="font-semibold text-gray-200 truncate max-w-[220px]">
                        {finding.title}
                      </div>
                    </td>
                    <td className="p-3 font-mono text-gray-300">
                      <div>{finding.cve && finding.cve !== 'N/A' ? finding.cve : 'Unavailable'}</div>
                      <div className="text-[11px] text-gray-500">{finding.cwe || 'Unavailable'}</div>
                    </td>
                    <td className="p-3 font-mono text-gray-400 truncate max-w-[160px]">
                      {finding.file ? `${finding.file}${finding.line ? `:${finding.line}` : ''}` : 'Unavailable'}
                    </td>
                    <td className="p-3">
                      <span
                        className={`px-2 py-0.5 rounded text-[11px] font-semibold ${
                          finding.severity === 'CRITICAL'
                            ? 'bg-red-500/20 text-red-400 border border-red-500/30'
                            : finding.severity === 'HIGH'
                              ? 'bg-orange-500/20 text-orange-400 border border-orange-500/30'
                              : finding.severity === 'MEDIUM'
                                ? 'bg-yellow-500/20 text-yellow-400 border border-yellow-500/30'
                                : 'bg-blue-500/20 text-blue-400 border border-blue-500/30'
                        }`}
                      >
                        {finding.severity}
                      </span>
                    </td>
                    <td className="p-3 font-mono text-gray-200">
                      {finding.cvssScore !== null ? finding.cvssScore : <span className="text-gray-500">Unavailable</span>}
                    </td>
                    <td className="p-3 font-mono text-gray-200">
                      {finding.epssProbability !== null ? (
                        finding.epssProbability.toFixed(4)
                      ) : (
                        <span className="text-gray-500">Unavailable</span>
                      )}
                    </td>
                    <td className="p-3 font-mono text-gray-200">
                      {finding.internalRiskScore !== null ? (
                        `${finding.internalRiskScore}/100`
                      ) : (
                        <span className="text-gray-500">Unavailable</span>
                      )}
                    </td>
                    <td className="p-3 font-mono">{finding.priority}</td>
                    <td className="p-3 font-mono text-[11px] text-gray-400">
                      {finding.completenessStatus}
                    </td>
                    <td className="p-3 font-mono text-[11px]">
                      <span
                        className={`px-2 py-0.5 rounded ${
                          finding.remediationStatus === 'AVAILABLE'
                            ? 'bg-emerald-500/20 text-emerald-400'
                            : finding.remediationStatus === 'MANUAL_REVIEW'
                              ? 'bg-amber-500/20 text-amber-300'
                              : 'bg-gray-800 text-gray-400'
                        }`}
                      >
                        {finding.remediationStatus}
                      </span>
                    </td>
                    <td className="p-3">
                      <button
                        onClick={(e) => {
                          e.stopPropagation();
                          setSelectedFinding(finding);
                        }}
                        className="bg-gray-800 hover:bg-gray-700 text-gray-200 px-2.5 py-1 rounded text-xs transition-colors"
                      >
                        Details
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {/* Pagination Footer */}
        {data && data.totalPages > 1 && (
          <div className="p-3 bg-gray-950 border-t border-gray-800 flex justify-between items-center text-xs text-gray-400">
            <div>
              Showing Page {data.page} of {data.totalPages} ({data.total} Total Findings)
            </div>
            <div className="flex gap-2">
              <button
                disabled={page <= 1}
                onClick={() => setPage((p) => p - 1)}
                className="bg-gray-800 disabled:opacity-40 hover:bg-gray-700 p-1.5 rounded"
              >
                <ChevronLeft size={16} />
              </button>
              <button
                disabled={page >= data.totalPages}
                onClick={() => setPage((p) => p + 1)}
                className="bg-gray-800 disabled:opacity-40 hover:bg-gray-700 p-1.5 rounded"
              >
                <ChevronRight size={16} />
              </button>
            </div>
          </div>
        )}
      </div>

      {/* Selected Finding Detail Modal */}
      {selectedFinding && (
        <FindingDetailModal
          finding={selectedFinding}
          onClose={() => setSelectedFinding(null)}
          onUpdated={loadFindings}
        />
      )}

      {/* Create Finding Modal */}
      {showCreateModal && (
        <div className="fixed inset-0 bg-black/80 backdrop-blur-sm z-50 flex items-center justify-center p-4">
          <form
            onSubmit={handleCreateFinding}
            className="bg-gray-900 border border-gray-800 rounded-xl w-full max-w-lg p-6 space-y-4 shadow-2xl"
          >
            <div className="flex justify-between items-center border-b border-gray-800 pb-3">
              <h3 className="text-lg font-bold text-white">Create Security Finding</h3>
              <button
                type="button"
                onClick={() => setShowCreateModal(false)}
                className="text-gray-400 hover:text-white"
              >
                <X size={18} />
              </button>
            </div>

            <div>
              <label className="text-xs text-gray-400 block mb-1">Title *</label>
              <input
                type="text"
                required
                value={newTitle}
                onChange={(e) => setNewTitle(e.target.value)}
                placeholder="e.g. Unauthenticated API endpoint"
                className="w-full bg-gray-950 border border-gray-800 text-xs text-white p-2 rounded focus:outline-none focus:border-blue-500"
              />
            </div>

            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="text-xs text-gray-400 block mb-1">Severity</label>
                <select
                  value={newSev}
                  onChange={(e) => setNewSev(e.target.value)}
                  className="w-full bg-gray-950 border border-gray-800 text-xs text-white p-2 rounded focus:outline-none"
                >
                  <option value="CRITICAL">Critical</option>
                  <option value="HIGH">High</option>
                  <option value="MEDIUM">Medium</option>
                  <option value="LOW">Low</option>
                </select>
              </div>
              <div>
                <label className="text-xs text-gray-400 block mb-1">Source</label>
                <select
                  value={newSource}
                  onChange={(e) => setNewSource(e.target.value)}
                  className="w-full bg-gray-950 border border-gray-800 text-xs text-white p-2 rounded focus:outline-none"
                >
                  <option value="SAST">SAST</option>
                  <option value="DEPENDENCY">Dependency</option>
                  <option value="API">API</option>
                  <option value="MANUAL">Manual</option>
                </select>
              </div>
            </div>

            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="text-xs text-gray-400 block mb-1">CWE ID</label>
                <input
                  type="text"
                  value={newCwe}
                  onChange={(e) => setNewCwe(e.target.value)}
                  className="w-full bg-gray-950 border border-gray-800 text-xs text-white p-2 rounded focus:outline-none"
                />
              </div>
              <div>
                <label className="text-xs text-gray-400 block mb-1">File Path</label>
                <input
                  type="text"
                  value={newFile}
                  onChange={(e) => setNewFile(e.target.value)}
                  className="w-full bg-gray-950 border border-gray-800 text-xs text-white p-2 rounded focus:outline-none"
                />
              </div>
            </div>

            <div>
              <label className="text-xs text-gray-400 block mb-1">Code Snippet</label>
              <textarea
                value={newSnippet}
                onChange={(e) => setNewSnippet(e.target.value)}
                rows={3}
                placeholder="// Code snippet..."
                className="w-full bg-gray-950 border border-gray-800 text-xs text-white p-2 rounded font-mono focus:outline-none"
              />
            </div>

            <div className="flex justify-end gap-2 border-t border-gray-800 pt-3">
              <button
                type="button"
                onClick={() => setShowCreateModal(false)}
                className="px-3 py-1.5 bg-gray-800 hover:bg-gray-700 text-gray-300 rounded text-xs"
              >
                Cancel
              </button>
              <button
                type="submit"
                className="px-4 py-1.5 bg-blue-600 hover:bg-blue-700 text-white rounded text-xs font-medium"
              >
                Save Finding
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
}
