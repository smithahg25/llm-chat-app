import { useEffect, useState } from 'react';
import { api } from '../api';
import type { DashboardAnalytics, DashboardSummary, EnrichedFinding } from '../types';
import {
  ShieldAlert,
  AlertTriangle,
  CheckCircle,
  ShieldCheck,
  Layers,
  Activity,
  Download,
  FileText,
  Clock,
  Wrench,
  TrendingUp,
} from 'lucide-react';
import {
  BarChart,
  Bar,
  XAxis,
  YAxis,
  Tooltip,
  ResponsiveContainer,
  Cell,
  LineChart,
  Line,
} from 'recharts';
import { toast } from 'sonner';

const SEVERITY_COLORS: Record<string, string> = {
  CRITICAL: '#ef4444',
  HIGH: '#f97316',
  MEDIUM: '#eab308',
  LOW: '#3b82f6',
  INFO: '#6b7280',
};

const PRIORITY_COLORS: Record<string, string> = {
  CRITICAL: '#ef4444',
  HIGH: '#f97316',
  MEDIUM: '#eab308',
  LOW: '#3b82f6',
  UNKNOWN: '#6b7280',
};

export default function Dashboard({
  onNavigateToFinding,
}: {
  onNavigateToFinding: (id: string) => void;
}) {
  const [summary, setSummary] = useState<DashboardSummary | null>(null);
  const [analytics, setAnalytics] = useState<DashboardAnalytics | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [exporting, setExporting] = useState<'pdf' | 'csv' | null>(null);

  const loadData = async () => {
    setLoading(true);
    setError(null);
    try {
      const [sum, ana] = await Promise.all([
        api.getDashboardSummary(),
        api.getDashboardAnalytics(),
      ]);
      setSummary(sum);
      setAnalytics(ana);
    } catch (err: any) {
      setError(err?.response?.data?.error || 'Failed to load security dashboard data.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadData();
  }, []);

  const handleExport = async (format: 'pdf' | 'csv') => {
    setExporting(format);
    try {
      const blob = await api.exportSecurityReport(format);
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = `nexusai-security-report.${format}`;
      document.body.appendChild(link);
      link.click();
      link.remove();
      URL.revokeObjectURL(url);
      toast.success(`Security report exported as ${format.toUpperCase()}`);
    } catch {
      toast.error(`Failed to export ${format.toUpperCase()} report`);
    } finally {
      setExporting(null);
    }
  };

  if (loading) {
    return (
      <div className="p-8 text-gray-400 text-sm flex items-center gap-2">
        <Activity size={16} className="animate-spin text-blue-400" />
        Loading Product Security Dashboard...
      </div>
    );
  }

  if (error || !summary || !analytics) {
    return (
      <div className="p-8 space-y-3">
        <div className="bg-red-950/40 border border-red-800/50 text-red-300 p-4 rounded-xl text-sm">
          {error || 'Dashboard data is unavailable.'}
        </div>
        <button
          onClick={loadData}
          className="bg-gray-800 hover:bg-gray-700 text-gray-200 px-3 py-1.5 rounded-lg text-xs"
        >
          Retry
        </button>
      </div>
    );
  }

  const severityData = Object.entries(analytics.bySeverity).map(([name, count]) => ({
    name,
    count,
    color: SEVERITY_COLORS[name] || '#6b7280',
  }));

  const priorityData = Object.entries(analytics.byPriority).map(([name, count]) => ({
    name,
    count,
    color: PRIORITY_COLORS[name] || '#6b7280',
  }));

  const cvssData = Object.entries(analytics.cvssDistribution).map(([bucket, count]) => ({
    name: bucket,
    count,
  }));

  const epssData = [
    { name: 'High (>=0.5)', count: analytics.epssOverview.high, color: '#ef4444' },
    { name: 'Med (0.1-0.5)', count: analytics.epssOverview.medium, color: '#f97316' },
    { name: 'Low (<0.1)', count: analytics.epssOverview.low, color: '#3b82f6' },
    { name: 'Unavailable', count: analytics.epssOverview.unavailable, color: '#6b7280' },
  ];

  return (
    <div className="p-6 overflow-y-auto h-full space-y-6 bg-gray-950 text-gray-100">
      {/* Header + Report Export */}
      <div className="flex flex-col md:flex-row justify-between items-start md:items-center gap-4 border-b border-gray-800 pb-4">
        <div>
          <h1 className="text-2xl font-bold flex items-center gap-2">
            <ShieldCheck className="text-blue-500" size={28} />
            AI Product Security Dashboard
          </h1>
          <p className="text-sm text-gray-400">
            Real-time vulnerability inventory, deterministic CVSS/EPSS risk analytics, and verified reports.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button
            onClick={() => handleExport('csv')}
            disabled={exporting !== null}
            className="bg-gray-800 hover:bg-gray-700 disabled:opacity-50 text-gray-200 border border-gray-700 px-3 py-1.5 rounded-lg text-xs font-medium flex items-center gap-1.5 transition-colors"
          >
            <Download size={14} />
            {exporting === 'csv' ? 'Exporting CSV...' : 'Export CSV'}
          </button>
          <button
            onClick={() => handleExport('pdf')}
            disabled={exporting !== null}
            className="bg-blue-600 hover:bg-blue-700 disabled:opacity-50 text-white px-3 py-1.5 rounded-lg text-xs font-medium flex items-center gap-1.5 transition-colors"
          >
            <FileText size={14} />
            {exporting === 'pdf' ? 'Generating PDF...' : 'Export PDF Report'}
          </button>
        </div>
      </div>

      {/* Summary Metrics Grid */}
      <div className="grid grid-cols-2 md:grid-cols-4 lg:grid-cols-8 gap-3">
        <div className="bg-gray-900 border border-gray-800 p-3.5 rounded-xl">
          <div className="text-[11px] font-semibold text-gray-400 uppercase">Total</div>
          <div className="text-2xl font-bold mt-1 text-white">{summary.total}</div>
        </div>
        <div className="bg-red-950/40 border border-red-900/50 p-3.5 rounded-xl">
          <div className="text-[11px] font-semibold text-red-400 uppercase flex items-center gap-1">
            <ShieldAlert size={12} /> Critical
          </div>
          <div className="text-2xl font-bold mt-1 text-red-400">{summary.critical}</div>
        </div>
        <div className="bg-orange-950/40 border border-orange-900/50 p-3.5 rounded-xl">
          <div className="text-[11px] font-semibold text-orange-400 uppercase flex items-center gap-1">
            <AlertTriangle size={12} /> High
          </div>
          <div className="text-2xl font-bold mt-1 text-orange-400">{summary.high}</div>
        </div>
        <div className="bg-yellow-950/40 border border-yellow-900/50 p-3.5 rounded-xl">
          <div className="text-[11px] font-semibold text-yellow-400 uppercase">Medium</div>
          <div className="text-2xl font-bold mt-1 text-yellow-400">{summary.medium}</div>
        </div>
        <div className="bg-blue-950/40 border border-blue-900/50 p-3.5 rounded-xl">
          <div className="text-[11px] font-semibold text-blue-400 uppercase">Low</div>
          <div className="text-2xl font-bold mt-1 text-blue-400">{summary.low}</div>
        </div>
        <div className="bg-gray-900 border border-gray-700 p-3.5 rounded-xl">
          <div className="text-[11px] font-semibold text-gray-300 uppercase">Unassessed</div>
          <div className="text-2xl font-bold mt-1 text-gray-200">{summary.unknownOrUnassessed}</div>
        </div>
        <div className="bg-amber-950/30 border border-amber-900/40 p-3.5 rounded-xl">
          <div className="text-[11px] font-semibold text-amber-400 uppercase flex items-center gap-1">
            <Clock size={12} /> Awaiting Fix
          </div>
          <div className="text-2xl font-bold mt-1 text-amber-300">{summary.awaitingRemediation}</div>
        </div>
        <div className="bg-emerald-950/40 border border-emerald-900/50 p-3.5 rounded-xl">
          <div className="text-[11px] font-semibold text-emerald-400 uppercase flex items-center gap-1">
            <CheckCircle size={12} /> Verified Fixed
          </div>
          <div className="text-2xl font-bold mt-1 text-emerald-400">{summary.resolvedCount}</div>
        </div>
      </div>

      {/* Remediation Analytics Banner */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-4 bg-gray-900/70 border border-gray-800 p-4 rounded-xl text-xs">
        <div className="flex items-center gap-2.5">
          <Wrench size={16} className="text-blue-400 shrink-0" />
          <div>
            <div className="text-gray-400">Remediations Generated</div>
            <div className="text-base font-bold text-white">
              {analytics.remediationAnalytics.generatedCount}
            </div>
          </div>
        </div>
        <div>
          <div className="text-gray-400">Awaiting Manual Review</div>
          <div className="text-base font-bold text-amber-400">
            {analytics.remediationAnalytics.awaitingManualReview}
          </div>
        </div>
        <div>
          <div className="text-gray-400">Outstanding Critical / High</div>
          <div className="text-base font-bold text-red-400">
            {analytics.remediationAnalytics.outstandingCriticalAndHigh}
          </div>
        </div>
        <div>
          <div className="text-gray-400">Verified Resolved</div>
          <div className="text-base font-bold text-emerald-400">
            {analytics.remediationAnalytics.resolvedCount}
          </div>
        </div>
      </div>

      {/* Charts Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-gray-900 border border-gray-800 p-5 rounded-xl">
          <h3 className="text-sm font-semibold text-gray-300 mb-4 flex items-center gap-2">
            <Layers size={16} className="text-blue-400" /> Findings by Severity
          </h3>
          <div className="h-48">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={severityData}>
                <XAxis dataKey="name" stroke="#9ca3af" fontSize={11} />
                <YAxis stroke="#9ca3af" fontSize={11} allowDecimals={false} />
                <Tooltip contentStyle={{ backgroundColor: '#111827', borderColor: '#374151', borderRadius: '8px' }} />
                <Bar dataKey="count" radius={[4, 4, 0, 0]}>
                  {severityData.map((entry, idx) => (
                    <Cell key={idx} fill={entry.color} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="bg-gray-900 border border-gray-800 p-5 rounded-xl">
          <h3 className="text-sm font-semibold text-gray-300 mb-4 flex items-center gap-2">
            <ShieldAlert size={16} className="text-orange-400" /> Findings by Deterministic Priority
          </h3>
          <div className="h-48">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={priorityData}>
                <XAxis dataKey="name" stroke="#9ca3af" fontSize={11} />
                <YAxis stroke="#9ca3af" fontSize={11} allowDecimals={false} />
                <Tooltip contentStyle={{ backgroundColor: '#111827', borderColor: '#374151', borderRadius: '8px' }} />
                <Bar dataKey="count" radius={[4, 4, 0, 0]}>
                  {priorityData.map((entry, idx) => (
                    <Cell key={idx} fill={entry.color} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="bg-gray-900 border border-gray-800 p-5 rounded-xl">
          <h3 className="text-sm font-semibold text-gray-300 mb-4">CVSS Score Distribution</h3>
          <div className="h-48">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={cvssData}>
                <XAxis dataKey="name" stroke="#9ca3af" fontSize={11} />
                <YAxis stroke="#9ca3af" fontSize={11} allowDecimals={false} />
                <Tooltip contentStyle={{ backgroundColor: '#111827', borderColor: '#374151', borderRadius: '8px' }} />
                <Bar dataKey="count" fill="#8b5cf6" radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="bg-gray-900 border border-gray-800 p-5 rounded-xl">
          <h3 className="text-sm font-semibold text-gray-300 mb-4 flex items-center gap-2">
            <TrendingUp size={16} className="text-emerald-400" /> EPSS Exploitation Likelihood & Trends
          </h3>
          {analytics.trendsOverTime.length >= 2 ? (
            <div className="h-48">
              <ResponsiveContainer width="100%" height="100%">
                <LineChart data={analytics.trendsOverTime}>
                  <XAxis dataKey="date" stroke="#9ca3af" fontSize={11} />
                  <YAxis stroke="#9ca3af" fontSize={11} allowDecimals={false} />
                  <Tooltip contentStyle={{ backgroundColor: '#111827', borderColor: '#374151', borderRadius: '8px' }} />
                  <Line type="monotone" dataKey="count" stroke="#3b82f6" strokeWidth={2} name="Total" />
                  <Line type="monotone" dataKey="criticalOrHigh" stroke="#ef4444" strokeWidth={2} name="Critical/High" />
                </LineChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <div className="h-48 flex flex-col justify-between">
              <ResponsiveContainer width="100%" height="80%">
                <BarChart data={epssData}>
                  <XAxis dataKey="name" stroke="#9ca3af" fontSize={11} />
                  <YAxis stroke="#9ca3af" fontSize={11} allowDecimals={false} />
                  <Tooltip contentStyle={{ backgroundColor: '#111827', borderColor: '#374151', borderRadius: '8px' }} />
                  <Bar dataKey="count" radius={[4, 4, 0, 0]}>
                    {epssData.map((entry, idx) => (
                      <Cell key={idx} fill={entry.color} />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
              <div className="text-[11px] text-gray-500 text-center">
                Historical trend chart appears automatically when findings span 2+ dates.
              </div>
            </div>
          )}
        </div>
      </div>

      {/* Top 10 Highest-Priority Findings */}
      <div className="bg-gray-900 border border-gray-800 p-5 rounded-xl">
        <h3 className="text-sm font-semibold text-gray-300 mb-4">
          Top 10 Highest-Priority Findings
        </h3>
        {analytics.topPriorityFindings.length === 0 ? (
          <div className="text-xs text-gray-500 py-6 text-center">
            No security findings recorded for your account yet.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="uppercase bg-gray-950/60 text-gray-400">
                <tr>
                  <th className="py-2.5 px-3">Finding</th>
                  <th className="py-2.5 px-3">Severity</th>
                  <th className="py-2.5 px-3">Priority</th>
                  <th className="py-2.5 px-3">CVSS</th>
                  <th className="py-2.5 px-3">EPSS</th>
                  <th className="py-2.5 px-3">Internal Risk</th>
                  <th className="py-2.5 px-3">Remediation</th>
                  <th className="py-2.5 px-3">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-gray-800">
                {analytics.topPriorityFindings.map((f: EnrichedFinding) => (
                  <tr key={f.id} className="hover:bg-gray-800/40">
                    <td className="py-2.5 px-3">
                      <div className="font-mono text-blue-400">{f.findingId}</div>
                      <div className="text-gray-200 font-medium truncate max-w-xs">{f.title}</div>
                    </td>
                    <td className="py-2.5 px-3 font-semibold">{f.severity}</td>
                    <td className="py-2.5 px-3 font-mono">{f.priority}</td>
                    <td className="py-2.5 px-3 font-mono">
                      {f.cvssScore !== null ? f.cvssScore : 'Unavailable'}
                    </td>
                    <td className="py-2.5 px-3 font-mono">
                      {f.epssProbability !== null ? f.epssProbability.toFixed(4) : 'Unavailable'}
                    </td>
                    <td className="py-2.5 px-3 font-mono">
                      {f.internalRiskScore !== null ? f.internalRiskScore : 'Unavailable'}
                    </td>
                    <td className="py-2.5 px-3 font-mono text-gray-400">{f.remediationStatus}</td>
                    <td className="py-2.5 px-3">
                      <button
                        onClick={() => onNavigateToFinding(f.id)}
                        className="bg-gray-800 hover:bg-gray-700 text-gray-200 px-2.5 py-1 rounded"
                      >
                        Inspect
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
