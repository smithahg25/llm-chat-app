import { useState, useEffect } from 'react';
import { api } from '../api';
import type { AuditLog } from '../types';
import { Settings, Shield, Key, Database, RefreshCw } from 'lucide-react';


export default function SettingsView({
  provider,
  model,
  onProviderChange,
  onModelChange
}: {
  provider: string;
  model: string;
  onProviderChange: (p: any) => void;
  onModelChange: (m: string) => void;
}) {
  const [auditLogs, setAuditLogs] = useState<AuditLog[]>([]);
  const [loadingLogs, setLoadingLogs] = useState(true);

  const loadAuditLogs = async () => {
    setLoadingLogs(true);
    try {
      const res = await api.getAuditLogs();
      setAuditLogs(res.data);
    } catch (err) {
      console.error(err);
    } finally {
      setLoadingLogs(false);
    }
  };

  useEffect(() => {
    loadAuditLogs();
  }, []);

  return (
    <div className="p-6 overflow-y-auto h-full space-y-6 bg-gray-950 text-gray-100">
      <div className="border-b border-gray-800 pb-4">
        <h1 className="text-2xl font-bold flex items-center gap-2">
          <Settings className="text-gray-400" size={28} />
          System & Security Settings
        </h1>
        <p className="text-sm text-gray-400">Configure LLM orchestration, security guardrails, and audit logging enforcement.</p>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
        {/* LLM Provider Configuration */}
        <div className="bg-gray-900 border border-gray-800 p-5 rounded-xl space-y-4">
          <h3 className="text-sm font-semibold text-gray-200 flex items-center gap-2">
            <Key size={16} className="text-blue-400" /> Active LLM Provider Setup
          </h3>

          <div className="space-y-3">
            <div>
              <label className="text-xs text-gray-400 block mb-1">Provider Engine</label>
              <select
                value={provider}
                onChange={e => onProviderChange(e.target.value)}
                className="w-full bg-gray-950 border border-gray-800 text-xs text-white p-2.5 rounded-lg focus:outline-none"
              >
                <option value="groq">Groq (Llama 3.3 70B)</option>
                <option value="gemini">Google Gemini 2.0 Flash</option>
                <option value="openai">OpenAI (GPT-4o / GPT-4o-mini)</option>
                <option value="anthropic">Anthropic Claude 3.5 Sonnet</option>
              </select>
            </div>

            <div>
              <label className="text-xs text-gray-400 block mb-1">Model Name</label>
              <input
                type="text"
                value={model}
                onChange={e => onModelChange(e.target.value)}
                className="w-full bg-gray-950 border border-gray-800 text-xs text-white p-2 rounded-lg font-mono focus:outline-none"
              />
            </div>
          </div>
        </div>

        {/* Security Boundary Rules */}
        <div className="bg-gray-900 border border-gray-800 p-5 rounded-xl space-y-4">
          <h3 className="text-sm font-semibold text-gray-200 flex items-center gap-2">
            <Shield size={16} className="text-emerald-400" /> Security Boundary Policies
          </h3>

          <div className="space-y-2 text-xs font-mono">
            <div className="bg-gray-950 p-2.5 rounded border border-gray-800 text-gray-300 flex justify-between items-center">
              <span>PII Automatic Redaction</span>
              <span className="text-emerald-400 font-bold">ACTIVE</span>
            </div>
            <div className="bg-gray-950 p-2.5 rounded border border-gray-800 text-gray-300 flex justify-between items-center">
              <span>Untrusted Context Prompt Wrapping</span>
              <span className="text-emerald-400 font-bold">ACTIVE</span>
            </div>
            <div className="bg-gray-950 p-2.5 rounded border border-gray-800 text-gray-300 flex justify-between items-center">
              <span>Human-in-the-Loop Triage Approval</span>
              <span className="text-emerald-400 font-bold">MANDATORY</span>
            </div>
          </div>
        </div>
      </div>

      {/* Global Audit Log Viewer */}
      <div className="bg-gray-900 border border-gray-800 p-5 rounded-xl space-y-4">
        <div className="flex justify-between items-center">
          <h3 className="text-sm font-semibold text-gray-200 flex items-center gap-2">
            <Database size={16} className="text-purple-400" /> System Audit Trail Log
          </h3>
          <button onClick={loadAuditLogs} className="text-xs bg-gray-800 hover:bg-gray-700 text-gray-300 px-2.5 py-1 rounded flex items-center gap-1">
            <RefreshCw size={12} /> Refresh Logs
          </button>
        </div>

        <div className="overflow-x-auto">
          {loadingLogs ? (
            <div className="p-4 text-xs text-gray-400">Loading audit logs...</div>
          ) : auditLogs.length === 0 ? (
            <div className="p-4 text-xs text-gray-500">No audit logs recorded yet.</div>
          ) : (
            <table className="w-full text-left text-xs font-mono">
              <thead className="bg-gray-950 text-gray-400 uppercase border-b border-gray-800">
                <tr>
                  <th className="p-2.5">Timestamp</th>
                  <th className="p-2.5">User</th>
                  <th className="p-2.5">Action</th>
                  <th className="p-2.5">Finding Target</th>
                  <th className="p-2.5">Details</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-gray-800">
                {auditLogs.map(log => (
                  <tr key={log.id} className="hover:bg-gray-800/40">
                    <td className="p-2.5 text-gray-400">{new Date(log.timestamp).toLocaleString()}</td>
                    <td className="p-2.5 text-blue-400">{log.userId}</td>
                    <td className="p-2.5 text-emerald-400 font-bold">{log.action}</td>
                    <td className="p-2.5 text-gray-300">{log.finding?.findingId || log.findingId || 'Global'}</td>
                    <td className="p-2.5 text-gray-500 truncate max-w-xs">{log.details}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </div>
    </div>
  );
}
