import { useEffect, useState } from 'react';
import type { EnrichedFinding, SecurityFinding } from '../types';
import { api } from '../api';
import {
  X,
  Sparkles,
  CheckCircle,
  XCircle,
  Edit3,
  ShieldAlert,
  FileCode,
  Check,
  Gauge,
  Wrench,
  AlertTriangle,
} from 'lucide-react';
import { toast } from 'sonner';

export default function FindingDetailModal({
  finding,
  onClose,
  onUpdated,
}: {
  finding: EnrichedFinding | SecurityFinding;
  onClose: () => void;
  onUpdated: () => void;
}) {
  const [currentFinding, setCurrentFinding] = useState<EnrichedFinding>(finding as EnrichedFinding);
  const [isTriaging, setIsTriaging] = useState(false);
  const [isAssessingRisk, setIsAssessingRisk] = useState(false);
  const [isGeneratingRem, setIsGeneratingRem] = useState(false);
  const [isRunningWorkflow, setIsRunningWorkflow] = useState(false);
  const [workflowState, setWorkflowState] = useState<any | null>(null);
  const [notes, setNotes] = useState('');
  const [isSubmittingDecision, setIsSubmittingDecision] = useState(false);

  // Business context controls for on-demand deterministic risk assessment
  const [cvssVector, setCvssVector] = useState(
    (finding as EnrichedFinding).cvssVector || ''
  );
  const [assetCriticality, setAssetCriticality] = useState('HIGH');
  const [internetExposure, setInternetExposure] = useState('PUBLIC');
  const [dataSensitivity, setDataSensitivity] = useState('HIGH');
  const [productionStatus, setProductionStatus] = useState('PRODUCTION');

  useEffect(() => {
    api
      .getDashboardFinding(finding.id)
      .then((full) => {
        setCurrentFinding(full);
        if (full.cvssVector) setCvssVector(full.cvssVector);
      })
      .catch(() => {});
  }, [finding.id]);

  const handleRunTriage = async () => {
    setIsTriaging(true);
    try {
      await api.triageFinding(currentFinding.id);
      const refreshed = await api.getDashboardFinding(currentFinding.id);
      setCurrentFinding(refreshed);
      toast.success('AI Triage completed');
      onUpdated();
    } catch (err: any) {
      toast.error(err.message || 'AI Triage failed');
    } finally {
      setIsTriaging(false);
    }
  };

  const handleRunRiskAssessment = async () => {
    setIsAssessingRisk(true);
    try {
      const updated = await api.runFindingRiskAssessment(currentFinding.id, {
        ...(cvssVector.trim() ? { cvss_vector: cvssVector.trim() } : {}),
        business_context: {
          asset_criticality: assetCriticality,
          internet_exposure: internetExposure,
          data_sensitivity: dataSensitivity,
          production_status: productionStatus,
        },
        include_llm_explanation: true,
      });
      setCurrentFinding(updated);
      toast.success('Deterministic risk assessment updated');
      onUpdated();
    } catch (err: any) {
      toast.error(err?.response?.data?.error || 'Risk assessment failed');
    } finally {
      setIsAssessingRisk(false);
    }
  };

  const handleGenerateRemediation = async () => {
    setIsGeneratingRem(true);
    try {
      const updated = await api.runFindingRemediation(currentFinding.id);
      setCurrentFinding(updated);
      toast.success('AI remediation recommendation generated');
      onUpdated();
    } catch (err: any) {
      toast.error(err?.response?.data?.error || 'Remediation generation failed');
    } finally {
      setIsGeneratingRem(false);
    }
  };

  const handleRunFullWorkflow = async () => {
    setIsRunningWorkflow(true);
    try {
      const wf = await api.runSecurityWorkflow({
        finding_id: currentFinding.findingId,
        title: currentFinding.title,
        description: currentFinding.description,
        severity: currentFinding.severity,
        ...(currentFinding.cwe ? { cwe_id: currentFinding.cwe } : {}),
        ...(currentFinding.cve && currentFinding.cve !== 'N/A' ? { cve_id: currentFinding.cve } : {}),
        ...(currentFinding.file ? { affected_file: currentFinding.file } : {}),
        ...(currentFinding.line ? { line_number: currentFinding.line } : {}),
        ...(currentFinding.codeSnippet ? { code_snippet: currentFinding.codeSnippet } : {}),
        ...(cvssVector.trim() ? { cvss_vector: cvssVector.trim() } : {}),
        business_context: {
          asset_criticality: assetCriticality,
          internet_exposure: internetExposure,
          data_sensitivity: dataSensitivity,
          production_status: productionStatus,
        },
      });
      setWorkflowState(wf);
      if (wf.status === 'COMPLETED') {
        toast.success('Security workflow completed');
      } else if (wf.status === 'NEEDS_REVIEW') {
        toast.warning('Workflow finished with items needing manual review');
      } else {
        toast.error('Security workflow failed');
      }
    } catch (err: any) {
      toast.error(err?.response?.data?.error || 'Failed to run security workflow');
    } finally {
      setIsRunningWorkflow(false);
    }
  };

  const handleHumanDecision = async (
    decision: 'ACCEPTED' | 'REJECTED' | 'MODIFIED',
    newStatus?: string
  ) => {
    setIsSubmittingDecision(true);
    try {
      await api.submitDecision(currentFinding.id, { decision, notes, newStatus });
      const refreshed = await api.getDashboardFinding(currentFinding.id);
      setCurrentFinding(refreshed);
      toast.success(`Human Decision '${decision}' recorded with audit log`);
      onUpdated();
    } catch {
      toast.error('Failed to submit decision');
    } finally {
      setIsSubmittingDecision(false);
    }
  };

  const parsedAiAnalysis = currentFinding.aiAnalysis
    ? (() => {
        try {
          return JSON.parse(currentFinding.aiAnalysis);
        } catch {
          return null;
        }
      })()
    : null;

  const risk = currentFinding.riskAssessment;
  const rem = currentFinding.structuredRemediation;

  return (
    <div className="fixed inset-0 bg-black/80 backdrop-blur-sm z-50 flex items-center justify-center p-4 overflow-y-auto">
      <div className="bg-gray-900 border border-gray-800 rounded-xl w-full max-w-5xl max-h-[92vh] flex flex-col shadow-2xl overflow-hidden">
        {/* Header */}
        <div className="p-4 border-b border-gray-800 flex justify-between items-center bg-gray-950">
          <div>
            <div className="flex items-center gap-2">
              <span className="font-mono text-xs text-blue-400 bg-blue-500/10 border border-blue-500/20 px-2 py-0.5 rounded">
                {currentFinding.findingId}
              </span>
              <span className="px-2 py-0.5 rounded text-xs font-semibold bg-red-500/20 text-red-400 border border-red-500/30">
                {currentFinding.severity}
              </span>
              <span className="text-xs font-mono text-gray-400">
                Priority: <strong className="text-white">{currentFinding.priority || 'UNKNOWN'}</strong>
              </span>
            </div>
            <h2 className="text-xl font-bold text-white mt-1">{currentFinding.title}</h2>
          </div>
          <button
            onClick={onClose}
            className="text-gray-400 hover:text-white p-1 rounded-lg hover:bg-gray-800"
          >
            <X size={20} />
          </button>
        </div>

        {/* Body */}
        <div className="p-6 overflow-y-auto space-y-6 flex-1 text-sm text-gray-200">
          {/* Metadata Grid */}
          <div className="grid grid-cols-2 md:grid-cols-4 gap-4 bg-gray-950/60 p-3.5 rounded-lg border border-gray-800 text-xs font-mono">
            <div>
              <span className="text-gray-500 block">CWE / CVE</span>
              <span className="text-gray-200 font-semibold">
                {currentFinding.cwe || 'Unavailable'} /{' '}
                {currentFinding.cve && currentFinding.cve !== 'N/A' ? currentFinding.cve : 'Unavailable'}
              </span>
            </div>
            <div>
              <span className="text-gray-500 block">Repository / Branch</span>
              <span className="text-gray-200">
                {currentFinding.repository || 'N/A'} ({currentFinding.branch || 'main'})
              </span>
            </div>
            <div>
              <span className="text-gray-500 block">Status</span>
              <span className="text-emerald-400 font-semibold">{currentFinding.status}</span>
            </div>
            <div>
              <span className="text-gray-500 block">Completeness</span>
              <span className="text-blue-300 font-semibold">
                {currentFinding.completenessStatus || 'UNASSESSED'}
              </span>
            </div>
          </div>

          {/* Description */}
          <div>
            <h3 className="text-xs font-semibold text-gray-400 uppercase tracking-wider mb-2">
              Vulnerability Description
            </h3>
            <p className="bg-gray-950 p-3 rounded-lg border border-gray-800 leading-relaxed text-gray-300">
              {currentFinding.description}
            </p>
          </div>

          {/* Phase 7: End-to-End Agentic Security Workflow */}
          <div className="bg-indigo-950/20 border border-indigo-900/40 p-4 rounded-xl space-y-3">
            <div className="flex flex-col sm:flex-row justify-between items-start sm:items-center gap-2">
              <div>
                <h3 className="text-sm font-semibold text-indigo-300 flex items-center gap-2">
                  <Sparkles size={16} className="text-indigo-400" /> Security Workflow Orchestration
                </h3>
                <p className="text-[11px] text-gray-400">
                  Runs Triage → RAG Research → Deterministic Risk → Remediation → Independent Review.
                </p>
              </div>
              <button
                onClick={handleRunFullWorkflow}
                disabled={isRunningWorkflow}
                className="bg-indigo-600 hover:bg-indigo-700 disabled:opacity-50 text-white text-xs px-3 py-1.5 rounded-lg font-medium"
              >
                {isRunningWorkflow ? 'Running 5-Stage Workflow...' : 'Run Full Security Workflow'}
              </button>
            </div>

            {isRunningWorkflow && (
              <div className="text-xs text-indigo-300 font-mono animate-pulse">
                Executing registered workflow stages...
              </div>
            )}

            {workflowState && (
              <div className="space-y-3 text-xs">
                <div className="flex flex-wrap items-center justify-between gap-2 bg-gray-950 p-2.5 rounded border border-gray-800 font-mono">
                  <span>
                    Workflow: <strong>{workflowState.workflow_id}</strong>
                  </span>
                  <span
                    className={`px-2 py-0.5 rounded font-semibold ${
                      workflowState.status === 'COMPLETED'
                        ? 'bg-emerald-500/20 text-emerald-400'
                        : workflowState.status === 'NEEDS_REVIEW'
                          ? 'bg-amber-500/20 text-amber-300'
                          : 'bg-red-500/20 text-red-400'
                    }`}
                  >
                    {workflowState.status}
                  </span>
                </div>

                {/* Stage-by-stage pills */}
                <div className="grid grid-cols-2 sm:grid-cols-5 gap-2">
                  {Object.values(workflowState.stages || {}).map((st: any) => (
                    <div
                      key={st.stage}
                      className="bg-gray-950 border border-gray-800 p-2 rounded font-mono text-[11px]"
                    >
                      <div className="text-gray-400 uppercase">{st.stage}</div>
                      <div
                        className={
                          st.status === 'COMPLETED'
                            ? 'text-emerald-400 font-semibold'
                            : st.status === 'FAILED'
                              ? 'text-red-400 font-semibold'
                              : 'text-gray-400'
                        }
                      >
                        {st.status}
                      </div>
                      {st.error && <div className="text-red-400 truncate">{st.error}</div>}
                    </div>
                  ))}
                </div>

                {Array.isArray(workflowState.errors) && workflowState.errors.length > 0 && (
                  <div className="bg-red-950/30 border border-red-900/40 p-2.5 rounded text-red-300">
                    <strong>Partial Failure Details:</strong> {workflowState.errors.join(' | ')}
                  </div>
                )}

                {workflowState.review_result && (
                  <div className="bg-gray-950 border border-gray-800 p-3 rounded space-y-1">
                    <div className="font-semibold text-gray-200">
                      Independent Review: {workflowState.review_result.passed ? 'Passed' : 'Attention Needed'}
                      {workflowState.review_result.requires_manual_review ? ' (Manual Review Required)' : ''}
                    </div>
                    {Array.isArray(workflowState.review_result.warnings) &&
                      workflowState.review_result.warnings.length > 0 && (
                        <ul className="list-disc list-inside text-amber-300 text-[11px]">
                          {workflowState.review_result.warnings.map((w: string, i: number) => (
                            <li key={i}>{w}</li>
                          ))}
                        </ul>
                      )}
                  </div>
                )}
              </div>
            )}
          </div>

          {/* Code Snippet */}
          {currentFinding.file && (
            <div>
              <h3 className="text-xs font-semibold text-gray-400 uppercase tracking-wider mb-2 flex items-center gap-1.5">
                <FileCode size={14} className="text-blue-400" /> Affected Component & Code Location
              </h3>
              <div className="bg-black p-3 rounded-lg border border-gray-800 font-mono text-xs text-gray-300 overflow-x-auto">
                <div className="text-gray-500 mb-1 border-b border-gray-800 pb-1">
                  File: {currentFinding.file} (Line {currentFinding.line || 1})
                </div>
                <pre>{currentFinding.codeSnippet || '// No snippet available'}</pre>
              </div>
            </div>
          )}

          {/* Deterministic Risk Assessment (Official CVSS & EPSS kept separate from Internal Score) */}
          <div className="bg-gray-950 border border-gray-800 p-4 rounded-xl space-y-4">
            <div className="flex flex-col md:flex-row justify-between items-start md:items-center gap-3">
              <h3 className="text-sm font-semibold text-orange-300 flex items-center gap-2">
                <Gauge size={18} className="text-orange-400" /> Deterministic Risk Assessment (CVSS + EPSS + Business Context)
              </h3>
              <button
                onClick={handleRunRiskAssessment}
                disabled={isAssessingRisk}
                className="bg-orange-600 hover:bg-orange-700 disabled:opacity-50 text-white text-xs px-3 py-1.5 rounded-lg font-medium"
              >
                {isAssessingRisk ? 'Assessing Risk...' : 'Run Risk Assessment'}
              </button>
            </div>

            {/* Business Context + Optional CVSS Vector Inputs */}
            <div className="grid grid-cols-1 md:grid-cols-6 gap-2 text-xs">
              <input
                type="text"
                value={cvssVector}
                onChange={(e) => setCvssVector(e.target.value)}
                placeholder="CVSS:3.1/AV:N/..."
                className="md:col-span-2 bg-gray-900 border border-gray-800 rounded p-2 font-mono text-gray-200"
              />
              <select
                value={assetCriticality}
                onChange={(e) => setAssetCriticality(e.target.value)}
                className="bg-gray-900 border border-gray-800 rounded p-2 text-gray-200"
              >
                <option value="CRITICAL">Asset: CRITICAL</option>
                <option value="HIGH">Asset: HIGH</option>
                <option value="MEDIUM">Asset: MEDIUM</option>
                <option value="LOW">Asset: LOW</option>
              </select>
              <select
                value={internetExposure}
                onChange={(e) => setInternetExposure(e.target.value)}
                className="bg-gray-900 border border-gray-800 rounded p-2 text-gray-200"
              >
                <option value="PUBLIC">Exposure: PUBLIC</option>
                <option value="PRIVATE">Exposure: PRIVATE</option>
                <option value="INTERNAL">Exposure: INTERNAL</option>
              </select>
              <select
                value={dataSensitivity}
                onChange={(e) => setDataSensitivity(e.target.value)}
                className="bg-gray-900 border border-gray-800 rounded p-2 text-gray-200"
              >
                <option value="CRITICAL">Data: CRITICAL</option>
                <option value="HIGH">Data: HIGH</option>
                <option value="MEDIUM">Data: MEDIUM</option>
                <option value="LOW">Data: LOW</option>
              </select>
              <select
                value={productionStatus}
                onChange={(e) => setProductionStatus(e.target.value)}
                className="bg-gray-900 border border-gray-800 rounded p-2 text-gray-200"
              >
                <option value="PRODUCTION">Env: PRODUCTION</option>
                <option value="STAGING">Env: STAGING</option>
                <option value="DEVELOPMENT">Env: DEVELOPMENT</option>
              </select>
            </div>

            {risk ? (
              <div className="space-y-3 text-xs">
                <div className="grid grid-cols-2 md:grid-cols-4 gap-3 font-mono">
                  <div className="bg-gray-900 p-3 rounded border border-gray-800">
                    <span className="text-gray-500 block">Official CVSS</span>
                    <strong className="text-white">
                      {risk.cvss?.available
                        ? `${risk.cvss.base_score} (${risk.cvss.severity}) v${risk.cvss.version || 'N/A'}`
                        : 'Unavailable'}
                    </strong>
                  </div>
                  <div className="bg-gray-900 p-3 rounded border border-gray-800">
                    <span className="text-gray-500 block">Official EPSS (30d Prob)</span>
                    <strong className="text-white">
                      {risk.epss?.available
                        ? `${risk.epss.epss_probability} (Rank: ${((risk.epss.percentile || 0) * 100).toFixed(1)}%)`
                        : 'Unavailable'}
                    </strong>
                  </div>
                  <div className="bg-gray-900 p-3 rounded border border-gray-800">
                    <span className="text-gray-500 block">Internal Business Risk</span>
                    <strong className="text-orange-300">
                      {risk.internal_risk_score !== null ? `${risk.internal_risk_score} / 100` : 'Unavailable'}
                    </strong>
                  </div>
                  <div className="bg-gray-900 p-3 rounded border border-gray-800">
                    <span className="text-gray-500 block">Priority / Completeness</span>
                    <strong className="text-white">
                      {risk.overall_priority} ({risk.completeness?.status})
                    </strong>
                  </div>
                </div>
                <div className="bg-gray-900 p-3 rounded border border-gray-800 text-gray-300">
                  {risk.priority_explanation}
                </div>
                {Array.isArray(risk.missing_information) && risk.missing_information.length > 0 && (
                  <div className="text-amber-300 text-[11px] font-mono">
                    Missing Information: {risk.missing_information.join(' | ')}
                  </div>
                )}
              </div>
            ) : (
              <div className="text-xs text-gray-400 italic">
                Not yet assessed by the deterministic risk engine. Click "Run Risk Assessment" above.
              </div>
            )}
          </div>

          {/* AI Remediation Recommendation (Phase 5) */}
          <div className="bg-emerald-950/20 border border-emerald-900/40 p-4 rounded-xl space-y-3">
            <div className="flex justify-between items-center">
              <h3 className="text-sm font-semibold text-emerald-300 flex items-center gap-2">
                <Wrench size={18} className="text-emerald-400" /> AI Remediation Recommendation (RAG-Grounded)
              </h3>
              <button
                onClick={handleGenerateRemediation}
                disabled={isGeneratingRem}
                className="bg-emerald-600 hover:bg-emerald-700 disabled:opacity-50 text-white text-xs px-3 py-1.5 rounded-lg font-medium"
              >
                {isGeneratingRem ? 'Generating Remediation...' : 'Generate Remediation'}
              </button>
            </div>

            {rem ? (
              <div className="space-y-3 text-xs">
                {rem.requires_manual_review && (
                  <div className="bg-amber-950/50 border border-amber-800/50 p-2.5 rounded text-amber-300 flex items-center gap-2">
                    <AlertTriangle size={14} />
                    <span>
                      <strong>Manual Review Required:</strong> Insufficient indexed evidence or code context.
                    </span>
                  </div>
                )}
                <div className="bg-gray-950 p-3 rounded border border-gray-800 space-y-2">
                  <div className="text-gray-200 font-semibold">{rem.vulnerability_summary}</div>
                  <div className="text-gray-400">Root Cause: {rem.root_cause}</div>
                  {Array.isArray(rem.recommended_remediation) && (
                    <ul className="list-disc list-inside text-gray-300 space-y-1">
                      {rem.recommended_remediation.map((item: string, idx: number) => (
                        <li key={idx}>{item}</li>
                      ))}
                    </ul>
                  )}
                </div>
                {rem.code_example && (
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-3 font-mono text-[11px]">
                    <div className="bg-red-950/30 border border-red-900/40 p-3 rounded overflow-x-auto">
                      <div className="text-red-400 mb-1">Before ({rem.code_example.language})</div>
                      <pre>{rem.code_example.before_code}</pre>
                    </div>
                    <div className="bg-emerald-950/30 border border-emerald-900/40 p-3 rounded overflow-x-auto">
                      <div className="text-emerald-400 mb-1">After ({rem.code_example.language})</div>
                      <pre>{rem.code_example.after_code}</pre>
                    </div>
                  </div>
                )}
                {Array.isArray(rem.evidence_sources) && rem.evidence_sources.length > 0 && (
                  <div className="text-[11px] text-gray-400 font-mono">
                    Evidence Sources:{' '}
                    {rem.evidence_sources.map((s: any) => `${s.document_title} (${s.chunk_id})`).join(', ')}
                  </div>
                )}
              </div>
            ) : (
              <div className="text-xs text-gray-400 italic">
                No structured remediation generated yet. Click "Generate Remediation" to retrieve security guidance and build a fix plan.
              </div>
            )}
          </div>

          {/* Grounded AI Vulnerability Analysis */}
          <div className="bg-gradient-to-r from-blue-950/30 to-purple-950/30 border border-blue-900/40 p-4 rounded-xl space-y-3">
            <div className="flex justify-between items-center">
              <h3 className="text-sm font-semibold text-blue-300 flex items-center gap-2">
                <Sparkles size={18} className="text-blue-400" /> Grounded AI Vulnerability Analysis
              </h3>
              <button
                onClick={handleRunTriage}
                disabled={isTriaging}
                className="bg-blue-600 hover:bg-blue-700 disabled:opacity-50 text-white text-xs px-3 py-1.5 rounded-lg flex items-center gap-1.5 font-medium transition-colors"
              >
                <Sparkles size={14} /> {isTriaging ? 'Running AI Triage...' : 'Run AI Vulnerability Triage'}
              </button>
            </div>

            {parsedAiAnalysis || currentFinding.remediation ? (
              <div className="space-y-3 text-xs">
                {currentFinding.aiConfidence && (
                  <div className="flex items-center gap-2 bg-blue-900/30 border border-blue-800/40 p-2 rounded text-blue-300">
                    <Check size={14} />
                    <span>
                      AI Confidence: <strong>{(currentFinding.aiConfidence * 100).toFixed(0)}%</strong> (
                      {currentFinding.aiConfidenceReason})
                    </span>
                  </div>
                )}
                <div className="bg-gray-950 p-3 rounded-lg border border-gray-800 whitespace-pre-wrap font-mono text-gray-300">
                  {parsedAiAnalysis?.rawResponse || parsedAiAnalysis?.summary || currentFinding.remediation}
                </div>
              </div>
            ) : (
              <div className="text-xs text-gray-400 italic">
                No AI analysis generated yet.
              </div>
            )}
          </div>

          {/* Human Review & Decision */}
          <div className="bg-gray-950 border border-gray-800 p-4 rounded-xl space-y-3">
            <h3 className="text-xs font-semibold text-gray-300 uppercase tracking-wider flex items-center gap-1.5">
              <ShieldAlert size={14} className="text-emerald-400" /> Human Review & Decision (Audit Logged)
            </h3>

            {currentFinding.humanDecision && (
              <div className="bg-emerald-950/30 border border-emerald-900/50 p-2.5 rounded text-xs text-emerald-300 flex items-center justify-between">
                <div>
                  Decision Recorded: <strong>{currentFinding.humanDecision}</strong> by{' '}
                  {currentFinding.humanDecisionBy || 'admin'}
                </div>
                <span className="text-gray-400 text-[10px]">
                  {currentFinding.humanDecisionAt
                    ? new Date(currentFinding.humanDecisionAt).toLocaleString()
                    : ''}
                </span>
              </div>
            )}

            <div className="space-y-2">
              <textarea
                value={notes}
                onChange={(e) => setNotes(e.target.value)}
                placeholder="Enter justification or audit review notes..."
                className="w-full bg-gray-900 text-xs text-white border border-gray-800 rounded-lg p-2.5 focus:outline-none focus:border-blue-500"
                rows={2}
              />
              <div className="flex flex-wrap gap-2">
                <button
                  onClick={() => handleHumanDecision('ACCEPTED', 'RESOLVED')}
                  disabled={isSubmittingDecision}
                  className="bg-emerald-600 hover:bg-emerald-700 text-white text-xs px-3 py-1.5 rounded-lg flex items-center gap-1 font-medium transition-colors"
                >
                  <CheckCircle size={14} /> Accept & Mark Resolved
                </button>
                <button
                  onClick={() => handleHumanDecision('REJECTED', 'FALSE_POSITIVE')}
                  disabled={isSubmittingDecision}
                  className="bg-red-600 hover:bg-red-700 text-white text-xs px-3 py-1.5 rounded-lg flex items-center gap-1 font-medium transition-colors"
                >
                  <XCircle size={14} /> Mark False Positive
                </button>
                <button
                  onClick={() => handleHumanDecision('MODIFIED', 'TRIAGED')}
                  disabled={isSubmittingDecision}
                  className="bg-purple-600 hover:bg-purple-700 text-white text-xs px-3 py-1.5 rounded-lg flex items-center gap-1 font-medium transition-colors"
                >
                  <Edit3 size={14} /> Request Re-Analysis
                </button>
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
