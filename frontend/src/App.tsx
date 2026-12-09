import { useState, useEffect } from 'react';
import Sidebar, { type NavTab } from './components/Sidebar';
import Dashboard from './components/Dashboard';
import FindingsList from './components/FindingsList';
import KnowledgeBase from './components/KnowledgeBase';
import EvaluationView from './components/EvaluationView';
import SettingsView from './components/SettingsView';
import Chat from './components/Chat';
import MetadataPanel from './components/MetadataPanel';
import type { Conversation, InferenceLog } from './types';
import { api } from './api';
import { Toaster } from 'sonner';

import { Menu, Info, X, LogOut, ShieldCheck } from 'lucide-react';

const PROVIDER_MODELS = {
  groq: ['openai/gpt-oss-120b', 'qwen/qwen3.6-27b', 'groq/compound', 'llama-3.3-70b-versatile'],
  gemini: ['gemini-2.0-flash', 'gemini-2.5-flash'],
  openai: ['gpt-4o-mini', 'gpt-4o', 'gpt-4-turbo', 'gpt-3.5-turbo'],
  anthropic: ['claude-3-5-sonnet-20240620', 'claude-3-haiku-20240307', 'claude-3-opus-20240229']
};

function Login({ onLogin }: { onLogin: () => void }) {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');

  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await api.login(username, password);
      onLogin();
    } catch (err) {
      setError('Invalid credentials');
    }
  };

  return (
    <div className="flex items-center justify-center h-screen bg-black w-full">
      <form onSubmit={handleLogin} className="bg-gray-900 p-8 rounded-xl shadow-2xl w-96 border border-gray-800 space-y-4">
        <div className="flex justify-center mb-2">
          <div className="bg-blue-600/20 p-3 rounded-full border border-blue-500/30 text-blue-400">
            <ShieldCheck size={32} />
          </div>
        </div>
        <h2 className="text-xl text-white font-bold text-center">AI Product Security Copilot</h2>
        <p className="text-xs text-gray-400 text-center">Enter your security credentials to access dashboard</p>

        {error && <div className="bg-red-500/20 border border-red-500/30 text-red-400 p-2 text-xs rounded text-center font-mono">{error}</div>}
        
        <div>
          <label className="text-xs text-gray-400 block mb-1">Username</label>
          <input 
            className="w-full bg-gray-950 text-white border border-gray-800 rounded p-2 text-xs focus:outline-none focus:border-blue-500" 
            type="text" 
            placeholder="admin" 
            value={username} 
            onChange={e => setUsername(e.target.value)} 
          />
        </div>

        <div>
          <label className="text-xs text-gray-400 block mb-1">Password</label>
          <input 
            className="w-full bg-gray-950 text-white border border-gray-800 rounded p-2 text-xs focus:outline-none focus:border-blue-500" 
            type="password" 
            placeholder="••••••••" 
            value={password} 
            onChange={e => setPassword(e.target.value)} 
          />
        </div>

        <button type="submit" className="w-full bg-blue-600 hover:bg-blue-700 text-white font-medium py-2 rounded text-xs transition-colors">
          Authenticate Session
        </button>
      </form>
    </div>
  );
}

function App() {
  const [activeTab, setActiveTab] = useState<NavTab>('dashboard');
  const [selectedFindingId, setSelectedFindingId] = useState<string | null>(null);

  const [isSidebarOpen, setIsSidebarOpen] = useState(false);
  const [isMetadataOpen, setIsMetadataOpen] = useState(false);

  const [isAuthenticated, setIsAuthenticated] = useState(false);
  const [isCheckingAuth, setIsCheckingAuth] = useState(true);

  const [conversations, setConversations] = useState<Conversation[]>([]);
  const [activeId, setActiveId] = useState<string | null>(null);
  const [convPage, setConvPage] = useState(1);
  const [convPageSize, setConvPageSize] = useState(20);
  const [convTotal, setConvTotal] = useState(0);
  const [searchQuery, setSearchQuery] = useState('');

  const [logs, setLogs] = useState<InferenceLog[]>([]);
  const [logsPage, setLogsPage] = useState(1);
  const [logsPageSize, setLogsPageSize] = useState(20);
  const [logsTotal, setLogsTotal] = useState(0);
  const [ingestMetrics, setIngestMetrics] = useState<any>(null);

  const [provider, setProvider] = useState<keyof typeof PROVIDER_MODELS>('groq');
  const [model, setModel] = useState(PROVIDER_MODELS['groq'][0]);
  const [newChatCounter, setNewChatCounter] = useState(0);

  const checkAuth = async () => {
    try {
      await api.getMe();
      setIsAuthenticated(true);
      loadConversations();
      loadLogs();
      loadMetrics();
    } catch (err) {
      setIsAuthenticated(false);
    } finally {
      setIsCheckingAuth(false);
    }
  };

  const loadConversations = async (q = searchQuery) => {
    try {
      const res = await api.getConversations(q, convPage, convPageSize);
      setConversations(res.data);
      setConvTotal(res.total);
    } catch (err) {
      console.error(err);
    }
  };

  const loadLogs = async () => {
    try {
      const res = await api.getLogs(undefined, logsPage, logsPageSize);
      setLogs(res.data);
      setLogsTotal(res.total);
    } catch (err) {
      console.error(err);
    }
  };

  const loadMetrics = async () => {
    try {
      const data = await api.getIngestMetrics();
      setIngestMetrics(data);
    } catch (err) {
      console.error(err);
    }
  };

  useEffect(() => {
    checkAuth();
  }, []);

  useEffect(() => {
    if (isAuthenticated) loadConversations(searchQuery);
  }, [convPage, convPageSize, searchQuery, isAuthenticated]);

  useEffect(() => {
    if (isAuthenticated) loadLogs();
  }, [logsPage, logsPageSize, isAuthenticated]);

  const handleNavigateToFinding = (id: string) => {
    setSelectedFindingId(id);
    setActiveTab('findings');
  };

  if (isCheckingAuth) return <div className="flex h-screen bg-black items-center justify-center text-white text-sm">Initializing Security Copilot...</div>;
  if (!isAuthenticated) return <Login onLogin={() => { setIsAuthenticated(true); loadConversations(); }} />;

  return (
    <div className="flex h-screen bg-black overflow-hidden font-sans relative">
      <Toaster theme="dark" position="top-right" />
      
      {/* Mobile Sidebar Overlay */}
      {isSidebarOpen && (
        <div className="fixed inset-0 bg-black/60 z-40 md:hidden" onClick={() => setIsSidebarOpen(false)} />
      )}
      
      {/* Sidebar Navigation */}
      <div className={`fixed inset-y-0 left-0 z-50 transform transition-transform duration-300 md:relative md:translate-x-0 ${isSidebarOpen ? 'translate-x-0' : '-translate-x-full'}`}>
        <Sidebar
          activeTab={activeTab}
          onTabChange={(tab) => {
            setActiveTab(tab);
            setIsSidebarOpen(false);
          }}
          conversations={conversations}
          activeId={activeId}
          onSearch={(q) => { setSearchQuery(q); setConvPage(1); }}
          onSelect={(id) => {
            if (id === null) setNewChatCounter(c => c + 1);
            setActiveId(id);
            setActiveTab('copilot');
            setIsSidebarOpen(false);
          }}
          onDelete={async (id) => {
            await api.deleteConversation(id);
            if (activeId === id) setActiveId(null);
            loadConversations(searchQuery);
          }}
          page={convPage}
          pageSize={convPageSize}
          total={convTotal}
          onPageChange={setConvPage}
          onPageSizeChange={setConvPageSize}
          onToggleTelemetry={() => setIsMetadataOpen(o => !o)}
          isTelemetryOpen={isMetadataOpen}
        />
        {isSidebarOpen && (
          <button className="absolute top-3 -right-12 text-gray-300 hover:text-white md:hidden bg-gray-800 rounded-full p-1.5 border border-gray-700" onClick={() => setIsSidebarOpen(false)}>
            <X size={20} />
          </button>
        )}
      </div>

      {/* Main Content Area */}
      <div className="flex-1 flex flex-col bg-gray-950 min-w-0 h-full">
        {/* Top Header Bar */}
        <div className="flex justify-between items-center p-3 bg-gray-900 border-b border-gray-800 shrink-0">
          <div className="flex items-center gap-2">
            <button className="md:hidden text-gray-300 hover:text-white" onClick={() => setIsSidebarOpen(true)}>
              <Menu size={22} />
            </button>
            <span className="text-xs font-mono text-gray-400 capitalize hidden sm:inline">
              Active View: <strong className="text-white">{activeTab}</strong>
            </span>
          </div>

          <div className="flex items-center gap-2">
            <select 
              className="bg-gray-950 text-white px-2.5 py-1.5 rounded-lg text-xs border border-gray-800 focus:outline-none" 
              value={provider} 
              onChange={(e) => {
                const newProvider = e.target.value as keyof typeof PROVIDER_MODELS;
                setProvider(newProvider);
                setModel(PROVIDER_MODELS[newProvider][0]);
              }}
            >
              <option value="groq">Groq</option>
              <option value="gemini">Gemini</option>
              <option value="openai">OpenAI</option>
              <option value="anthropic">Anthropic</option>
            </select>

            <select 
              className="bg-gray-950 text-white px-2.5 py-1.5 rounded-lg text-xs border border-gray-800 focus:outline-none font-mono" 
              value={model} 
              onChange={(e) => setModel(e.target.value)}
            >
              {PROVIDER_MODELS[provider].map(m => (
                <option key={m} value={m}>{m}</option>
              ))}
            </select>

            <button 
              onClick={() => { api.logout(); setIsAuthenticated(false); setConversations([]); setLogs([]); setActiveId(null); }}
              className="bg-red-600/20 hover:bg-red-600/30 text-red-400 border border-red-500/30 px-3 py-1.5 rounded-lg text-xs transition-colors font-medium flex items-center gap-1"
              title="Logout"
            >
              <LogOut size={14} />
              <span className="hidden md:inline">Sign Out</span>
            </button>

            <button className="text-gray-400 hover:text-white ml-1" onClick={() => setIsMetadataOpen(o => !o)} title="Toggle Telemetry">
              <Info size={20} />
            </button>
          </div>
        </div>

        {/* Tab View Renderer */}
        <div className="flex-1 overflow-hidden relative">
          {activeTab === 'dashboard' && (
            <Dashboard onNavigateToFinding={handleNavigateToFinding} />
          )}

          {activeTab === 'findings' && (
            <FindingsList initialSelectedId={selectedFindingId} />
          )}

          {activeTab === 'knowledge' && (
            <KnowledgeBase />
          )}

          {activeTab === 'copilot' && (
            <Chat
              key={activeId || `new-${newChatCounter}`}
              activeId={activeId}
              onConversationCreated={(id) => {
                setActiveId(id);
                loadConversations(searchQuery);
              }}
              onNewLog={loadLogs}
              provider={provider}
              model={model}
            />
          )}

          {activeTab === 'evaluation' && (
            <EvaluationView />
          )}

          {activeTab === 'settings' && (
            <SettingsView
              provider={provider}
              model={model}
              onProviderChange={setProvider}
              onModelChange={setModel}
            />
          )}
        </div>
      </div>

      {/* Metadata Panel Overlay / Container */}
      {isMetadataOpen && (
        <div className="fixed inset-0 bg-black/60 z-40 xl:hidden" onClick={() => setIsMetadataOpen(false)} />
      )}

      {isMetadataOpen && (
        <div className="fixed inset-y-0 right-0 z-50 xl:relative xl:z-auto border-l border-gray-800">
          <MetadataPanel 
            logs={logs} 
            page={logsPage}
            pageSize={logsPageSize}
            total={logsTotal}
            onPageChange={setLogsPage}
            onPageSizeChange={setLogsPageSize}
            ingestMetrics={ingestMetrics}
          />
        </div>
      )}
    </div>
  );
}

export default App;
