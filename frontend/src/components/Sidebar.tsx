import { useState, useEffect } from 'react';
import type { Conversation } from '../types';
import { PlusCircle, MessageSquare, Trash2, Search, LayoutDashboard, ShieldAlert, BookOpen, Bot, Target, Settings, Activity } from 'lucide-react';
import { format } from 'date-fns';

export type NavTab = 'dashboard' | 'findings' | 'knowledge' | 'copilot' | 'evaluation' | 'settings';

interface SidebarProps {
  activeTab: NavTab;
  onTabChange: (tab: NavTab) => void;
  conversations: Conversation[];
  activeId: string | null;
  onSearch: (q: string) => void;
  onSelect: (id: string | null) => void;
  onDelete: (id: string) => void;
  page: number;
  pageSize: number;
  total: number;
  onPageChange: (p: number) => void;
  onPageSizeChange: (s: number) => void;
  onToggleTelemetry: () => void;
  isTelemetryOpen: boolean;
}

export default function Sidebar({
  activeTab,
  onTabChange,
  conversations,
  activeId,
  onSearch,
  onSelect,
  onDelete,
  page: _page,
  pageSize: _pageSize,
  total: _total,
  onPageChange: _onPageChange,
  onPageSizeChange: _onPageSizeChange,
  onToggleTelemetry,
  isTelemetryOpen


}: SidebarProps) {
  const [search, setSearch] = useState('');

  useEffect(() => {
    const timeout = setTimeout(() => {
      onSearch(search);
    }, 300);
    return () => clearTimeout(timeout);
  }, [search]);

  return (
    <div className="w-64 bg-gray-900 text-white flex flex-col h-full border-r border-gray-800 shrink-0">
      {/* Brand Header */}
      <div className="p-4 border-b border-gray-800">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2">
            <div className="bg-blue-600 p-1.5 rounded-lg text-white font-bold">
              <ShieldAlert size={20} />
            </div>
            <div>
              <h1 className="text-base font-bold bg-gradient-to-r from-blue-400 to-purple-400 bg-clip-text text-transparent">
                Security Copilot
              </h1>
              <div className="text-[10px] text-gray-400">Enterprise AI Product Security</div>
            </div>
          </div>
        </div>
      </div>

      {/* Main Navigation Menu */}
      <div className="p-3 border-b border-gray-800 space-y-1">
        <button
          onClick={() => onTabChange('dashboard')}
          className={`w-full flex items-center gap-3 px-3 py-2 rounded-lg text-xs font-medium transition-colors ${
            activeTab === 'dashboard' ? 'bg-blue-600/20 text-blue-400 border border-blue-500/30' : 'text-gray-300 hover:bg-gray-800'
          }`}
        >
          <LayoutDashboard size={16} /> Dashboard
        </button>

        <button
          onClick={() => onTabChange('findings')}
          className={`w-full flex items-center gap-3 px-3 py-2 rounded-lg text-xs font-medium transition-colors ${
            activeTab === 'findings' ? 'bg-blue-600/20 text-blue-400 border border-blue-500/30' : 'text-gray-300 hover:bg-gray-800'
          }`}
        >
          <ShieldAlert size={16} /> Security Findings
        </button>

        <button
          onClick={() => onTabChange('knowledge')}
          className={`w-full flex items-center gap-3 px-3 py-2 rounded-lg text-xs font-medium transition-colors ${
            activeTab === 'knowledge' ? 'bg-purple-600/20 text-purple-400 border border-purple-500/30' : 'text-gray-300 hover:bg-gray-800'
          }`}
        >
          <BookOpen size={16} /> Knowledge Base
        </button>

        <button
          onClick={() => onTabChange('copilot')}
          className={`w-full flex items-center gap-3 px-3 py-2 rounded-lg text-xs font-medium transition-colors ${
            activeTab === 'copilot' ? 'bg-blue-600/20 text-blue-400 border border-blue-500/30' : 'text-gray-300 hover:bg-gray-800'
          }`}
        >
          <Bot size={16} /> Security Copilot
        </button>

        <button
          onClick={() => onTabChange('evaluation')}
          className={`w-full flex items-center gap-3 px-3 py-2 rounded-lg text-xs font-medium transition-colors ${
            activeTab === 'evaluation' ? 'bg-emerald-600/20 text-emerald-400 border border-emerald-500/30' : 'text-gray-300 hover:bg-gray-800'
          }`}
        >
          <Target size={16} /> RAG Evaluation
        </button>

        <button
          onClick={() => onTabChange('settings')}
          className={`w-full flex items-center gap-3 px-3 py-2 rounded-lg text-xs font-medium transition-colors ${
            activeTab === 'settings' ? 'bg-gray-800 text-white' : 'text-gray-300 hover:bg-gray-800'
          }`}
        >
          <Settings size={16} /> Settings
        </button>
      </div>

      {/* Copilot Threads List (Only shown when activeTab === 'copilot') */}
      {activeTab === 'copilot' ? (
        <div className="flex-1 flex flex-col min-h-0">
          <div className="p-3 border-b border-gray-800/80 space-y-2">
            <button
              onClick={() => onSelect(null)}
              className="w-full flex items-center justify-center gap-2 bg-blue-600 hover:bg-blue-700 text-white py-1.5 px-3 rounded-lg text-xs font-medium transition-colors"
            >
              <PlusCircle size={14} /> New Security Thread
            </button>
            <div className="relative">
              <Search size={14} className="absolute left-2.5 top-2 text-gray-500" />
              <input
                type="text"
                placeholder="Search copilot chats..."
                value={search}
                onChange={e => setSearch(e.target.value)}
                className="w-full bg-gray-950 text-xs text-white rounded-lg pl-8 pr-2 py-1.5 border border-gray-800 focus:outline-none focus:border-blue-500"
              />
            </div>
          </div>

          <div className="flex-1 overflow-y-auto p-2 space-y-1">
            {conversations.map((conv) => (
              <div
                key={conv.id}
                className={`group flex items-center justify-between p-2.5 rounded-lg cursor-pointer transition-colors text-xs ${
                  activeId === conv.id ? 'bg-gray-800 text-white font-medium' : 'text-gray-400 hover:bg-gray-800/50 hover:text-gray-200'
                }`}
                onClick={() => onSelect(conv.id)}
              >
                <div className="flex items-center gap-2.5 overflow-hidden">
                  <MessageSquare size={14} className="shrink-0 text-blue-400" />
                  <div className="flex flex-col overflow-hidden">
                    <span className="truncate">{conv.title}</span>
                    <span className="text-[10px] text-gray-500">{format(new Date(conv.updatedAt), 'MMM d, h:mm a')}</span>
                  </div>
                </div>

                <button
                  onClick={(e) => {
                    e.stopPropagation();
                    onDelete(conv.id);
                  }}
                  className="opacity-0 group-hover:opacity-100 p-1 hover:text-red-400 transition-all"
                  title="Delete conversation"
                >
                  <Trash2 size={14} />
                </button>
              </div>
            ))}
          </div>
        </div>
      ) : (
        <div className="flex-1 p-4 text-xs text-gray-500 italic flex items-center justify-center text-center">
          Navigate sections using the primary menu above.
        </div>
      )}

      {/* Footer Controls */}
      <div className="p-3 border-t border-gray-800 bg-gray-950 flex justify-between items-center text-xs">
        <button
          onClick={onToggleTelemetry}
          className={`flex items-center gap-1.5 px-2.5 py-1 rounded text-xs transition-colors ${
            isTelemetryOpen ? 'bg-purple-600/30 text-purple-300 border border-purple-500/40' : 'text-gray-400 hover:text-white bg-gray-900'
          }`}
        >
          <Activity size={14} /> Telemetry
        </button>
      </div>
    </div>
  );
}
