import React, { useState, useEffect } from 'react';
import ReactMarkdown from 'react-markdown';
import { Prism as SyntaxHighlighter } from 'react-syntax-highlighter';
import { oneDark } from 'react-syntax-highlighter/dist/esm/styles/prism';
import './App.css';

// Types
interface ChatMessage {
  role: 'user' | 'assistant';
  content: string;
  timestamp: string;
  findings_count?: number;
  tools_used?: string[];
  execution_time?: number;
  error?: boolean;
  analysis_data?: SecurityAnalysisResult;
}

interface SecurityAnalysisResult {
  analysis_summary: string;
  findings: SecurityFinding[];
  recommendations: string[];
  risk_level: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  raw_output?: string;
}

interface SecurityFinding {
  category: string;
  severity: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  finding: string;
  details: any;
  remediation?: string;
}

interface HealthStatus {
  status: string;
  analyzer_ready: boolean;
  api_key_configured: boolean;
  active_connections?: number;
  total_connections?: number;
}

interface SSHConnection {
  id: string;
  name: string;
  host: string;
  port: number;
  username: string;
  active: boolean;
  lastTested?: string;
  testResult?: 'success' | 'failed' | 'error';
  connectedAs?: string;
}

interface NewConnection {
  host: string;
  port: number;
  username: string;
  password: string;
  name: string;
  private_key_path?: string;
  private_key_passphrase?: string;
}

const API_BASE = 'http://localhost:8000';

function App() {
  const [messages, setMessages] = useState<ChatMessage[]>([]);
  const [inputValue, setInputValue] = useState('');
  const [isLoading, setIsLoading] = useState(false);
  const [healthStatus, setHealthStatus] = useState<HealthStatus | null>(null);
  const [sessionId, setSessionId] = useState<string | null>(null);
  
  // SSH Connection management states
  const [connections, setConnections] = useState<SSHConnection[]>([]);
  const [selectedTarget, setSelectedTarget] = useState<string>('');
  const [showConnectionModal, setShowConnectionModal] = useState(false);
  const [showConnectionsPanel, setShowConnectionsPanel] = useState(false);
  const [newConnection, setNewConnection] = useState<NewConnection>({
    host: '',
    port: 22,
    username: '',
    password: '',
    name: '',
    private_key_path: '',
    private_key_passphrase: ''
  });
  const [usePrivateKey, setUsePrivateKey] = useState(false);

  // Check health and load connections on component mount
  useEffect(() => {
    checkHealth();
    loadConnections();
  }, []);

  const clearSession = () => {
    setSessionId(null);
    setMessages([]);
    console.log('🗑️ Session cleared');
  };

  const checkHealth = async () => {
    try {
      const response = await fetch(`${API_BASE}/health`);
      const data = await response.json();
      setHealthStatus(data);
    } catch (error) {
      console.error('Health check failed:', error);
      setHealthStatus({
        status: 'error',
        analyzer_ready: false,
        api_key_configured: false
      });
    }
  };

  const loadConnections = async () => {
    try {
      // First try to load from local storage
      const savedConnections = localStorage.getItem('nixprobe_connections');
      if (savedConnections) {
        let parsed = JSON.parse(savedConnections);
        
        // Migrate old connection IDs to new format if needed
        const migratedConnections = parsed.map((conn: SSHConnection) => {
          // Check if connection uses old ID format (contains underscores and timestamp)
          if (conn.id.includes('_') && /\d{13}$/.test(conn.id)) {
            // Migrate to new format: username@host:port
            const newId = `${conn.username}@${conn.host}:${conn.port}`;
            console.log(`🔄 Migrating connection ID: ${conn.id} → ${newId}`);
            return { ...conn, id: newId };
          }
          return conn;
        });
        
        // Save migrated connections back to localStorage if any changes were made
        const needsMigration = migratedConnections.some((conn: SSHConnection, index: number) => 
          conn.id !== parsed[index].id
        );
        if (needsMigration) {
          localStorage.setItem('nixprobe_connections', JSON.stringify(migratedConnections));
          console.log('✅ Connection IDs migrated to new format');
        }
        
        setConnections(migratedConnections);
        
        // Set first connection as default target if none selected
        if (!selectedTarget && migratedConnections.length > 0) {
          setSelectedTarget(migratedConnections[0].id);
        }
      }
      
      // Also try to load from backend (for backup/sync)
      const response = await fetch(`${API_BASE}/connections`);
      const data = await response.json();
      
      if (data.connections && data.connections.length > 0) {
        // Merge with local storage, prioritizing local storage
        const backendConnections = data.connections;
        const localConnections = savedConnections ? JSON.parse(savedConnections) : [];
        
        // Create a map to avoid duplicates (by host+username combination)
        const connectionMap = new Map();
        
        // Add local connections first
        localConnections.forEach((conn: SSHConnection) => {
          connectionMap.set(`${conn.host}:${conn.username}`, conn);
        });
        
        // Add backend connections if not already present
        backendConnections.forEach((conn: SSHConnection) => {
          const key = `${conn.host}:${conn.username}`;
          if (!connectionMap.has(key)) {
            connectionMap.set(key, conn);
          }
        });
        
        const mergedConnections = Array.from(connectionMap.values());
        setConnections(mergedConnections);
        
        // Save merged connections to local storage
        localStorage.setItem('nixprobe_connections', JSON.stringify(mergedConnections));
      }
      
    } catch (error) {
      console.error('Failed to load connections:', error);
      // Fallback to local storage only
      const savedConnections = localStorage.getItem('nixprobe_connections');
      if (savedConnections) {
        const parsed = JSON.parse(savedConnections);
        setConnections(parsed);
      }
    }
  };

  const addConnection = async () => {
    try {
      const connectionData = usePrivateKey ? {
        ...newConnection,
        password: '', // Clear password when using key
      } : {
        ...newConnection,
        private_key_path: '', // Clear key path when using password
        private_key_passphrase: ''
      };

      // Generate connection ID that matches backend format: username@host:port
      const connectionId = `${connectionData.username}@${connectionData.host}:${connectionData.port}`;
      const newConnectionWithId: SSHConnection = {
        id: connectionId,
        name: connectionData.name || `${connectionData.username}@${connectionData.host}`,
        host: connectionData.host,
        port: connectionData.port,
        username: connectionData.username,
        active: false
      };

      // Add to local storage immediately
      const updatedConnections = [...connections, newConnectionWithId];
      setConnections(updatedConnections);
      localStorage.setItem('nixprobe_connections', JSON.stringify(updatedConnections));

      // Try to add to backend (optional)
      try {
        const response = await fetch(`${API_BASE}/connections`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
          },
          body: JSON.stringify(connectionData)
        });
        
        const result = await response.json();
        if (result.success) {
          console.log('✅ Connection also saved to backend');
        }
      } catch (backendError) {
        console.warn('⚠️ Failed to save to backend, but saved locally:', backendError);
      }

      setShowConnectionModal(false);
      // Reset form
      setNewConnection({
        host: '',
        port: 22,
        username: '',
        password: '',
        name: '',
        private_key_path: '',
        private_key_passphrase: ''
      });
      setUsePrivateKey(false);
      
      alert('✅ Connection saved successfully!');
      
    } catch (error) {
      console.error('Failed to add connection:', error);
      alert('Failed to add connection. Please check your input.');
    }
  };

  const [testingConnections, setTestingConnections] = useState<Set<string>>(new Set());
  const [notifications, setNotifications] = useState<Array<{id: string, message: string, type: 'success' | 'error' | 'info'}>>([]);

  const addNotification = (message: string, type: 'success' | 'error' | 'info' = 'info') => {
    const id = Date.now().toString();
    setNotifications(prev => [...prev, {id, message, type}]);
    
    // Auto-remove after 4 seconds
    setTimeout(() => {
      setNotifications(prev => prev.filter(n => n.id !== id));
    }, 4000);
  };

  const testConnection = async (connectionId: string) => {
    const connection = connections.find(c => c.id === connectionId);
    if (!connection) return;

    // Add to testing set to show loading state
    setTestingConnections(prev => new Set(prev).add(connectionId));

    try {
      const response = await fetch(`${API_BASE}/connections/${encodeURIComponent(connectionId)}/test`, {
        method: 'POST'
      });
      const result = await response.json();
      
      // Update connection status
      const updatedConnections = connections.map(c => 
        c.id === connectionId ? { 
          ...c, 
          active: result.success,
          lastTested: new Date().toISOString(),
          testResult: (result.success ? 'success' : 'failed') as 'success' | 'failed' | 'error',
          connectedAs: result.connected_as || connection.username
        } : c
      );
      
      setConnections(updatedConnections);
      localStorage.setItem('nixprobe_connections', JSON.stringify(updatedConnections));
      
      // Show success/error message
      if (result.success) {
        addNotification(`✅ ${connection.name}: Connection successful!`, 'success');
      } else {
        addNotification(`❌ ${connection.name}: ${result.error || 'Connection failed'}`, 'error');
      }
    } catch (error) {
      console.error('Connection test failed:', error);
      addNotification(`❌ ${connection.name}: Network error. Check if backend is running.`, 'error');
      
      // Update connection status to show it failed
      const updatedConnections = connections.map(c => 
        c.id === connectionId ? { 
          ...c, 
          active: false,
          lastTested: new Date().toISOString(),
          testResult: 'error' as 'success' | 'failed' | 'error'
        } : c
      );
      setConnections(updatedConnections);
      localStorage.setItem('nixprobe_connections', JSON.stringify(updatedConnections));
    } finally {
      // Remove from testing set
      setTestingConnections(prev => {
        const newSet = new Set(prev);
        newSet.delete(connectionId);
        return newSet;
      });
    }
  };

  const deleteConnection = (connectionId: string) => {
    const connection = connections.find(c => c.id === connectionId);
    if (!connection) return;
    
    if (!confirm(`Are you sure you want to delete "${connection.name}" (${connection.username}@${connection.host})?\n\nThis action cannot be undone.`)) return;
    
    const updatedConnections = connections.filter(c => c.id !== connectionId);
    setConnections(updatedConnections);
    localStorage.setItem('nixprobe_connections', JSON.stringify(updatedConnections));
    
    addNotification(`🗑️ Deleted connection: ${connection.name}`, 'info');
    
    // Clear selection if deleted connection was selected
    if (selectedTarget === connectionId) {
      setSelectedTarget(updatedConnections.length > 0 ? updatedConnections[0].id : '');
    }
    
    // Also try to delete from backend (optional)
    try {
      fetch(`${API_BASE}/connections/${encodeURIComponent(connectionId)}`, {
        method: 'DELETE'
      }).catch(err => console.warn('Failed to delete from backend:', err));
    } catch (error) {
      console.warn('Failed to delete from backend:', error);
    }
  };

  const testAllConnections = async () => {
    if (connections.length === 0) {
      addNotification('No connections to test', 'info');
      return;
    }
    
    addNotification(`🔄 Testing ${connections.length} connections...`, 'info');
    
    try {
      const testPromises = connections.map(conn => testConnection(conn.id));
      await Promise.all(testPromises);
      
      const successCount = connections.filter(c => c.active).length;
      addNotification(`✅ Connection testing complete: ${successCount}/${connections.length} successful`, 'success');
    } catch (error) {
      addNotification('❌ Error during connection testing', 'error');
    }
  };

  // Auto-test connections on load
  useEffect(() => {
    if (connections.length > 0 && healthStatus?.status === 'healthy') {
      // Auto-test connections after a short delay
      const timer = setTimeout(() => {
        testAllConnections();
      }, 1000);
      return () => clearTimeout(timer);
    }
  }, [connections.length, healthStatus?.status]);

  const handleScenarioClick = (scenario: string) => {
    setInputValue(scenario);
    sendMessage(scenario);
  };

  const sendMessage = async (customMessage?: string) => {
    const messageText = customMessage || inputValue;
    if (!messageText.trim() || isLoading) return;

    const userMessage: ChatMessage = {
      role: 'user',
      content: messageText,
      timestamp: new Date().toISOString()
    };

    setMessages(prev => [...prev, userMessage]);
    if (!customMessage) setInputValue('');
    setIsLoading(true);

    try {
      const startTime = Date.now();
      
      // Prepare request body with session management
      const requestBody: any = {
        query: messageText,
        target_id: selectedTarget || undefined,
        format: 'json'
      };
      
      // Include session_id if we have one (for conversation continuity)
      if (sessionId) {
        requestBody.session_id = sessionId;
      }
      
      const response = await fetch(`${API_BASE}/chat`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(requestBody)
      });

      const result = await response.json();
      const executionTime = (Date.now() - startTime) / 1000;
      
      // Extract and store session_id from response for future requests
      if (result.data?.session_id && !sessionId) {
        setSessionId(result.data.session_id);
        console.log('🆔 Session ID set:', result.data.session_id);
      }

      if (result.success) {
        let content = '';
        
        // Check if it's a conversational response
        if (result.response) {
          content = result.response;
        } else {
          // Security analysis response
          const analysisData = result.data || result;
          
          // Create formatted content from analysis data
          content = `📋 **${result.analysis_summary || analysisData.analysis_summary || 'Security Analysis'}**\n\n`;
          
          if (result.risk_level || analysisData.risk_level) {
            const riskLevel = result.risk_level || analysisData.risk_level;
            const riskEmojiMap: Record<string, string> = {
              'LOW': '🟢',
              'MEDIUM': '🟡', 
              'HIGH': '🟠',
              'CRITICAL': '🔴',
              'INFO': 'ℹ️'
            };
            const riskEmoji = riskEmojiMap[riskLevel] || '⚪';
            content += `${riskEmoji} **Risk Level:** ${riskLevel}\n\n`;
          }
        
          if (analysisData.findings && analysisData.findings.length > 0) {
          content += `🔍 **Security Findings:**\n`;
          analysisData.findings.forEach((finding: any, index: number) => {
            const severityEmojiMap: Record<string, string> = {
              'LOW': '🟢',
              'MEDIUM': '🟡',
              'HIGH': '🟠', 
              'CRITICAL': '🔴'
            };
            const severityEmoji = severityEmojiMap[finding.severity] || '⚪';
            
            content += `${index + 1}. [${finding.category}] ${severityEmoji} ${finding.severity}\n`;
            content += `   ${finding.finding}\n`;
            if (finding.remediation) {
              content += `   💡 **Remediation:** ${finding.remediation}\n`;
            }
            content += '\n';
          });
          }
        
          if (analysisData.recommendations && analysisData.recommendations.length > 0) {
            content += `💡 **Recommendations:**\n`;
            analysisData.recommendations.forEach((rec: string, index: number) => {
              content += `${index + 1}. ${rec}\n`;
            });
          }
        }

        const assistantMessage: ChatMessage = {
          role: 'assistant',
          content: content,
          timestamp: new Date().toISOString(),
          findings_count: result.findings?.length || 0,
          execution_time: executionTime,
          analysis_data: result.data || result
        };
        
        setMessages(prev => [...prev, assistantMessage]);
      } else {
        // Handle error response
        const errorMessage: ChatMessage = {
          role: 'assistant',
          content: `❌ Analysis failed: ${result.error || 'Unknown error occurred'}`,
          timestamp: new Date().toISOString(),
          error: true
        };
        setMessages(prev => [...prev, errorMessage]);
      }
    } catch (error) {
      console.error('Analysis request failed:', error);
      const errorMessage: ChatMessage = {
        role: 'assistant',
        content: 'Sorry, I encountered an error processing your request. Please make sure the backend server is running.',
        timestamp: new Date().toISOString(),
        error: true
      };
      setMessages(prev => [...prev, errorMessage]);
    } finally {
      setIsLoading(false);
    }
  };

  const handleKeyPress = (e: React.KeyboardEvent) => {
    if (e.key === 'Enter' && !e.shiftKey) {
      e.preventDefault();
      sendMessage();
    }
  };

  // Markdown components for syntax highlighting
  const markdownComponents = {
    code({ node, inline, className, children, ...props }: any) {
      const match = /language-(\w+)/.exec(className || '');
      return !inline && match ? (
        <SyntaxHighlighter
          style={oneDark}
          language={match[1]}
          PreTag="div"
          {...props}
        >
          {String(children).replace(/\n$/, '')}
        </SyntaxHighlighter>
      ) : (
        <code className={className} {...props}>
          {children}
        </code>
      );
    }
  };

  return (
    <div className="app">
      {/* Compact Header */}
      <header className="compact-header">
        <div className="header-left">
          <div className="logo">
            <svg viewBox="0 0 24 24" fill="none">
              <path d="M12 2L2 7L12 12L22 7L12 2Z" stroke="currentColor" strokeWidth="2"/>
              <path d="M2 17L12 22L22 17" stroke="currentColor" strokeWidth="2"/>
              <path d="M2 12L12 17L22 12" stroke="currentColor" strokeWidth="2"/>
            </svg>
            <span>NixProbe</span>
          </div>
        </div>

        <div className="header-center">
          <select 
            value={selectedTarget} 
            onChange={(e) => setSelectedTarget(e.target.value)}
            className="target-select-compact"
            disabled={connections.length === 0}
          >
            <option value="">Select Target</option>
            {connections.map((conn) => (
              <option key={conn.id} value={conn.id}>
                {conn.name} ({conn.username}@{conn.host})
              </option>
            ))}
          </select>
        </div>

        <div className="header-right">
          <div className="status-compact">
            <div className={`status-dot ${healthStatus?.status === 'healthy' ? 'green' : 'red'}`}></div>
            <span>
              {connections.length === 0 
                ? 'No connections' 
                : `${connections.filter(c => c.active).length}/${connections.length} online`
              }
            </span>
          </div>
          
          <button 
            onClick={() => setShowConnectionsPanel(!showConnectionsPanel)} 
            className={`connections-toggle-btn ${showConnectionsPanel ? 'active' : ''}`}
            title="Manage Connections"
          >
            <svg viewBox="0 0 24 24" fill="none">
              <rect x="2" y="3" width="20" height="14" rx="2" ry="2" stroke="currentColor" strokeWidth="2"/>
              <line x1="8" y1="21" x2="16" y2="21" stroke="currentColor" strokeWidth="2"/>
              <line x1="12" y1="17" x2="12" y2="21" stroke="currentColor" strokeWidth="2"/>
            </svg>
          </button>

          <button onClick={() => setShowConnectionModal(true)} className="add-btn">
            <svg viewBox="0 0 24 24" fill="none">
              <line x1="12" y1="5" x2="12" y2="19" stroke="currentColor" strokeWidth="2"/>
              <line x1="5" y1="12" x2="19" y2="12" stroke="currentColor" strokeWidth="2"/>
            </svg>
          </button>

          {sessionId && (
            <button onClick={clearSession} className="clear-btn" title="Clear chat">
              <svg viewBox="0 0 24 24" fill="none">
                <polyline points="3,6 5,6 21,6" stroke="currentColor" strokeWidth="2"/>
                <path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6" stroke="currentColor" strokeWidth="2"/>
              </svg>
            </button>
          )}
        </div>
      </header>

      {/* Full Width Chat Layout */}
      <div className="chat-container">
        <div className="messages-wrapper">
          {messages.length === 0 && (
            <div className="welcome-screen">
              <div className="welcome-content">
                <div className="welcome-icon">
                  <svg viewBox="0 0 24 24" fill="none">
                    <path d="M12 2L2 7L12 12L22 7L12 2Z" stroke="currentColor" strokeWidth="2"/>
                    <path d="M2 17L12 22L22 17" stroke="currentColor" strokeWidth="2"/>
                    <path d="M2 12L12 17L22 12" stroke="currentColor" strokeWidth="2"/>
                  </svg>
                </div>
                <h2>Welcome to NixProbe</h2>
                <p>AI-powered Linux security analysis with conversation memory</p>
                <p className="subtitle">Choose from comprehensive security assessment scenarios or ask custom security questions</p>
                
                <div className="security-scenarios">
                  <h4>🛡️ Comprehensive Security Assessment Scenarios</h4>
                  <div className="scenarios-grid">
                    <button className="scenario-btn" onClick={() => handleScenarioClick("Perform comprehensive network security analysis including firewall rules, open ports, and running network services")}>
                      <svg viewBox="0 0 24 24" fill="none">
                        <path d="M16 3C19.866 3 23 6.134 23 10C23 13.866 19.866 17 16 17H8C4.134 17 1 13.866 1 10C1 6.134 4.134 3 8 3H16Z" stroke="currentColor" strokeWidth="2"/>
                        <circle cx="8" cy="10" r="2" fill="currentColor"/>
                        <circle cx="16" cy="10" r="2" fill="currentColor"/>
                      </svg>
                      <div>
                        <h5>Network Security</h5>
                        <p>Firewall, ports & services</p>
                      </div>
                    </button>
                    
                    <button className="scenario-btn" onClick={() => handleScenarioClick("Analyze user accounts, group memberships, SUID binaries and potential privilege escalation risks")}>
                      <svg viewBox="0 0 24 24" fill="none">
                        <path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2" stroke="currentColor" strokeWidth="2"/>
                        <circle cx="12" cy="7" r="4" stroke="currentColor" strokeWidth="2"/>
                      </svg>
                      <div>
                        <h5>User & Privileges</h5>
                        <p>SUID, sudo & escalation</p>
                      </div>
                    </button>
                    
                    <button className="scenario-btn" onClick={() => handleScenarioClick("Assess file system security, check for world-writable files, exposed SSH keys and sensitive data")}>
                      <svg viewBox="0 0 24 24" fill="none">
                        <path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z" stroke="currentColor" strokeWidth="2"/>
                        <polyline points="14,2 14,8 20,8" stroke="currentColor" strokeWidth="2"/>
                      </svg>
                      <div>
                        <h5>File System Security</h5>
                        <p>Permissions & sensitive data</p>
                      </div>
                    </button>
                    
                    <button className="scenario-btn" onClick={() => handleScenarioClick("Analyze running processes, active services and their security configurations")}>
                      <svg viewBox="0 0 24 24" fill="none">
                        <circle cx="12" cy="12" r="3" stroke="currentColor" strokeWidth="2"/>
                        <path d="M12 1v6m0 6v6" stroke="currentColor" strokeWidth="2"/>
                      </svg>
                      <div>
                        <h5>Process & Services</h5>
                        <p>Running processes & configs</p>
                      </div>
                    </button>
                    
                    <button className="scenario-btn" onClick={() => handleScenarioClick("Evaluate system hardening, security compliance and configuration best practices")}>
                      <svg viewBox="0 0 24 24" fill="none">
                        <rect x="3" y="11" width="18" height="11" rx="2" ry="2" stroke="currentColor" strokeWidth="2"/>
                        <circle cx="12" cy="16" r="1" fill="currentColor"/>
                      </svg>
                      <div>
                        <h5>System Hardening</h5>
                        <p>Compliance & best practices</p>
                      </div>
                    </button>
                    
                    <button className="scenario-btn" onClick={() => handleScenarioClick("Analyze SSL/TLS certificates, cryptographic configurations, key security and certificate management")}>
                      <svg viewBox="0 0 24 24" fill="none">
                        <path d="M21 2l-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3m-3.5 3.5L19 4" stroke="currentColor" strokeWidth="2"/>
                      </svg>
                      <div>
                        <h5>🔐 Cryptographic Analysis</h5>
                        <p>Certificates & encryption</p>
                      </div>
                    </button>
                    
                    <button className="scenario-btn" onClick={() => handleScenarioClick("Perform deep kernel security analysis including ASLR, kernel modules, memory protection and system hardening")}>
                      <svg viewBox="0 0 24 24" fill="none">
                        <circle cx="12" cy="12" r="3" stroke="currentColor" strokeWidth="2"/>
                        <path d="m12 1 2.09 6.26L22 9l-6.26 2.09L14 19l-2.09-6.26L4 11l6.26-2.09L12 1z" stroke="currentColor" strokeWidth="2"/>
                      </svg>
                      <div>
                        <h5>🛡️ Kernel Hardening</h5>
                        <p>Deep system security</p>
                      </div>
                    </button>
                    
                    <button className="scenario-btn comprehensive" onClick={() => handleScenarioClick("Run comprehensive security assessment covering all security areas including network, users, filesystem, processes, system hardening, cryptography and kernel security")}>
                      <svg viewBox="0 0 24 24" fill="none">
                        <path d="M12 2L2 7L12 12L22 7L12 2Z" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"/>
                        <path d="M2 17L12 22L22 17" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"/>
                        <path d="M2 12L12 17L22 12" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"/>
                      </svg>
                      <div>
                        <h5>🔥 Full Security Audit</h5>
                        <p>Complete assessment (7 scenarios)</p>
                      </div>
                    </button>
                  </div>
                  
                  <div className="example-queries">
                    <h4>Or ask questions like:</h4>
                    <div className="query-examples">
                      <span onClick={() => handleScenarioClick("Check open ports and firewall status")}>• Check open ports and firewall status</span>
                      <span onClick={() => handleScenarioClick("Show me current user accounts and sudo access")}>• Show me current user accounts and sudo access</span>
                      <span onClick={() => handleScenarioClick("Find world-writable files and SSH keys")}>• Find world-writable files and SSH keys</span>
                      <span onClick={() => handleScenarioClick("Analyze SSL certificates and their expiration dates")}>• Analyze SSL certificates and their expiration dates</span>
                      <span onClick={() => handleScenarioClick("Check kernel security features like ASLR and memory protection")}>• Check kernel security features like ASLR and memory protection</span>
                      <span onClick={() => handleScenarioClick("Scan for weak cryptographic configurations")}>• Scan for weak cryptographic configurations</span>
                    </div>
                  </div>
                </div>
              </div>
            </div>
          )}
          
          {messages.map((message, index) => (
            <div key={index} className={`message ${message.role}`}>
              <div className="message-bubble">
                <div className="message-header">
                  <span className="message-author">
                    {message.role === 'user' ? 'You' : 'NixProbe'}
                  </span>
                  <span className="message-time">
                    {new Date(message.timestamp).toLocaleTimeString()}
                  </span>
                </div>
                
                <div className="message-content">
                  {message.role === 'assistant' ? (
                    <ReactMarkdown components={markdownComponents}>
                      {message.content}
                    </ReactMarkdown>
                  ) : (
                    <p>{message.content}</p>
                  )}
                </div>
                
                {message.role === 'assistant' && message.execution_time && (
                  <div className="message-meta">
                    <span className="execution-time">
                      <svg viewBox="0 0 24 24" fill="none">
                        <circle cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="1.5"/>
                        <polyline points="12,6 12,12 16,14" stroke="currentColor" strokeWidth="1.5"/>
                      </svg>
                      {message.execution_time.toFixed(2)}s
                    </span>
                  </div>
                )}
              </div>
            </div>
          ))}
          
          {isLoading && (
            <div className="message assistant loading">
              <div className="message-bubble">
                <div className="message-header">
                  <span className="message-author">NixProbe</span>
                </div>
                <div className="message-content">
                  <div className="loading-content">
                    <div className="loading-spinner"></div>
                    <p>Analyzing...</p>
                  </div>
                </div>
              </div>
            </div>
          )}
        </div>

        <div className="input-container">
          <textarea
            value={inputValue}
            onChange={(e) => setInputValue(e.target.value)}
            onKeyPress={handleKeyPress}
            placeholder="Ask about your system's security..."
            disabled={isLoading}
            rows={2}
          />
          <button 
            onClick={() => sendMessage()}
            disabled={isLoading || !inputValue.trim()}
            className="send-button"
          >
            {isLoading ? (
              <div className="loading-spinner small"></div>
            ) : (
              <svg viewBox="0 0 24 24" fill="none">
                <line x1="22" y1="2" x2="11" y2="13" stroke="currentColor" strokeWidth="2"/>
                <polygon points="22,2 15,22 11,13 2,9 22,2" fill="currentColor"/>
              </svg>
            )}
          </button>
        </div>
      </div>

      {/* Connection Modal */}
      {showConnectionModal && (
        <div className="modal-overlay" onClick={() => setShowConnectionModal(false)}>
          <div className="modal-content" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h3>Add SSH Connection</h3>
              <button onClick={() => setShowConnectionModal(false)} className="close-btn">
                <svg viewBox="0 0 24 24" fill="none">
                  <line x1="18" y1="6" x2="6" y2="18" stroke="currentColor" strokeWidth="2"/>
                  <line x1="6" y1="6" x2="18" y2="18" stroke="currentColor" strokeWidth="2"/>
                </svg>
              </button>
            </div>
            
            <div className="modal-body">
              <div className="form-group">
                <label>Connection Name:</label>
                <input
                  type="text"
                  value={newConnection.name}
                  onChange={(e) => setNewConnection({...newConnection, name: e.target.value})}
                  placeholder="e.g., Production Server"
                />
              </div>
              
              <div className="form-row">
                <div className="form-group">
                  <label>Host/IP:</label>
                  <input
                    type="text"
                    value={newConnection.host}
                    onChange={(e) => setNewConnection({...newConnection, host: e.target.value})}
                    placeholder="192.168.1.100"
                  />
                </div>
                
                <div className="form-group">
                  <label>Port:</label>
                  <input
                    type="number"
                    value={newConnection.port}
                    onChange={(e) => setNewConnection({...newConnection, port: parseInt(e.target.value) || 22})}
                  />
                </div>
              </div>
              
              <div className="form-group">
                <label>Username:</label>
                <input
                  type="text"
                  value={newConnection.username}
                  onChange={(e) => setNewConnection({...newConnection, username: e.target.value})}
                  placeholder="ubuntu, root, etc."
                />
              </div>
              
              <div className="auth-toggle">
                <label>
                  <input
                    type="checkbox"
                    checked={usePrivateKey}
                    onChange={(e) => setUsePrivateKey(e.target.checked)}
                  />
                  Use SSH Private Key
                </label>
              </div>
              
              {usePrivateKey ? (
                <div>
                  <div className="form-group">
                    <label>Private Key Path:</label>
                    <input
                      type="text"
                      value={newConnection.private_key_path}
                      onChange={(e) => setNewConnection({...newConnection, private_key_path: e.target.value})}
                      placeholder="/home/user/.ssh/id_rsa"
                    />
                  </div>
                  
                  <div className="form-group">
                    <label>Key Passphrase (optional):</label>
                    <input
                      type="password"
                      value={newConnection.private_key_passphrase}
                      onChange={(e) => setNewConnection({...newConnection, private_key_passphrase: e.target.value})}
                      placeholder="Leave empty if no passphrase"
                    />
                  </div>
                </div>
              ) : (
                <div className="form-group">
                  <label>Password:</label>
                  <input
                    type="password"
                    value={newConnection.password}
                    onChange={(e) => setNewConnection({...newConnection, password: e.target.value})}
                    placeholder="SSH password"
                  />
                </div>
              )}
            </div>
            
            <div className="modal-footer">
              <button onClick={() => setShowConnectionModal(false)} className="cancel-btn">
                Cancel
              </button>
              <button 
                onClick={addConnection}
                className="add-btn"
                disabled={!newConnection.host || !newConnection.username || (!newConnection.password && !newConnection.private_key_path)}
              >
                Add Connection
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Expandable Connections Panel */}
      {showConnectionsPanel && (
        <div className="expandable-connections-panel">
          <div className="panel-header">
            <div className="panel-title">
              <svg className="panel-icon" viewBox="0 0 24 24" fill="none">
                <path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71" stroke="currentColor" strokeWidth="2"/>
                <path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71" stroke="currentColor" strokeWidth="2"/>
              </svg>
              <h4>SSH Connections ({connections.length})</h4>
            </div>
            <button 
              onClick={() => setShowConnectionsPanel(false)}
              className="close-panel-btn"
              title="Close Panel"
            >
              <svg viewBox="0 0 24 24" fill="none">
                <line x1="18" y1="6" x2="6" y2="18" stroke="currentColor" strokeWidth="2"/>
                <line x1="6" y1="6" x2="18" y2="18" stroke="currentColor" strokeWidth="2"/>
              </svg>
            </button>
          </div>
          
          {connections.length === 0 ? (
            <div className="empty-connections">
              <div className="empty-icon">
                <svg viewBox="0 0 24 24" fill="none">
                  <rect x="2" y="3" width="20" height="14" rx="2" ry="2" stroke="currentColor" strokeWidth="2"/>
                  <line x1="8" y1="21" x2="16" y2="21" stroke="currentColor" strokeWidth="2"/>
                  <line x1="12" y1="17" x2="12" y2="21" stroke="currentColor" strokeWidth="2"/>
                </svg>
              </div>
              <p>No SSH connections saved</p>
              <button 
                onClick={() => {
                  setShowConnectionModal(true);
                  setShowConnectionsPanel(false);
                }}
                className="add-first-connection-btn"
              >
                <svg viewBox="0 0 24 24" fill="none">
                  <line x1="12" y1="5" x2="12" y2="19" stroke="currentColor" strokeWidth="2"/>
                  <line x1="5" y1="12" x2="19" y2="12" stroke="currentColor" strokeWidth="2"/>
                </svg>
                Add First Connection
              </button>
            </div>
          ) : (
            <div className="connections-list">
              <div className="connections-header">
                <button 
                  onClick={testAllConnections}
                  className="test-all-btn"
                  disabled={testingConnections.size > 0}
                  title="Test all connections"
                >
                  {testingConnections.size > 0 ? (
                    <>
                      <div className="loading-spinner small"></div>
                      Testing...
                    </>
                  ) : (
                    <>
                      <svg viewBox="0 0 24 24" fill="none">
                        <path d="M22 11.08V12a10 10 0 1 1-5.93-9.14" stroke="currentColor" strokeWidth="2"/>
                        <polyline points="22,4 12,14.01 9,11.01" stroke="currentColor" strokeWidth="2"/>
                      </svg>
                      Test All ({connections.length})
                    </>
                  )}
                </button>
                <span className="connections-count">
                  {connections.filter(c => c.active).length} / {connections.length} online
                </span>
              </div>
              
              {connections.map((conn) => (
                <div key={conn.id} className={`connection-item ${conn.active ? 'active' : 'inactive'} ${testingConnections.has(conn.id) ? 'testing' : ''}`}>
                  <div className="connection-info">
                    <div className="connection-header">
                      <span className="connection-name">{conn.name}</span>
                      <div className={`connection-status ${conn.active ? 'online' : 'offline'}`}>
                        {testingConnections.has(conn.id) ? (
                          <>
                            <div className="loading-spinner small"></div>
                            Testing...
                          </>
                        ) : (
                          <>
                            <div className="status-dot"></div>
                            {conn.active ? 'Connected' : 'Disconnected'}
                          </>
                        )}
                      </div>
                    </div>
                    <div className="connection-details">
                      <span className="connection-address">{conn.username}@{conn.host}:{conn.port}</span>
                      {conn.lastTested && (
                        <span className="last-tested">
                          Last tested: {new Date(conn.lastTested).toLocaleTimeString()}
                        </span>
                      )}
                      {conn.connectedAs && conn.connectedAs !== conn.username && (
                        <span className="connected-as">Connected as: {conn.connectedAs}</span>
                      )}
                    </div>
                  </div>
                  
                  <div className="connection-actions">
                    <button 
                      onClick={() => testConnection(conn.id)}
                      className={`action-btn test-btn ${testingConnections.has(conn.id) ? 'testing' : ''}`}
                      title="Test Connection"
                      disabled={testingConnections.has(conn.id)}
                    >
                      {testingConnections.has(conn.id) ? (
                        <div className="loading-spinner small"></div>
                      ) : (
                        <svg viewBox="0 0 24 24" fill="none">
                          <path d="M22 11.08V12a10 10 0 1 1-5.93-9.14" stroke="currentColor" strokeWidth="2"/>
                          <polyline points="22,4 12,14.01 9,11.01" stroke="currentColor" strokeWidth="2"/>
                        </svg>
                      )}
                      <span>Test</span>
                    </button>
                    
                    <button 
                      onClick={() => setSelectedTarget(conn.id)}
                      className={`action-btn select-btn ${selectedTarget === conn.id ? 'selected' : ''}`}
                      title={selectedTarget === conn.id ? "Currently Selected" : "Select as Target"}
                    >
                      {selectedTarget === conn.id ? (
                        <svg viewBox="0 0 24 24" fill="none">
                          <circle cx="12" cy="12" r="10" fill="currentColor"/>
                          <path d="M8 12l2 2 4-4" stroke="#ffffff" strokeWidth="2" fill="none"/>
                        </svg>
                      ) : (
                        <svg viewBox="0 0 24 24" fill="none">
                          <circle cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="2"/>
                        </svg>
                      )}
                      <span>{selectedTarget === conn.id ? 'Active' : 'Select'}</span>
                    </button>
                    
                    <button 
                      onClick={() => deleteConnection(conn.id)}
                      className="action-btn delete-btn"
                      title={`Delete "${conn.name}"`}
                    >
                      <svg viewBox="0 0 24 24" fill="none">
                        <polyline points="3,6 5,6 21,6" stroke="currentColor" strokeWidth="2"/>
                        <path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2" stroke="currentColor" strokeWidth="2"/>
                      </svg>
                      <span>Delete</span>
                    </button>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}
      {/* Notifications */}
      {notifications.length > 0 && (
        <div className="notifications">
          {notifications.map((notification) => (
            <div key={notification.id} className={`notification ${notification.type}`}>
              <span>{notification.message}</span>
              <button 
                onClick={() => setNotifications(prev => prev.filter(n => n.id !== notification.id))}
                className="notification-close"
              >
                <svg viewBox="0 0 24 24" fill="none">
                  <line x1="18" y1="6" x2="6" y2="18" stroke="currentColor" strokeWidth="2"/>
                  <line x1="6" y1="6" x2="18" y2="18" stroke="currentColor" strokeWidth="2"/>
                </svg>
              </button>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

export default App;
