import React, { useState, useEffect } from 'react';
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
  const [sessionId, setSessionId] = useState<string | null>(null); // Add session management
  
  // SSH Connection management states
  const [connections, setConnections] = useState<SSHConnection[]>([]);
  const [selectedTarget, setSelectedTarget] = useState<string>('');
  const [showConnectionModal, setShowConnectionModal] = useState(false);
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
      const response = await fetch(`${API_BASE}/connections`);
      const data = await response.json();
      setConnections(data.connections || []);
      
      // Set first connection as default target if none selected
      if (!selectedTarget && data.connections?.length > 0) {
        setSelectedTarget(data.connections[0].id);
      }
    } catch (error) {
      console.error('Failed to load connections:', error);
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

      const response = await fetch(`${API_BASE}/connections`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(connectionData)
      });

      const result = await response.json();
      
      if (result.success) {
        await loadConnections(); // Reload connections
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
      } else {
        alert(`Failed to add connection: ${result.error}`);
      }
    } catch (error) {
      console.error('Failed to add connection:', error);
      alert('Failed to add connection. Please check your input.');
    }
  };

  const testConnection = async (connectionId: string) => {
    try {
      const response = await fetch(`${API_BASE}/connections/${encodeURIComponent(connectionId)}/test`, {
        method: 'POST'
      });
      const result = await response.json();
      
      if (result.success) {
        alert(`✅ Connection successful! Connected as: ${result.connected_as}`);
      } else {
        alert(`❌ Connection failed: ${result.error}`);
      }
    } catch (error) {
      console.error('Connection test failed:', error);
      alert('❌ Connection test failed');
    }
  };

  const deleteConnection = async (connectionId: string) => {
    if (!confirm('Are you sure you want to delete this connection?')) return;
    
    try {
      const response = await fetch(`${API_BASE}/connections/${encodeURIComponent(connectionId)}`, {
        method: 'DELETE'
      });
      
      if (response.ok) {
        await loadConnections(); // Reload connections
        if (selectedTarget === connectionId) {
          setSelectedTarget(''); // Clear selection if deleted connection was selected
        }
      } else {
        alert('Failed to delete connection');
      }
    } catch (error) {
      console.error('Failed to delete connection:', error);
      alert('Failed to delete connection');
    }
  };

  const sendMessage = async () => {
    if (!inputValue.trim() || isLoading) return;

    const userMessage: ChatMessage = {
      role: 'user',
      content: inputValue,
      timestamp: new Date().toISOString()
    };

    setMessages(prev => [...prev, userMessage]);
    setInputValue('');
    setIsLoading(true);

    try {
      const startTime = Date.now();
      
      // Prepare request body with session management
      const requestBody: any = {
        query: inputValue,
        target_id: selectedTarget || undefined,
        format: 'json'
      };
      
      // Include session_id if we have one (for conversation continuity)
      if (sessionId) {
        requestBody.session_id = sessionId;
      }
      
      const response = await fetch(`${API_BASE}/chat`, {  // Use /chat endpoint instead of /analyze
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

  return (
    <div className="app">
      <header className="app-header">
        <h1>🛡️ NixProbe</h1>
        <p>Remote Linux Security Analysis</p>
        
        <div className="header-controls">
          <div className="health-status">
            <div className={`status-indicator ${healthStatus?.status === 'healthy' ? 'healthy' : 'error'}`}>
              {healthStatus?.status === 'healthy' ? '🟢' : '🔴'}
            </div>
            <span>
              Backend: {healthStatus?.status || 'Unknown'} | 
              Connections: {healthStatus?.active_connections || 0}/{healthStatus?.total_connections || 0}
              {sessionId && ` | 🧠 Session: ${sessionId.slice(0, 8)}...`}
            </span>
            <button onClick={checkHealth} className="refresh-btn">🔄</button>
            {sessionId && (
              <button onClick={clearSession} className="clear-session-btn" title="Clear conversation history">
                🗑️ Clear Chat
              </button>
            )}
          </div>
          
          <div className="connection-controls">
            <select 
              value={selectedTarget} 
              onChange={(e) => setSelectedTarget(e.target.value)}
              className="target-select"
              disabled={connections.length === 0}
            >
              <option value="">Select Target System</option>
              {connections.map((conn) => (
                <option key={conn.id} value={conn.id}>
                  {conn.active ? '🟢' : '🔴'} {conn.name} ({conn.username}@{conn.host})
                </option>
              ))}
            </select>
            
            <button 
              onClick={() => setShowConnectionModal(true)}
              className="add-connection-btn"
            >
              ➕ Add SSH Connection
            </button>
          </div>
        </div>
      </header>

      <main className="chat-container">
        <div className="messages">
          {messages.length === 0 && (
            <div className="welcome-message">
              <h3>Welcome to NixProbe! 🚀</h3>
              <p>Ask me about your system's security. Here are some examples:</p>
              <ul>
                <li>"Check for SUID binaries on the system"</li>
                <li>"What services are running and listening on ports?"</li>
                <li>"Analyze recent security events in logs"</li>
                <li>"Show me current firewall rules"</li>
                <li>"Are there any vulnerable packages installed?"</li>
              </ul>
            </div>
          )}
          
          {messages.map((message, index) => (
            <div key={index} className={`message ${message.role}`}>
              <div className="message-header">
                <span className="role">
                  {message.role === 'user' ? '👤 You' : '🤖 NixProbe'}
                </span>
                <span className="timestamp">
                  {new Date(message.timestamp).toLocaleTimeString()}
                </span>
              </div>
              
              <div className="message-content">
                <p>{message.content}</p>
              </div>
              
              {message.role === 'assistant' && !message.error && (
                <div className="message-metadata">
                  {message.findings_count !== undefined && (
                    <span className="metadata-item">
                      📊 {message.findings_count} findings
                    </span>
                  )}
                  {message.tools_used && message.tools_used.length > 0 && (
                    <span className="metadata-item">
                      🔧 Tools: {message.tools_used.join(', ')}
                    </span>
                  )}
                  {message.execution_time && (
                    <span className="metadata-item">
                      ⏱️ {message.execution_time.toFixed(2)}s
                    </span>
                  )}
                </div>
              )}
            </div>
          ))}
          
          {isLoading && (
            <div className="message assistant loading">
              <div className="message-header">
                <span className="role">🤖 NixProbe</span>
              </div>
              <div className="message-content">
                <p>Analyzing your system... 🔍</p>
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
            rows={3}
          />
          <button 
            onClick={sendMessage}
            disabled={isLoading || !inputValue.trim()}
            className="send-button"
          >
            {isLoading ? '⏳' : '🚀'}
          </button>
        </div>
      </main>

      {/* SSH Connection Modal */}
      {showConnectionModal && (
        <div className="modal-overlay" onClick={() => {
          setShowConnectionModal(false);
          setUsePrivateKey(false);
          setNewConnection({
            name: '',
            host: '',
            port: 22,
            username: '',
            password: '',
            private_key_path: '',
            private_key_passphrase: ''
          });
        }}>
          <div className="modal-content" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h3>Add SSH Connection</h3>
              <button onClick={() => {
                setShowConnectionModal(false);
                setUsePrivateKey(false);
                setNewConnection({
                  name: '',
                  host: '',
                  port: 22,
                  username: '',
                  password: '',
                  private_key_path: '',
                  private_key_passphrase: ''
                });
              }} className="close-btn">✕</button>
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
                    placeholder="192.168.1.100 or server.com"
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
              <button onClick={() => {
                setShowConnectionModal(false);
                setUsePrivateKey(false);
                setNewConnection({
                  name: '',
                  host: '',
                  port: 22,
                  username: '',
                  password: '',
                  private_key_path: '',
                  private_key_passphrase: ''
                });
              }} className="cancel-btn">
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

      {/* Connection Management Panel */}
      {connections.length > 0 && (
        <div className="connections-panel">
          <h4>🔗 SSH Connections ({connections.length})</h4>
          <div className="connections-list">
            {connections.map((conn) => (
              <div key={conn.id} className={`connection-item ${conn.active ? 'active' : 'inactive'}`}>
                <div className="connection-info">
                  <span className="connection-name">{conn.name}</span>
                  <span className="connection-details">{conn.username}@{conn.host}:{conn.port}</span>
                  <span className={`connection-status ${conn.active ? 'online' : 'offline'}`}>
                    {conn.active ? '🟢 Connected' : '🔴 Disconnected'}
                  </span>
                </div>
                
                <div className="connection-actions">
                  <button 
                    onClick={() => testConnection(conn.id)}
                    className="test-btn"
                    title="Test Connection"
                  >
                    🧪
                  </button>
                  <button 
                    onClick={() => setSelectedTarget(conn.id)}
                    className={`select-btn ${selectedTarget === conn.id ? 'selected' : ''}`}
                    title="Select as Target"
                  >
                    {selectedTarget === conn.id ? '✅' : '📌'}
                  </button>
                  <button 
                    onClick={() => deleteConnection(conn.id)}
                    className="delete-btn"
                    title="Delete Connection"
                  >
                    🗑️
                  </button>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

export default App;
