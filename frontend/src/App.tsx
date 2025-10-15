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

  const handleScenarioClick = async (scenarioQuery: string) => {
    if (isLoading) return;
    
    setInputValue(scenarioQuery);
    
    // Create and send the message directly
    const userMessage: ChatMessage = {
      role: 'user',
      content: scenarioQuery,
      timestamp: new Date().toISOString()
    };

    setMessages(prev => [...prev, userMessage]);
    setInputValue('');
    setIsLoading(true);

    try {
      const startTime = Date.now();
      
      // Prepare request body with session management
      const requestBody: any = {
        query: scenarioQuery,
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

  return (
    <div className="app">
      <header className="app-header">
        <div className="header-left">
          <div className="app-logo">
            <svg className="logo-icon" viewBox="0 0 24 24" fill="none" xmlns="http://www.w3.org/2000/svg">
              <path d="M12 2L2 7L12 12L22 7L12 2Z" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"/>
              <path d="M2 17L12 22L22 17" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"/>
              <path d="M2 12L12 17L22 12" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"/>
            </svg>
            <div>
              <h1>NixProbe</h1>
              <p>Remote Linux Security Analysis</p>
            </div>
          </div>
        </div>

        <div className="header-right">
          <div className="status-panel">
            <div className="status-item">
              <svg className="status-icon" viewBox="0 0 24 24" fill="none">
                <circle cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="2"/>
                <path d="9 12l2 2 4-4" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"/>
              </svg>
              <span className={`status-text ${healthStatus?.status === 'healthy' ? 'status-healthy' : 'status-error'}`}>
                {healthStatus?.status || 'Unknown'}
              </span>
            </div>

            <div className="status-item">
              <svg className="status-icon" viewBox="0 0 24 24" fill="none">
                <path d="M16 4h2a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2h2" stroke="currentColor" strokeWidth="2"/>
                <rect x="8" y="2" width="8" height="4" rx="1" ry="1" stroke="currentColor" strokeWidth="2"/>
              </svg>
              <span className="status-text">
                {healthStatus?.active_connections || 0}/{healthStatus?.total_connections || 0} Connections
              </span>
            </div>

            {sessionId && (
              <div className="status-item">
                <svg className="status-icon" viewBox="0 0 24 24" fill="none">
                  <path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z" stroke="currentColor" strokeWidth="2"/>
                </svg>
                <span className="status-text">Session Active</span>
              </div>
            )}
          </div>

          <div className="header-actions">
            <button onClick={checkHealth} className="icon-btn" title="Refresh Status">
              <svg viewBox="0 0 24 24" fill="none">
                <path d="M23 4v6h-6" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"/>
                <path d="M20.49 15a9 9 0 1 1-2.12-9.36L23 10" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"/>
              </svg>
            </button>

            {sessionId && (
              <button onClick={clearSession} className="icon-btn danger" title="Clear conversation history">
                <svg viewBox="0 0 24 24" fill="none">
                  <polyline points="3,6 5,6 21,6" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"/>
                  <path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2" stroke="currentColor" strokeWidth="2"/>
                </svg>
              </button>
            )}

            <button 
              onClick={() => setShowConnectionModal(true)}
              className="btn btn-primary"
            >
              <svg viewBox="0 0 24 24" fill="none">
                <line x1="12" y1="5" x2="12" y2="19" stroke="currentColor" strokeWidth="2" strokeLinecap="round"/>
                <line x1="5" y1="12" x2="19" y2="12" stroke="currentColor" strokeWidth="2" strokeLinecap="round"/>
              </svg>
              Add Connection
            </button>
          </div>
        </div>

        <div className="connection-selector">
          <div className="select-wrapper">
            <svg className="select-icon" viewBox="0 0 24 24" fill="none">
              <rect x="2" y="3" width="20" height="14" rx="2" ry="2" stroke="currentColor" strokeWidth="2"/>
              <line x1="8" y1="21" x2="16" y2="21" stroke="currentColor" strokeWidth="2"/>
              <line x1="12" y1="17" x2="12" y2="21" stroke="currentColor" strokeWidth="2"/>
            </svg>
            <select 
              value={selectedTarget} 
              onChange={(e) => setSelectedTarget(e.target.value)}
              className="target-select"
              disabled={connections.length === 0}
            >
              <option value="">Select Target System</option>
              {connections.map((conn) => (
                <option key={conn.id} value={conn.id}>
                  {conn.name} ({conn.username}@{conn.host}) - {conn.active ? 'Connected' : 'Disconnected'}
                </option>
              ))}
            </select>
          </div>
        </div>
      </header>

      <div className="main-content">
        <main className="chat-container">
          <div className="messages">
          {messages.length === 0 && (
            <div className="welcome-message">
              <div className="welcome-icon">
                <svg viewBox="0 0 24 24" fill="none">
                  <path d="M12 2L2 7L12 12L22 7L12 2Z" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"/>
                  <path d="M2 17L12 22L22 17" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"/>
                  <path d="M2 12L12 17L22 12" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"/>
                </svg>
              </div>
              <h3>Welcome to NixProbe</h3>
              <p>Your AI-powered Linux security analysis assistant with conversation memory.</p>
              
              <div className="security-scenarios">
                <h4>🛡️ Security Assessment Scenarios</h4>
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
                  
                  <button className="scenario-btn comprehensive" onClick={() => handleScenarioClick("Run comprehensive security assessment covering all security areas")}>
                    <svg viewBox="0 0 24 24" fill="none">
                      <path d="M12 2L2 7L12 12L22 7L12 2Z" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"/>
                      <path d="M2 17L12 22L22 17" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"/>
                      <path d="M2 12L12 17L22 12" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"/>
                    </svg>
                    <div>
                      <h5>🔥 Full Security Audit</h5>
                      <p>Complete assessment</p>
                    </div>
                  </button>
                </div>
                
                <div className="example-queries">
                  <h4>Or ask questions like:</h4>
                  <div className="query-examples">
                    <span onClick={() => handleScenarioClick("Check open ports and firewall status")}>• Check open ports and firewall status</span>
                    <span onClick={() => handleScenarioClick("Show me current user accounts and sudo access")}>• Show me current user accounts and sudo access</span>
                    <span onClick={() => handleScenarioClick("Find world-writable files and SSH keys")}>• Find world-writable files and SSH keys</span>
                  </div>
                </div>
              </div>
            </div>
          )}
          
          {messages.map((message, index) => (
            <div key={index} className={`message ${message.role}`}>
              <div className="message-header">
                <div className="message-avatar">
                  {message.role === 'user' ? (
                    <svg viewBox="0 0 24 24" fill="none">
                      <path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2" stroke="currentColor" strokeWidth="2"/>
                      <circle cx="12" cy="7" r="4" stroke="currentColor" strokeWidth="2"/>
                    </svg>
                  ) : (
                    <svg viewBox="0 0 24 24" fill="none">
                      <rect x="2" y="3" width="20" height="14" rx="2" ry="2" stroke="currentColor" strokeWidth="2"/>
                      <line x1="8" y1="21" x2="16" y2="21" stroke="currentColor" strokeWidth="2"/>
                      <line x1="12" y1="17" x2="12" y2="21" stroke="currentColor" strokeWidth="2"/>
                    </svg>
                  )}
                </div>
                <div className="message-info">
                  <span className="role-name">
                    {message.role === 'user' ? 'You' : 'NixProbe'}
                  </span>
                  <span className="timestamp">
                    {new Date(message.timestamp).toLocaleTimeString()}
                  </span>
                </div>
              </div>
              
              <div className="message-content">
                <p>{message.content}</p>
              </div>
              
              {message.role === 'assistant' && !message.error && (
                <div className="message-metadata">
                  {message.findings_count !== undefined && (
                    <div className="metadata-item">
                      <svg className="metadata-icon" viewBox="0 0 24 24" fill="none">
                        <line x1="18" y1="20" x2="18" y2="10" stroke="currentColor" strokeWidth="2"/>
                        <line x1="12" y1="20" x2="12" y2="4" stroke="currentColor" strokeWidth="2"/>
                        <line x1="6" y1="20" x2="6" y2="14" stroke="currentColor" strokeWidth="2"/>
                      </svg>
                      {message.findings_count} findings
                    </div>
                  )}
                  {message.tools_used && message.tools_used.length > 0 && (
                    <div className="metadata-item">
                      <svg className="metadata-icon" viewBox="0 0 24 24" fill="none">
                        <path d="M14.7 6.3a1 1 0 0 0 0 1.4l1.6 1.6a1 1 0 0 0 1.4 0l3.77-3.77a6 6 0 0 1-7.94 7.94l-6.91 6.91a2.12 2.12 0 0 1-3-3l6.91-6.91a6 6 0 0 1 7.94-7.94l-3.76 3.76z" stroke="currentColor" strokeWidth="2"/>
                      </svg>
                      Tools: {message.tools_used.join(', ')}
                    </div>
                  )}
                  {message.execution_time && (
                    <div className="metadata-item">
                      <svg className="metadata-icon" viewBox="0 0 24 24" fill="none">
                        <circle cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="2"/>
                        <polyline points="12,6 12,12 16,14" stroke="currentColor" strokeWidth="2"/>
                      </svg>
                      {message.execution_time.toFixed(2)}s
                    </div>
                  )}
                </div>
              )}
            </div>
          ))}
          
          {isLoading && (
            <div className="message assistant loading">
              <div className="message-header">
                <div className="message-avatar">
                  <svg viewBox="0 0 24 24" fill="none">
                    <rect x="2" y="3" width="20" height="14" rx="2" ry="2" stroke="currentColor" strokeWidth="2"/>
                    <line x1="8" y1="21" x2="16" y2="21" stroke="currentColor" strokeWidth="2"/>
                    <line x1="12" y1="17" x2="12" y2="21" stroke="currentColor" strokeWidth="2"/>
                  </svg>
                </div>
                <div className="message-info">
                  <span className="role-name">NixProbe</span>
                </div>
              </div>
              <div className="message-content">
                <div className="loading-content">
                  <div className="loading-spinner"></div>
                  <p>Analyzing your system...</p>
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
            rows={3}
          />
          <button 
            onClick={sendMessage}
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
        </main>
      </div>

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
              }} className="close-btn">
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
          <div className="panel-header">
            <svg className="panel-icon" viewBox="0 0 24 24" fill="none">
              <path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71" stroke="currentColor" strokeWidth="2"/>
              <path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71" stroke="currentColor" strokeWidth="2"/>
            </svg>
            <h4>SSH Connections ({connections.length})</h4>
          </div>
          <div className="connections-list">
            {connections.map((conn) => (
              <div key={conn.id} className={`connection-item ${conn.active ? 'active' : 'inactive'}`}>
                <div className="connection-info">
                  <div className="connection-header">
                    <span className="connection-name">{conn.name}</span>
                    <div className={`connection-status ${conn.active ? 'online' : 'offline'}`}>
                      <div className="status-dot"></div>
                      {conn.active ? 'Connected' : 'Disconnected'}
                    </div>
                  </div>
                  <span className="connection-details">{conn.username}@{conn.host}:{conn.port}</span>
                </div>
                
                <div className="connection-actions">
                  <button 
                    onClick={() => testConnection(conn.id)}
                    className="action-btn test-btn"
                    title="Test Connection"
                  >
                    <svg viewBox="0 0 24 24" fill="none">
                      <path d="M22 11.08V12a10 10 0 1 1-5.93-9.14" stroke="currentColor" strokeWidth="2"/>
                      <polyline points="22,4 12,14.01 9,11.01" stroke="currentColor" strokeWidth="2"/>
                    </svg>
                  </button>
                  <button 
                    onClick={() => setSelectedTarget(conn.id)}
                    className={`action-btn select-btn ${selectedTarget === conn.id ? 'selected' : ''}`}
                    title="Select as Target"
                  >
                    {selectedTarget === conn.id ? (
                      <svg viewBox="0 0 24 24" fill="none">
                        <path d="M22 11.08V12a10 10 0 1 1-5.93-9.14" stroke="currentColor" strokeWidth="2"/>
                        <polyline points="22,4 12,14.01 9,11.01" stroke="currentColor" strokeWidth="2"/>
                      </svg>
                    ) : (
                      <svg viewBox="0 0 24 24" fill="none">
                        <circle cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="2"/>
                      </svg>
                    )}
                  </button>
                  <button 
                    onClick={() => deleteConnection(conn.id)}
                    className="action-btn delete-btn"
                    title="Delete Connection"
                  >
                    <svg viewBox="0 0 24 24" fill="none">
                      <polyline points="3,6 5,6 21,6" stroke="currentColor" strokeWidth="2"/>
                      <path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2" stroke="currentColor" strokeWidth="2"/>
                    </svg>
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
