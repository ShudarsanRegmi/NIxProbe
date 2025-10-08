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
}

const API_BASE = 'http://localhost:8000';

function App() {
  const [messages, setMessages] = useState<ChatMessage[]>([]);
  const [inputValue, setInputValue] = useState('');
  const [isLoading, setIsLoading] = useState(false);
  const [healthStatus, setHealthStatus] = useState<HealthStatus | null>(null);

  // Check health on component mount
  useEffect(() => {
    checkHealth();
  }, []);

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
      
      const response = await fetch(`${API_BASE}/analyze`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          query: inputValue,
          format: 'json'
        })
      });

      const result = await response.json();
      const executionTime = (Date.now() - startTime) / 1000;

      if (result.success && result.data) {
        const analysisData = result.data;
        
        // Create formatted content from analysis data
        let content = `📋 **${analysisData.analysis_summary}**\n\n`;
        
        if (analysisData.risk_level) {
          const riskEmojiMap: Record<string, string> = {
            'LOW': '🟢',
            'MEDIUM': '🟡', 
            'HIGH': '🟠',
            'CRITICAL': '🔴'
          };
          const riskEmoji = riskEmojiMap[analysisData.risk_level] || '⚪';
          content += `${riskEmoji} **Risk Level:** ${analysisData.risk_level}\n\n`;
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

        const assistantMessage: ChatMessage = {
          role: 'assistant',
          content: content,
          timestamp: new Date().toISOString(),
          findings_count: analysisData.findings?.length || 0,
          execution_time: executionTime,
          analysis_data: analysisData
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
        <p>Linux Security Analysis Assistant</p>
        <div className="health-status">
          <div className={`status-indicator ${healthStatus?.status === 'healthy' ? 'healthy' : 'error'}`}>
            {healthStatus?.status === 'healthy' ? '🟢' : '🔴'}
          </div>
          <span>
            Backend: {healthStatus?.status || 'Unknown'} | 
            Analyzer: {healthStatus?.analyzer_ready ? 'Ready' : 'Not Ready'}
          </span>
          <button onClick={checkHealth} className="refresh-btn">🔄</button>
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
    </div>
  );
}

export default App;
