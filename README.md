# 🛡## 🚀 Features

- **🔐 Remote Security Analysis**: SSH-based security scanning and analysis
- **🤖 Multi-LLM Support**: Choose between OpenAI GPT and Google Gemini for analysis
- **🧠 Conversation Context**: Maintains context across multiple requests for natural conversations  
- **⚡ FastAPI Backend**: High-performance REST API with automatic documentation
- **🔌 SSH Management**: Secure connection management for multiple target systems
- **🛠️ Security Tools Integration**: Built-in tools for common security assessments
- **📊 Structured Analysis**: JSON-formatted security reports with findings and recommendations
- **💬 Contextual Chat**: Natural conversation flow with memory of previous interactionsbe - Linux Security Analysis with LLM Orchestration

A modern Linux security monitoring and analysis system that combines intelligent LLM orchestration with comprehensive security tools. NixProbe supports multiple LLM providers (OpenAI, Google Gemini) and allows system administrators to interact with their Linux systems using natural language queries to assess security posture, identify vulnerabilities, and get actionable recommendations.

## ✨ Features

- **🤖 Multi-LLM Support**: Choose between OpenAI GPT and Google Gemini models
- **🔧 Comprehensive Tools**: 7+ specialized security analysis tools
- **🌐 Modern Web Interface**: React-based frontend with SSH connection management
- **🔒 SSH Architecture**: Secure remote analysis via SSH connections
- **📊 Detailed Reporting**: Rich findings with remediation suggestions
- **⚡ Real-time**: Live system monitoring and analysis

## 🏗️ Architecture

```
┌─────────────────┐    ┌──────────────────┐    ┌─────────────────┐
│   React UI      │◄──►│  FastAPI Backend │◄──►│  Remote Linux   │
│   (Frontend)    │    │  + LangChain     │    │  Systems (SSH)  │
│                 │    │  + Multi-LLM     │    │                 │
└─────────────────┘    └──────────────────┘    └─────────────────┘
      Port 5173              Port 8000              SSH Port 22
```

### Components

1. **Frontend (React + TypeScript)**: Modern web interface with SSH connection management
2. **Backend (FastAPI + LangChain)**: Multi-LLM orchestration and API layer  
3. **SSH Manager**: Secure remote system connections and command execution

## 🚀 Quick Start

### Prerequisites

- Python 3.8+
- Node.js 16+
- Linux systems (local or remote via SSH)
- OpenAI API key OR Google Gemini API key

### 1. Clone and Setup

```bash
git clone <repository-url>
cd NixProbe
```

### 2. Backend Setup

```bash
cd backend
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt

# Copy and configure environment
cp .env.example .env
# Edit .env with your LLM provider API key (see Configuration below)
```

### 3. Frontend Setup

```bash
cd ../frontend  
npm install
```

### 4. Start Services

```bash
# Start Backend
cd backend && python main.py

# Start Frontend (in another terminal)
cd frontend && npm run dev
```

This will start:
- Backend API on http://localhost:8000  
- Frontend on http://localhost:5173

## ⚙️ Configuration

### LLM Provider Setup

**For OpenAI (Default):**
```bash
LLM_PROVIDER=openai
OPENAI_API_KEY=your-openai-api-key-here
OPENAI_MODEL=gpt-4o-mini
```

**For Google Gemini:**
```bash
LLM_PROVIDER=gemini
GEMINI_API_KEY=your-gemini-api-key-here
GEMINI_MODEL=gemini-1.5-flash
```

**Optional Settings:**
```bash
# LangSmith tracing for debugging
LANGCHAIN_TRACING_V2=true
LANGCHAIN_API_KEY=your-langsmith-api-key

# LLM parameters
LLM_TEMPERATURE=0.1
LLM_MAX_TOKENS=

# Logging
LOG_LEVEL=INFO
```

## 🔧 Security Tools

NixProbe includes 9 specialized security analysis tools:

| Tool | Description | Safety |
|------|-------------|---------|
| **InventoryTool** | System info, packages, kernel version | Read-only |
| **ServiceScanner** | Running services and listening ports | Read-only |  
| **FirewallManager** | Firewall rules analysis | Read-only |
| **SyslogAnalyzer** | Log analysis for security events | Read-only |
| **FilePermInspector** | SUID/SGID and permission analysis | Read-only |
| **PackageVulnChecker** | CVE checking for installed packages | Read-only |
| **ProcessMonitor** | Process monitoring and analysis | Read-only |
| **ConfigDiff** | Configuration change analysis | Read-only |
| **RunbookSuggester** | Remediation recommendations | Advisory |

## 💬 Example Queries

Try these security analysis queries:

- *"Are there any SUID binaries that could be exploited?"*
- *"What services are running and listening on ports?"*  
- *"Show me recent security events in the logs"*
- *"Check for vulnerable packages on the system"*
- *"What are the current firewall rules?"*
- *"Scan for unusual file permissions"*
- *"Monitor high CPU processes for anomalies"*

## 🛠️ Development

### Manual Service Start

**RPC Server:**
```bash
cd rpc-server
source venv/bin/activate
python -m probe_server --host localhost --port 8001
```

**Backend API:**
```bash
cd backend  
source venv/bin/activate
python -m nixprobe.api
```

**Frontend:**
```bash
cd frontend
npm run dev
```

### API Endpoints

- `GET /health` - System health check
- `POST /analyze` - Security analysis
- `POST /chat` - Chat interface
- `GET /tools` - Available tools list

### Environment Variables

**Backend (.env):**
```bash
OPENAI_API_KEY=your_key_here
RPC_SERVER_URL=http://localhost:8001/rpc
DEBUG=true
LOG_LEVEL=info
```

## 🔒 Security Considerations

- All security tools are **read-only** by design
- RPC server provides controlled access to system resources
- No direct shell command execution from LLM
- Audit logging for all security operations
- Remediation suggestions require manual approval

## 📖 Documentation

Detailed documentation available in `/docs`:

- [Architecture Overview](docs/architecture.md)
- [Security Tools](docs/Tools.md)  
- [Project Description](docs/DESC.md)

## 🤝 Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Add tests if applicable  
5. Submit a pull request

## 📄 License

This project is licensed under the MIT License - see the LICENSE file for details.

## 🆘 Support

If you encounter issues:

1. Check that all services are running (`./start.sh`)
2. Verify OpenAI API key is configured
3. Ensure ports 8000, 8001, 5173 are available
4. Check logs for detailed error messages

---

**⚡ Built with LangGraph, FastAPI, React, and security in mind.**
