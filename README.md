# 🛡️ NixProbe - Linux Security Analysis with LLM Orchestration

A modern Linux security monitoring and analysis system that combines intelligent LLM orchestration with comprehensive security tools. NixProbe allows system administrators to interact with their Linux systems using natural language queries to assess security posture, identify vulnerabilities, and get actionable recommendations.

## ✨ Features

- **🤖 LLM-Powered Analysis**: Use natural language to query your system's security
- **🔧 Comprehensive Tools**: 9 specialized security analysis tools
- **🌐 Modern Web Interface**: React-based frontend with real-time chat
- **🔒 RPC Architecture**: Secure separation between analysis and execution
- **📊 Detailed Reporting**: Rich findings with remediation suggestions
- **⚡ Real-time**: Live system monitoring and analysis

## 🏗️ Architecture

```
┌─────────────────┐    ┌──────────────────┐    ┌─────────────────┐
│   React UI      │◄──►│  LangGraph       │◄──►│   RPC Server    │
│   (Frontend)    │    │  Orchestrator    │    │  (Probe Tools)  │
│                 │    │  (Backend API)   │    │                 │
└─────────────────┘    └──────────────────┘    └─────────────────┘
      Port 5173              Port 8000              Port 8001
```

### Components

1. **Frontend (React + Vite)**: Modern web interface for security analysis
2. **Backend (FastAPI + LangGraph)**: LLM orchestration and API layer  
3. **RPC Server**: Security tools execution with controlled access

## 🚀 Quick Start

### Prerequisites

- Python 3.12+
- Node.js 18+
- Linux system (for security analysis)
- OpenAI API key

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
# Edit .env with your OpenAI API key
```

### 3. RPC Server Setup  

```bash
cd ../rpc-server
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

### 4. Frontend Setup

```bash
cd ../frontend  
npm install
```

### 5. Start All Services

```bash
# From project root
./start.sh
```

This will start:
- RPC Server on http://localhost:8001
- Backend API on http://localhost:8000  
- Frontend on http://localhost:5173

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
