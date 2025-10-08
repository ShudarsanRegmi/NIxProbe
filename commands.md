Here are the commands to start each component manually:

## 🚀 Manual Startup Commands (Simplified Architecture)

### 1. **Backend API with Security Tools** (Port 8000)
```bash
cd /home/aparichit/Projects/NixProbe/backend
source venv/bin/activate
python -m uvicorn src.nixprobe.api:app --reload --host 0.0.0.0 --port 8000
```

### 2. **Frontend** (Port 5173)
```bash
cd /home/aparichit/Projects/NixProbe/frontend
npm run dev
```

## 📋 Prerequisites

- **Backend**: OpenAI API key in `backend/.env`
- **System**: Linux with standard tools (ps, netstat, find, etc.)
- **Permissions**: Read access to system files and logs

## 🧪 Quick Test

```bash
# Test security tools directly
cd /home/aparichit/Projects/NixProbe/backend
source venv/bin/activate
python -c "
from src.nixprobe.tools import SecurityTools
tools = SecurityTools()
print(tools.inventory.get_system_info())
"
```

