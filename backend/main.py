#!/usr/bin/env python3
"""
NixProbe Backend - SSH-enabled Security Analysis API
"""

import os
import json
import logging
import traceback
from typing import Dict, Any, List, Optional
from datetime import datetime
from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ValidationError
from dotenv import load_dotenv

# Load environment variables
load_dotenv(dotenv_path="../.env")  # Load from parent directory

# Configure logging
import logging.handlers
from datetime import datetime

# Create logs directory if it doesn't exist
os.makedirs("logs", exist_ok=True)

# Configure file and console logging
log_formatter = logging.Formatter(
    '%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)

# File handler - rotates daily
file_handler = logging.handlers.TimedRotatingFileHandler(
    filename="logs/nixprobe.log",
    when="midnight",
    interval=1,
    backupCount=7,
    encoding="utf-8"
)
file_handler.setFormatter(log_formatter)
file_handler.setLevel(logging.DEBUG)

# Console handler - only show INFO and above
console_handler = logging.StreamHandler()
console_handler.setFormatter(logging.Formatter(
    '%(asctime)s - %(levelname)s - %(message)s'
))
console_handler.setLevel(logging.INFO)

# Configure root logger
logging.basicConfig(
    level=logging.DEBUG,
    handlers=[file_handler, console_handler]
)

# Configure specific loggers to reduce noise
logging.getLogger("uvicorn.access").setLevel(logging.WARNING)
logging.getLogger("uvicorn.error").setLevel(logging.INFO)
logging.getLogger("paramiko.transport").setLevel(logging.WARNING)
logging.getLogger("watchfiles.main").setLevel(logging.WARNING)  # Reduce watchfiles noise
logging.getLogger("httpx").setLevel(logging.WARNING)  # Reduce httpx noise
logger = logging.getLogger(__name__)

# Import our components
try:
    from remote_security_analyzer import RemoteSecurityAnalyzer
    from ssh_manager import SSHConnection
    from context_manager import get_context_manager
    logger.info("✅ Remote Security Analyzer imported successfully")
except Exception as e:
    logger.error(f"❌ Failed to import components: {e}")
    logger.error(f"Traceback: {traceback.format_exc()}")
    RemoteSecurityAnalyzer = None

# Initialize FastAPI app
app = FastAPI(
    title="NixProbe Remote Security Analysis API",
    description="Remote Linux security analysis using SSH, LangChain and multiple LLM providers (OpenAI, Gemini)",
    version="3.0.0"
)

# Add CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://localhost:3000"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Add request logging middleware
@app.middleware("http")
async def log_requests(request, call_next):
    # Log detailed info to file, minimal to console
    logger.debug(f"📥 {request.method} {request.url.path} from {request.client}")
    
    if request.method == "POST":
        # Log request body for debugging (file only)
        try:
            body = await request.body()
            if body:
                logger.debug(f"📄 Request body: {body.decode('utf-8')}")
        except Exception as e:
            logger.warning(f"Could not read request body: {e}")
    
    response = await call_next(request)
    
    # Log response details
    if response.status_code >= 400:
        logger.error(f"📤 {request.method} {request.url.path} -> {response.status_code}")
    elif request.url.path not in ["/health", "/"]:  # Reduce noise for health checks
        logger.info(f"📤 {request.method} {request.url.path} -> {response.status_code}")
    else:
        logger.debug(f"📤 {request.method} {request.url.path} -> {response.status_code}")
    
    return response

# Exception handlers
@app.exception_handler(RequestValidationError)
async def validation_exception_handler(request: Request, exc: RequestValidationError):
    logger.error(f"❌ Validation error for {request.method} {request.url.path}: {exc.errors()}")
    return JSONResponse(
        status_code=400,
        content={
            "success": False,
            "error": "Request validation failed",
            "details": exc.errors()
        }
    )

@app.exception_handler(ValueError)
async def value_error_handler(request: Request, exc: ValueError):
    logger.error(f"❌ Value error for {request.method} {request.url.path}: {str(exc)}")
    return JSONResponse(
        status_code=400,
        content={
            "success": False,
            "error": str(exc)
        }
    )

# Initialize the analyzer and context manager
try:
    analyzer = RemoteSecurityAnalyzer()
    context_manager = get_context_manager()
    logger.info("✅ Remote Security Analyzer initialized successfully")
    logger.info("✅ Context Manager initialized successfully")
except Exception as e:
    logger.error(f"❌ Failed to initialize analyzer: {e}")
    analyzer = None
    context_manager = None

# Pydantic models
class SSHConnectionModel(BaseModel):
    host: str
    port: int = 22
    username: str
    password: Optional[str] = ""
    private_key_path: Optional[str] = ""
    private_key_passphrase: Optional[str] = ""
    timeout: int = 30
    name: Optional[str] = ""

class SecurityQuery(BaseModel):
    query: str
    target_id: Optional[str] = None
    session_id: Optional[str] = None  # For conversation context
    format: str = "json"

class SecurityResponse(BaseModel):
    success: bool
    response: Optional[str] = None  # For conversational responses
    analysis_summary: Optional[str] = None
    findings: Optional[List[Dict[str, Any]]] = []
    recommendations: Optional[List[str]] = []
    risk_level: Optional[str] = None
    target: Optional[str] = None
    data: Optional[Dict[str, Any]] = None
    error: Optional[str] = None

class ConnectionResponse(BaseModel):
    success: bool
    connection_id: Optional[str] = None
    data: Optional[Dict[str, Any]] = None
    error: Optional[str] = None

# Health check endpoint
@app.get("/")
async def root():
    return {
        "service": "NixProbe Remote Security Analysis API",
        "status": "running",
        "version": "3.0.0",
        "analyzer_ready": analyzer is not None,
        "features": ["SSH Remote Analysis", "Multi-LLM Support (OpenAI/Gemini)", "LangChain Agent", "LangSmith Tracing"]
    }

@app.get("/health")
async def health_check():
    if not analyzer:
        return {"status": "unhealthy", "error": "Analyzer not initialized"}
    
    connections = analyzer.ssh_manager.list_connections()
    
    # Get LLM provider information
    try:
        from llm_providers import get_provider_info
        llm_info = get_provider_info()
        current_provider = analyzer.llm_provider.config.provider
        current_model = analyzer.llm_provider.config.model
    except Exception as e:
        logger.warning(f"Could not get LLM provider info: {e}")
        llm_info = {}
        current_provider = "unknown"
        current_model = "unknown"
    
    # Get context manager stats
    context_stats = {}
    if context_manager:
        try:
            context_stats = context_manager.get_session_stats()
        except Exception as e:
            logger.warning(f"Could not get context stats: {e}")
            context_stats = {"error": str(e)}
    
    return {
        "status": "healthy",
        "analyzer_ready": True,
        "context_manager_ready": context_manager is not None,
        "llm_provider": current_provider,
        "llm_model": current_model,
        "llm_providers": llm_info,
        "langsmith_enabled": analyzer.tracing_enabled,
        "active_connections": len([c for c in connections if c["active"]]),
        "total_connections": len(connections),
        "conversation_context": context_stats
    }

# SSH Connection Management
@app.post("/connections", response_model=ConnectionResponse)
async def add_connection(connection: SSHConnectionModel):
    """Add a new SSH connection"""
    if not analyzer:
        raise HTTPException(status_code=500, detail="Analyzer not initialized")
    
    try:
        # Generate connection ID
        connection_id = f"{connection.username}@{connection.host}:{connection.port}"
        
        # Create SSH connection config
        ssh_config = SSHConnection(
            host=connection.host,
            port=connection.port,
            username=connection.username,
            password=connection.password,
            private_key_path=connection.private_key_path,
            private_key_passphrase=connection.private_key_passphrase,
            timeout=connection.timeout,
            name=connection.name or connection_id
        )
        
        # Add connection
        result = analyzer.ssh_manager.add_connection(connection_id, ssh_config)
        
        return ConnectionResponse(
            success=result["success"],
            connection_id=connection_id if result["success"] else None,
            data=result,
            error=result.get("error")
        )
        
    except Exception as e:
        logger.error(f"Failed to add connection: {e}")
        raise HTTPException(status_code=500, detail=str(e))

@app.get("/connections")
async def list_connections():
    """List all SSH connections"""
    if not analyzer:
        raise HTTPException(status_code=500, detail="Analyzer not initialized")
    
    connections = analyzer.ssh_manager.list_connections()
    return {"connections": connections}

@app.post("/connections/{connection_id}/test")
async def test_connection(connection_id: str):
    """Test an SSH connection"""
    if not analyzer:
        raise HTTPException(status_code=500, detail="Analyzer not initialized")
    
    result = analyzer.ssh_manager.test_connection(connection_id)
    return result

@app.delete("/connections/{connection_id}")
async def remove_connection(connection_id: str):
    """Remove an SSH connection"""
    if not analyzer:
        raise HTTPException(status_code=500, detail="Analyzer not initialized")
    
    result = analyzer.ssh_manager.remove_connection(connection_id)
    return result

@app.get("/connections/{connection_id}/info")
async def get_target_info(connection_id: str):
    """Get basic information about target system"""
    if not analyzer:
        raise HTTPException(status_code=500, detail="Analyzer not initialized")
    
    try:
        info = analyzer.get_target_info(connection_id)
        return {"success": True, "data": info}
    except Exception as e:
        logger.error(f"Failed to get target info: {e}")
        return {"success": False, "error": str(e)}

# Context Management
@app.post("/sessions")
async def create_session(target_system: Optional[str] = None):
    """Create a new conversation session"""
    if not context_manager:
        raise HTTPException(status_code=500, detail="Context manager not initialized")
    
    session_id = context_manager.create_session(target_system)
    return {
        "success": True,
        "session_id": session_id,
        "target_system": target_system,
        "created_at": datetime.now().isoformat()
    }

@app.get("/sessions")
async def list_sessions(active_only: bool = True):
    """List conversation sessions"""
    if not context_manager:
        raise HTTPException(status_code=500, detail="Context manager not initialized")
    
    sessions = context_manager.list_sessions(active_only)
    return {"sessions": sessions}

@app.get("/sessions/{session_id}")
async def get_session_info(session_id: str):
    """Get information about a specific session"""
    if not context_manager:
        raise HTTPException(status_code=500, detail="Context manager not initialized")
    
    session = context_manager.get_session(session_id)
    if not session:
        raise HTTPException(status_code=404, detail="Session not found")
    
    return {
        "session_id": session.session_id,
        "created_at": session.created_at.isoformat(),
        "last_active": session.last_active.isoformat(),
        "target_system": session.target_system,
        "message_count": len(session.messages),
        "recent_messages": [
            {
                "role": msg.role,
                "content": msg.content[:200] + "..." if len(msg.content) > 200 else msg.content,
                "timestamp": msg.timestamp.isoformat()
            }
            for msg in session.get_recent_messages(5)
        ]
    }

@app.get("/sessions/{session_id}/context")
async def get_session_context(session_id: str, max_tokens: int = 2000):
    """Get conversation context for a session"""
    if not context_manager:
        raise HTTPException(status_code=500, detail="Context manager not initialized")
    
    context = context_manager.get_conversation_context(session_id, max_tokens)
    if not context:
        raise HTTPException(status_code=404, detail="Session not found or empty")
    
    return {"session_id": session_id, "context": context}

@app.delete("/sessions/{session_id}")
async def delete_session(session_id: str):
    """Delete a conversation session"""
    if not context_manager:
        raise HTTPException(status_code=500, detail="Context manager not initialized")
    
    success = context_manager.delete_session(session_id)
    if not success:
        raise HTTPException(status_code=404, detail="Session not found")
    
    return {"success": True, "message": "Session deleted"}

@app.get("/sessions/stats")
async def get_session_stats():
    """Get statistics about conversation sessions"""
    if not context_manager:
        raise HTTPException(status_code=500, detail="Context manager not initialized")
    
    return context_manager.get_session_stats()

# Contextual Chat Endpoint
@app.post("/chat")
async def chat_with_context(request: SecurityQuery):
    """Chat with automatic session management and context"""
    if not analyzer:
        raise HTTPException(status_code=500, detail="Analyzer not initialized")
    
    if not context_manager:
        raise HTTPException(status_code=500, detail="Context manager not initialized")
    
    # Create session if not provided
    if not request.session_id:
        request.session_id = context_manager.create_session(request.target_id)
        logger.info(f"💬 Created new chat session: {request.session_id}")
    else:
        logger.info(f"💬 Using existing chat session: {request.session_id}")
    
    # Use the regular analyze endpoint with automatic session handling
    result = await analyze_security(request)
    
    # Ensure session_id is in the response for frontend to use
    if hasattr(result, 'data') and result.data:
        result.data["session_id"] = request.session_id
    
    return result

# Security Analysis
@app.post("/analyze", response_model=SecurityResponse)
async def analyze_security(request: SecurityQuery):
    """Perform security analysis on remote system"""
    logger.info(f"📥 Received analyze request: query='{request.query}', target_id='{request.target_id}'")
    
    if not analyzer:
        logger.error("Analyzer not initialized")
        raise HTTPException(status_code=500, detail="Analyzer not initialized")
    
    if not request.query or not request.query.strip():
        logger.warning(f"Empty query received: '{request.query}'")
        raise HTTPException(status_code=400, detail="Query cannot be empty")
    
    # Check if target_id is specified, if not, try to use available connections or localhost
    if not request.target_id:
        connections = analyzer.ssh_manager.list_connections()
        if connections:
            # Use first available connection
            request.target_id = connections[0]["id"]
            logger.info(f"Using available connection: {request.target_id}")
        else:
            # Create a localhost connection for testing
            logger.info("No SSH connections available, creating localhost connection for testing")
            try:
                import getpass
                localhost_config = SSHConnection(
                    host="127.0.0.1",
                    port=22,
                    username=getpass.getuser(),
                    password="",  # Will use system auth
                    name="localhost"
                )
                localhost_id = f"{getpass.getuser()}@127.0.0.1:22"
                result = analyzer.ssh_manager.add_connection(localhost_id, localhost_config)
                if result["success"]:
                    request.target_id = localhost_id
                    logger.info(f"Created localhost connection: {request.target_id}")
                else:
                    # If localhost SSH fails, run analysis without SSH (local mode)
                    logger.warning("SSH to localhost failed, running in local mode")
                    return await analyze_security_local(request)
            except Exception as e:
                logger.warning(f"Failed to create localhost connection: {e}, running in local mode")
                return await analyze_security_local(request)
    
    try:
        logger.info(f"Processing security query for {request.target_id}: {request.query[:100]}...")
        
        # Handle conversation context if session_id is provided
        conversation_context = ""
        if request.session_id and context_manager:
            logger.info(f"🔍 Using existing session: {request.session_id}")
            # Get or create session
            session = context_manager.get_session(request.session_id)
            if not session:
                # Create new session if it doesn't exist
                request.session_id = context_manager.create_session(request.target_id)
                logger.info(f"Created new session: {request.session_id}")
            
            # Add user message to context
            context_manager.add_user_message(request.session_id, request.query, {"target_id": request.target_id})
            
            # Get conversation context
            conversation_context = context_manager.get_conversation_context(request.session_id)
            logger.info(f"📝 Context length: {len(conversation_context)} chars")
            
            # Update target system if changed
            if request.target_id:
                context_manager.set_target_system(request.session_id, request.target_id)
        elif context_manager:
            # No session_id provided, create new session
            request.session_id = context_manager.create_session(request.target_id)
            logger.info(f"💬 Created new session (no session_id provided): {request.session_id}")
            context_manager.add_user_message(request.session_id, request.query, {"target_id": request.target_id})
        
        # Pass conversation context to analyzer
        result = analyzer.analyze_security_query(
            query=request.query, 
            target_id=request.target_id,
            conversation_context=conversation_context
        )
        
        # Add assistant response to context if session exists
        if request.session_id and context_manager:
            response_content = result.get("response", "") or result.get("analysis_summary", "")
            if response_content:
                context_manager.add_assistant_message(
                    request.session_id, 
                    response_content, 
                    {
                        "target_id": request.target_id,
                        "findings_count": len(result.get("findings", [])),
                        "risk_level": result.get("risk_level")
                    }
                )
        
        # Add session info to response
        if request.session_id:
            result["session_id"] = request.session_id
        
        return SecurityResponse(
            success=result.get("success", True),
            response=result.get("response"),
            analysis_summary=result.get("analysis_summary"),
            findings=result.get("findings", []),
            recommendations=result.get("recommendations", []),
            risk_level=result.get("risk_level"),
            target=result.get("target"),
            data=result,
            error=result.get("error")
        )
        
    except Exception as e:
        logger.error(f"Analysis failed: {str(e)}")
        raise HTTPException(status_code=500, detail=f"Analysis failed: {str(e)}")

@app.post("/execute")
async def execute_command(command: str, target_id: str):
    """Execute a command on remote system"""
    if not analyzer:
        raise HTTPException(status_code=500, detail="Analyzer not initialized")
    
    try:
        result = analyzer.ssh_manager.execute_command(target_id, command)
        return result
    except Exception as e:
        logger.error(f"Command execution failed: {e}")
        return {"success": False, "error": str(e)}

async def analyze_security_local(request: SecurityQuery):
    """Fallback local analysis when SSH is not available"""
    logger.info("Running security analysis in local mode (no SSH)")
    
    try:
        import subprocess
        
        # Simple local analysis without SSH
        findings = []
        
        # Basic system info
        try:
            result = subprocess.run(["uname", "-a"], capture_output=True, text=True, timeout=10)
            if result.returncode == 0:
                findings.append({
                    "category": "SYSTEM_INFO",
                    "severity": "LOW",
                    "finding": f"System information: {result.stdout.strip()}",
                    "details": {"uname": result.stdout.strip()},
                    "remediation": "System appears to be running normally"
                })
        except Exception as e:
            logger.warning(f"Failed to get system info: {e}")
        
        # Check if running as root (security concern)
        try:
            result = subprocess.run(["whoami"], capture_output=True, text=True, timeout=5)
            if result.returncode == 0:
                username = result.stdout.strip()
                if username == "root":
                    findings.append({
                        "category": "USER_SECURITY",
                        "severity": "HIGH", 
                        "finding": "Running as root user",
                        "details": {"user": username},
                        "remediation": "Avoid running applications as root when possible"
                    })
                else:
                    findings.append({
                        "category": "USER_SECURITY",
                        "severity": "LOW",
                        "finding": f"Running as user: {username}",
                        "details": {"user": username},
                        "remediation": "Good - not running as root"
                    })
        except Exception as e:
            logger.warning(f"Failed to get user info: {e}")
        
        analysis_result = {
            "analysis_summary": f"Local security analysis completed for query: {request.query}",
            "findings": findings,
            "recommendations": [
                "Set up SSH connections for remote system analysis",
                "Configure proper authentication for target systems",
                "Review system security regularly"
            ],
            "risk_level": "LOW",
            "mode": "local_fallback"
        }
        
        return SecurityResponse(
            success=True,
            data=analysis_result
        )
        
    except Exception as e:
        logger.error(f"Local analysis failed: {e}")
        return SecurityResponse(
            success=False,
            error=f"Local analysis failed: {str(e)}"
        )

# LLM Provider Management
@app.get("/llm/providers")
async def get_llm_providers():
    """Get information about available LLM providers"""
    try:
        from llm_providers import get_provider_info
        providers = get_provider_info()
        
        # Add current provider info
        current_info = {}
        if analyzer:
            current_info = {
                "current_provider": analyzer.llm_provider.config.provider,
                "current_model": analyzer.llm_provider.config.model,
                "temperature": analyzer.llm_provider.config.temperature
            }
        
        return {
            "current": current_info,
            "available_providers": providers
        }
    except Exception as e:
        logger.error(f"Failed to get LLM provider info: {e}")
        return {"error": str(e)}

@app.get("/llm/test")
async def test_llm_provider():
    """Test the current LLM provider with a simple query"""
    if not analyzer:
        return {"error": "Analyzer not initialized"}
    
    try:
        # Simple test query
        test_response = analyzer.llm.invoke("Say 'Hello from NixProbe!' and confirm you are working.")
        return {
            "success": True,
            "provider": analyzer.llm_provider.config.provider,
            "model": analyzer.llm_provider.config.model,
            "response": test_response.content if hasattr(test_response, 'content') else str(test_response)
        }
    except Exception as e:
        logger.error(f"LLM test failed: {e}")
        return {"success": False, "error": str(e)}

# Get available security tools/capabilities
@app.get("/tools")
async def get_tools():
    """Get list of available security analysis tools"""
    if not analyzer:
        return {"error": "Analyzer not initialized"}
    
    tools = []
    for tool in analyzer.tools:
        tools.append({
            "name": tool.name,
            "description": tool.description
        })
    
    return {
        "tools": tools,
        "total_tools": len(tools)
    }

# Example queries endpoint
@app.get("/examples")
async def get_example_queries():
    """Get example security queries"""
    examples = [
        {
            "category": "System Information",
            "query": "Get basic system information including OS version, kernel, and uptime",
            "description": "Gather fundamental system details"
        },
        {
            "category": "User Security",
            "query": "Analyze user accounts and check for security issues",
            "description": "Review user accounts, permissions, and access"
        },
        {
            "category": "Network Security",
            "query": "Scan for open ports and running network services",
            "description": "Analyze network services and potential attack vectors"
        },
        {
            "category": "File Permissions",
            "query": "Check for world-writable files and incorrect permissions",
            "description": "Find files with dangerous permissions"
        },
        {
            "category": "SUID Analysis",
            "query": "Find and analyze SUID/SGID binaries for security risks",
            "description": "Locate potentially dangerous SUID binaries"
        },
        {
            "category": "Log Analysis",
            "query": "Analyze authentication logs for failed login attempts",
            "description": "Review security-related log entries"
        },
        {
            "category": "Process Analysis",
            "query": "List running processes and check for suspicious activities",
            "description": "Analyze currently running processes"
        },
        {
            "category": "Contextual Follow-up",
            "query": "What about the network configuration?",
            "description": "Example of contextual follow-up question"
        },
        {
            "category": "Contextual Follow-up", 
            "query": "Check those directories again",
            "description": "Reference to previous commands in conversation"
        },
        {
            "category": "Contextual Analysis",
            "query": "Are there any security issues with the services we found earlier?",
            "description": "Build upon previous analysis results"
        }
    ]
    
    return {"examples": examples}

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(
        "main:app", 
        host="0.0.0.0", 
        port=8000, 
        reload=True,
        reload_excludes=["logs/*", "*.log"],
        log_level="info"
    )
