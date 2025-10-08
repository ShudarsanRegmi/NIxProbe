#!/usr/bin/env python3
"""
NixProbe Backend - Minimal FastAPI service with LangChain
"""

import os
import json
import logging
import traceback
import uvicorn
from typing import Dict, Any
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from dotenv import load_dotenv

# Load environment variables
load_dotenv()

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Import our security analyzer
try:
    from security_analyzer import SecurityAnalyzer
    logger.info("✅ SecurityAnalyzer imported successfully")
except Exception as e:
    logger.error(f"❌ Failed to import SecurityAnalyzer: {e}")
    logger.error(f"Traceback: {traceback.format_exc()}")
    SecurityAnalyzer = None

# Initialize FastAPI app
app = FastAPI(
    title="NixProbe Security Analysis API",
    description="Linux security analysis using LangChain and OpenAI",
    version="1.0.0"
)

# Add CORS middleware for frontend
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://localhost:3000"],  # Vite and React default ports
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Initialize the security analyzer
try:
    analyzer = SecurityAnalyzer()
    logger.info("✅ Security analyzer initialized successfully")
except Exception as e:
    logger.error(f"❌ Failed to initialize security analyzer: {e}")
    analyzer = None

# Request/Response models
class SecurityQuery(BaseModel):
    query: str
    format: str = "json"  # json or pretty

class SecurityResponse(BaseModel):
    success: bool
    data: Dict[str, Any] = None
    error: str = None

# Health check endpoint
@app.get("/")
async def root():
    return {
        "service": "NixProbe Security Analysis API",
        "status": "running",
        "version": "1.0.0",
        "analyzer_ready": analyzer is not None
    }

@app.get("/health")
async def health_check():
    langsmith_status = {
        "enabled": os.getenv("LANGSMITH_TRACING") == "true",
        "project": os.getenv("LANGSMITH_PROJECT", "nixprobe-security"),
        "api_key_configured": bool(os.getenv("LANGSMITH_API_KEY"))
    }
    
    return {
        "status": "healthy",
        "analyzer_ready": analyzer is not None,
        "api_key_configured": bool(os.getenv("OPENAI_API_KEY")),
        "langsmith": langsmith_status,
        "tracing_enabled": getattr(analyzer, 'tracing_enabled', False) if analyzer else False
    }

# Main security analysis endpoint
@app.post("/analyze", response_model=SecurityResponse)
async def analyze_security(request: SecurityQuery):
    """Analyze security query using LangChain and OpenAI"""
    
    if not analyzer:
        raise HTTPException(
            status_code=500, 
            detail="Security analyzer not initialized. Check OpenAI API key."
        )
    
    if not request.query or not request.query.strip():
        raise HTTPException(
            status_code=400,
            detail="Query cannot be empty"
        )
    
    try:
        logger.info(f"Processing security query: {request.query[:100]}...")
        
        # Analyze the security query
        result = analyzer.analyze_security_query(request.query)
        
        return SecurityResponse(
            success=True,
            data=result
        )
        
    except Exception as e:
        logger.error(f"Analysis failed: {str(e)}")
        raise HTTPException(
            status_code=500,
            detail=f"Analysis failed: {str(e)}"
        )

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
            "category": "SUID Binaries",
            "query": "Check for SUID binaries on the system",
            "description": "Find and analyze SUID/SGID binaries for potential security risks"
        },
        {
            "category": "Network Security", 
            "query": "What services are running and listening on ports?",
            "description": "List running services and network ports"
        },
        {
            "category": "Log Analysis",
            "query": "Analyze recent security events in logs", 
            "description": "Review authentication logs and security events"
        },
        {
            "category": "Firewall",
            "query": "Show me current firewall rules",
            "description": "Display and analyze firewall configuration"
        },
        {
            "category": "Vulnerabilities",
            "query": "Are there any vulnerable packages installed?",
            "description": "Check for packages with known security vulnerabilities"
        },
        {
            "category": "System Info",
            "query": "Get system inventory and basic information", 
            "description": "Gather basic system information and inventory"
        },
        {
            "category": "Directory Listing",
            "query": "List contents of /home directory",
            "description": "List files and directories with permissions and details"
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
        log_level="info"
    )
