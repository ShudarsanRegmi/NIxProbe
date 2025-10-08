#!/usr/bin/env python3
"""
Simplified Security Analyzer for NixProbe
"""

import os
import json
import subprocess
import logging
from typing import Dict, List, Any, Optional
from datetime import datetime

from langchain_openai import ChatOpenAI
from langchain.tools import StructuredTool
from langchain.agents import create_react_agent, AgentExecutor
from langchain_core.prompts import PromptTemplate

# Import LangSmith for tracing
try:
    from langsmith import Client
    LANGSMITH_AVAILABLE = True
except ImportError:
    LANGSMITH_AVAILABLE = False
    print("LangSmith not available - install with: pip install langsmith")

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

class SecurityAnalyzer:
    """Simplified security analysis class using LangChain with LangSmith tracing"""
    
    def __init__(self, api_key: str = None):
        self.api_key = api_key or os.getenv("OPENAI_API_KEY")
        if not self.api_key:
            raise ValueError("OpenAI API key not provided. Set OPENAI_API_KEY environment variable.")
        
        # Setup LangSmith tracing if available
        self._setup_langsmith_tracing()
            
        self.llm = ChatOpenAI(
            model="gpt-4o-mini",
            api_key=self.api_key,
            temperature=0.1
        )
        self.tools = self._initialize_tools()
        self.agent = self._create_agent()
    
    def _setup_langsmith_tracing(self):
        """Setup LangSmith tracing configuration"""
        if LANGSMITH_AVAILABLE and os.getenv("LANGSMITH_TRACING") == "true":
            try:
                # Initialize LangSmith client
                self.langsmith_client = Client(
                    api_key=os.getenv("LANGSMITH_API_KEY"),
                    api_url=os.getenv("LANGSMITH_ENDPOINT", "https://api.smith.langchain.com")
                )
                
                # Set environment variables for automatic tracing
                os.environ["LANGCHAIN_TRACING_V2"] = "true"
                os.environ["LANGCHAIN_PROJECT"] = os.getenv("LANGSMITH_PROJECT", "nixprobe-security")
                
                logger.info("✅ LangSmith tracing enabled")
                self.tracing_enabled = True
                
            except Exception as e:
                logger.warning(f"⚠️ LangSmith setup failed: {e}")
                self.tracing_enabled = False
        else:
            logger.info("ℹ️ LangSmith tracing disabled")
            self.tracing_enabled = False
        
    def _initialize_tools(self) -> List[StructuredTool]:
        """Initialize security analysis tools"""
        return [
            StructuredTool.from_function(
                func=self._check_suid_binaries,
                name="check_suid_binaries",
                description="Find and analyze SUID/SGID binaries on the system"
            ),
            StructuredTool.from_function(
                func=self._scan_services_ports,
                name="scan_services_ports", 
                description="List running services and listening network ports"
            ),
            StructuredTool.from_function(
                func=self._analyze_security_logs,
                name="analyze_security_logs",
                description="Analyze recent security-related events in system logs"
            ),
            StructuredTool.from_function(
                func=self._check_firewall_rules,
                name="check_firewall_rules",
                description="Display and analyze current firewall rules"
            ),
            StructuredTool.from_function(
                func=self._check_vulnerable_packages,
                name="check_vulnerable_packages",
                description="Check for packages with known vulnerabilities"
            ),
            StructuredTool.from_function(
                func=self._get_system_info,
                name="get_system_info",
                description="Get basic system information and inventory"
            ),
            StructuredTool.from_function(
                func=self._list_directory,
                name="list_directory",
                description="List contents of a specified directory. Input should be the directory path."
            )
        ]
    
    def _create_agent(self) -> AgentExecutor:
        """Create the security analysis agent"""
        
        # ReAct prompt template with all required variables
        security_prompt = PromptTemplate.from_template("""
Answer the following questions as best you can. You have access to the following tools:

{tools}

Use the following format:

Question: the input question you must answer
Thought: you should always think about what to do
Action: the action to take, should be one of [{tool_names}]
Action Input: the input to the action
Observation: the result of the action
... (this Thought/Action/Action Input/Observation can repeat N times)
Thought: I now know the final answer
Final Answer: the final answer to the original input question as JSON in this format:
{{
    "analysis_summary": "What you analyzed",
    "findings": [{{"category": "category", "severity": "LOW|MEDIUM|HIGH|CRITICAL", "finding": "description", "details": {{}}, "remediation": "solution"}}],
    "recommendations": ["recommendation1", "recommendation2"],
    "risk_level": "LOW|MEDIUM|HIGH|CRITICAL"
}}

Begin!

Question: {input}
Thought:{agent_scratchpad}""")
        
        agent = create_react_agent(
            llm=self.llm,
            tools=self.tools,
            prompt=security_prompt
        )
        
        return AgentExecutor(
            agent=agent,
            tools=self.tools,
            verbose=True,  # Enable verbose for debugging
            handle_parsing_errors=True,
            max_iterations=8,
            max_execution_time=45,  # 45 seconds timeout
            early_stopping_method="generate"
        )
    
    def _safe_command(self, cmd: str, timeout: int = 30) -> Dict[str, Any]:
        """Safely execute system commands"""
        try:
            result = subprocess.run(
                cmd, 
                shell=True,
                capture_output=True, 
                text=True, 
                timeout=timeout
            )
            return {
                "success": True,
                "stdout": result.stdout,
                "stderr": result.stderr,
                "returncode": result.returncode
            }
        except subprocess.TimeoutExpired:
            return {"success": False, "error": f"Command timed out after {timeout}s"}
        except Exception as e:
            return {"success": False, "error": str(e)}
    
    def _check_suid_binaries(self) -> str:
        """Find SUID and SGID binaries"""
        logger.info("Checking SUID/SGID binaries")
        
        suid_result = self._safe_command("find / -type f -perm -4000 2>/dev/null | head -20")
        sgid_result = self._safe_command("find / -type f -perm -2000 2>/dev/null | head -10")
        
        findings = []
        
        if suid_result["success"]:
            suid_files = [f.strip() for f in suid_result["stdout"].split('\n') if f.strip()]
            for suid_file in suid_files:
                findings.append({"type": "SUID", "path": suid_file})
        
        if sgid_result["success"]:
            sgid_files = [f.strip() for f in sgid_result["stdout"].split('\n') if f.strip()]
            for sgid_file in sgid_files:
                findings.append({"type": "SGID", "path": sgid_file})
        
        return json.dumps({
            "suid_sgid_binaries": findings,
            "total_suid": len([f for f in findings if f["type"] == "SUID"]),
            "total_sgid": len([f for f in findings if f["type"] == "SGID"])
        })
    
    def _scan_services_ports(self) -> str:
        """Scan for running services and listening ports"""
        logger.info("Scanning services and ports")
        
        ports_result = self._safe_command("ss -tlnp")
        services_result = self._safe_command("systemctl list-units --type=service --state=running --no-pager")
        
        findings = {"listening_ports": [], "running_services": []}
        
        if ports_result["success"]:
            lines = ports_result["stdout"].split('\n')[1:]  # Skip header
            for line in lines:
                if line.strip() and 'LISTEN' in line:
                    parts = line.split()
                    if len(parts) >= 4:
                        findings["listening_ports"].append({
                            "protocol": parts[0],
                            "address": parts[3],
                            "process": parts[-1] if len(parts) > 4 else "unknown"
                        })
        
        if services_result["success"]:
            lines = services_result["stdout"].split('\n')[1:]
            for line in lines:
                if "running" in line and line.strip():
                    service = line.split()[0]
                    findings["running_services"].append(service)
        
        return json.dumps(findings)
    
    def _analyze_security_logs(self) -> str:
        """Analyze security logs"""
        logger.info("Analyzing security logs")
        
        auth_result = self._safe_command("journalctl -n 50 -u ssh --no-pager -q")
        failed_result = self._safe_command("journalctl -n 50 --grep 'Failed\\|failed' --no-pager -q")
        
        findings = {"auth_events": [], "failed_attempts": 0, "recent_logins": []}
        
        if failed_result["success"]:
            failed_lines = failed_result["stdout"].split('\n')
            findings["failed_attempts"] = len([l for l in failed_lines if l.strip()])
            findings["auth_events"] = [l.strip() for l in failed_lines[:10] if l.strip()]
        
        return json.dumps(findings)
    
    def _check_firewall_rules(self) -> str:
        """Check firewall configuration"""
        logger.info("Checking firewall rules")
        
        ufw_result = self._safe_command("ufw status verbose")
        iptables_result = self._safe_command("iptables -L -n")
        
        findings = {"firewall_active": False, "rules": []}
        
        if ufw_result["success"]:
            findings["ufw_status"] = ufw_result["stdout"]
            findings["firewall_active"] = "Status: active" in ufw_result["stdout"]
        
        if iptables_result["success"]:
            findings["iptables_rules"] = iptables_result["stdout"].split('\n')[:20]
        
        return json.dumps(findings)
    
    def _check_vulnerable_packages(self) -> str:
        """Check for vulnerable packages"""
        logger.info("Checking vulnerable packages")
        
        upgrades_result = self._safe_command("apt list --upgradable 2>/dev/null")
        
        findings = {"upgrades_available": [], "package_count": 0}
        
        if upgrades_result["success"]:
            lines = upgrades_result["stdout"].split('\n')[1:]  # Skip header
            for line in lines:
                if line.strip() and "upgradable" in line:
                    pkg_name = line.split('/')[0] if '/' in line else line.split()[0]
                    findings["upgrades_available"].append(pkg_name)
        
        # Get package count
        count_result = self._safe_command("dpkg -l | wc -l")
        if count_result["success"]:
            try:
                findings["package_count"] = int(count_result["stdout"].strip())
            except:
                findings["package_count"] = 0
        
        return json.dumps(findings)
    
    def _get_system_info(self) -> str:
        """Get system information"""
        logger.info("Getting system information")
        
        info = {}
        
        # OS info
        os_result = self._safe_command("lsb_release -d")
        if os_result["success"]:
            info["os"] = os_result["stdout"].strip()
        
        # Kernel info
        kernel_result = self._safe_command("uname -r")
        if kernel_result["success"]:
            info["kernel"] = kernel_result["stdout"].strip()
        
        # Uptime
        uptime_result = self._safe_command("uptime")
        if uptime_result["success"]:
            info["uptime"] = uptime_result["stdout"].strip()
        
        return json.dumps(info)
    
    def _list_directory(self, directory_path: str = ".") -> str:
        """List contents of a directory"""
        logger.info(f"Listing directory: {directory_path}")
        
        # Sanitize the directory path to prevent command injection
        import re
        if not re.match(r'^[a-zA-Z0-9/_.-]+$', directory_path):
            return json.dumps({
                "error": "Invalid directory path. Only alphanumeric, /, _, ., and - characters allowed.",
                "directory": directory_path,
                "contents": []
            })
        
        # Check if directory exists and is readable
        if not os.path.exists(directory_path):
            return json.dumps({
                "error": f"Directory '{directory_path}' does not exist",
                "directory": directory_path,
                "contents": []
            })
        
        if not os.path.isdir(directory_path):
            return json.dumps({
                "error": f"'{directory_path}' is not a directory",
                "directory": directory_path,
                "contents": []
            })
        
        try:
            # Use ls -la for detailed listing
            result = self._safe_command(f"ls -la '{directory_path}'")
            
            if result["success"]:
                lines = result["stdout"].strip().split('\n')
                contents = []
                
                # Skip first line (total) and parse each entry
                for line in lines[1:] if len(lines) > 1 else lines:
                    if line.strip():
                        parts = line.split()
                        if len(parts) >= 9:
                            entry = {
                                "permissions": parts[0],
                                "links": parts[1],
                                "owner": parts[2],
                                "group": parts[3],
                                "size": parts[4],
                                "date": " ".join(parts[5:8]),
                                "name": " ".join(parts[8:]),
                                "type": "directory" if parts[0].startswith('d') else "file"
                            }
                            contents.append(entry)
                
                return json.dumps({
                    "directory": directory_path,
                    "contents": contents,
                    "total_items": len(contents),
                    "error": None
                })
            else:
                return json.dumps({
                    "error": f"Failed to list directory: {result.get('error', 'Unknown error')}",
                    "directory": directory_path,
                    "contents": []
                })
                
        except Exception as e:
            return json.dumps({
                "error": f"Exception while listing directory: {str(e)}",
                "directory": directory_path,
                "contents": []
            })
    
    def _simple_analysis(self, query: str) -> Dict[str, Any]:
        """Simple analysis without agent for basic queries"""
        query_lower = query.lower()
        
        # Map simple queries to tools
        if "suid" in query_lower or "binary" in query_lower:
            result = self._check_suid_binaries()
            data = json.loads(result)
            return {
                "analysis_summary": "SUID/SGID binary analysis completed",
                "findings": [{
                    "category": "SUID_BINARIES",
                    "severity": "MEDIUM",
                    "finding": f"Found {data.get('total_suid', 0)} SUID and {data.get('total_sgid', 0)} SGID binaries",
                    "details": data,
                    "remediation": "Review SUID binaries for security risks"
                }],
                "recommendations": ["Regularly audit SUID/SGID binaries", "Remove unnecessary SUID bits"],
                "risk_level": "MEDIUM"
            }
        elif "service" in query_lower or "port" in query_lower:
            result = self._scan_services_ports()
            data = json.loads(result)
            return {
                "analysis_summary": "Network services and ports analysis completed",
                "findings": [{
                    "category": "SERVICES_PORTS",
                    "severity": "LOW",
                    "finding": f"Found {len(data.get('listening_ports', []))} listening ports and {len(data.get('running_services', []))} running services",
                    "details": data,
                    "remediation": "Review running services and close unnecessary ports"
                }],
                "recommendations": ["Close unused ports", "Review service configurations"],
                "risk_level": "LOW"
            }
        elif "system" in query_lower or "info" in query_lower:
            result = self._get_system_info()
            data = json.loads(result)
            return {
                "analysis_summary": "System information gathered",
                "findings": [{
                    "category": "SYSTEM_INFO",
                    "severity": "LOW",
                    "finding": "System information collected successfully",
                    "details": data,
                    "remediation": "Keep system updated"
                }],
                "recommendations": ["Regular system updates", "Monitor system health"],
                "risk_level": "LOW"
            }
        elif "list" in query_lower or "ls" in query_lower or "directory" in query_lower:
            # Extract directory path from query if provided
            import re
            dir_match = re.search(r'/[a-zA-Z0-9/_.-]*', query)
            directory_path = dir_match.group() if dir_match else "."
            
            result = self._list_directory(directory_path)
            data = json.loads(result)
            
            if data.get("error"):
                return {
                    "analysis_summary": f"Failed to list directory: {directory_path}",
                    "findings": [{
                        "category": "DIRECTORY_LISTING",
                        "severity": "LOW",
                        "finding": f"Error accessing directory: {data['error']}",
                        "details": data,
                        "remediation": "Check directory path and permissions"
                    }],
                    "recommendations": ["Verify directory exists", "Check access permissions"],
                    "risk_level": "LOW"
                }
            else:
                return {
                    "analysis_summary": f"Directory listing for {directory_path}",
                    "findings": [{
                        "category": "DIRECTORY_LISTING",
                        "severity": "LOW",
                        "finding": f"Successfully listed {data.get('total_items', 0)} items in {directory_path}",
                        "details": data,
                        "remediation": "Review directory contents for security"
                    }],
                    "recommendations": ["Check file permissions", "Review sensitive files"],
                    "risk_level": "LOW"
                }
        else:
            return None

    def analyze_security_query(self, query: str) -> Dict[str, Any]:
        """Main method to analyze security queries with tracing"""
        try:
            logger.info(f"🔍 Analyzing security query: {query[:100]}...")
            
            # Try simple analysis first for common queries
            simple_result = self._simple_analysis(query)
            if simple_result:
                logger.info("✅ Used simple analysis approach")
                return simple_result
            
            # Add metadata for tracing
            metadata = {
                "query_type": "security_analysis",
                "query_length": len(query),
                "tools_available": len(self.tools)
            }
            
            # Execute with tracing context
            if self.tracing_enabled:
                # Use LangSmith tracing context
                result = self.agent.invoke(
                    {
                        "input": query,
                        "tool_names": [tool.name for tool in self.tools]
                    },
                    config={
                        "metadata": metadata,
                        "tags": ["security-analysis", "nixprobe"]
                    }
                )
            else:
                result = self.agent.invoke({
                    "input": query,
                    "tool_names": [tool.name for tool in self.tools]
                })
            
            # Try to extract JSON from response
            output = result.get("output", "")
            
            # Look for JSON in the response
            try:
                if "```json" in output:
                    json_start = output.find("```json") + 7
                    json_end = output.find("```", json_start)
                    json_str = output[json_start:json_end].strip()
                elif output.strip().startswith('{'):
                    json_str = output.strip()
                else:
                    # If no JSON found, create a basic response
                    return {
                        "analysis_summary": "Security analysis completed",
                        "findings": [],
                        "recommendations": ["Review the analysis output for details"],
                        "risk_level": "MEDIUM",
                        "raw_output": output
                    }
                
                parsed_result = json.loads(json_str)
                return parsed_result
                
            except json.JSONDecodeError as e:
                logger.error(f"JSON parse error: {e}")
                return {
                    "analysis_summary": "Analysis completed with parsing issues",
                    "findings": [],
                    "recommendations": ["Check the raw output for details"],
                    "risk_level": "MEDIUM", 
                    "raw_output": output,
                    "parse_error": str(e)
                }
                
        except Exception as e:
            logger.error(f"Analysis error: {e}")
            return {
                "analysis_summary": "Error during security analysis",
                "findings": [],
                "recommendations": ["Check system permissions and API key"],
                "risk_level": "HIGH",
                "error": str(e)
            }
