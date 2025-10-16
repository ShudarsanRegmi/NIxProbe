"""
Remote Security Analyzer for NixProbe
Performs security analysis on remote Linux systems via SSH
"""

import os
import json
import logging
import re
import time
from typing import Dict, Any, List, Optional
from dataclasses import dataclass
from datetime import datetime

# LangChain imports
from langchain.agents import AgentExecutor, create_react_agent
from langchain.tools import StructuredTool
from langchain.prompts import PromptTemplate

from ssh_manager import SSHManager
from llm_providers import create_llm_provider, get_provider_info
from security_scenarios import SecurityScenarios

logger = logging.getLogger(__name__)

class RemoteSecurityAnalyzer:
    """Security analyzer that works with remote systems via SSH"""
    
    def __init__(self):
        # Initialize LLM provider (agnostic to specific provider)
        try:
            self.llm_provider = create_llm_provider()
            self.llm = self.llm_provider.get_langchain_llm()
            logger.info(f"✅ LLM Provider initialized: {self.llm_provider.config.provider} ({self.llm_provider.config.model})")
        except Exception as e:
            logger.error(f"❌ Failed to initialize LLM provider: {e}")
            raise ValueError(f"LLM provider initialization failed: {e}")
            
        self.ssh_manager = SSHManager()
        self.current_target = None  # Currently active target system
        
        # Initialize security scenarios
        self.security_scenarios = SecurityScenarios(self.ssh_manager)
        
        # Initialize tools
        self.tools = self._initialize_tools()
        self.agent = self._create_agent()
        
        # Setup LangSmith tracing
        self._setup_langsmith_tracing()
        
        logger.info("✅ Remote Security Analyzer initialized")
        
    def _setup_langsmith_tracing(self):
        """Setup LangSmith tracing"""
        if os.getenv("LANGSMITH_TRACING") == "true":
            os.environ["LANGCHAIN_TRACING_V2"] = "true"
            os.environ["LANGCHAIN_ENDPOINT"] = os.getenv("LANGSMITH_ENDPOINT", "https://api.smith.langchain.com")
            os.environ["LANGCHAIN_API_KEY"] = os.getenv("LANGSMITH_API_KEY")
            os.environ["LANGCHAIN_PROJECT"] = os.getenv("LANGSMITH_PROJECT", "nixprobe-security")
            self.tracing_enabled = True
            logger.info("✅ LangSmith tracing enabled")
        else:
            self.tracing_enabled = False
    
    def _initialize_tools(self) -> List[StructuredTool]:
        """Initialize security analysis tools"""
        return [
            StructuredTool.from_function(
                func=self._execute_command,
                name="execute_command",
                description="Execute any Linux command on the target system. Use this for gathering system information, checking configurations, analyzing logs, etc. Input should be the command to execute."
            ),
            StructuredTool.from_function(
                func=self._check_suid_binaries,
                name="check_suid_binaries",
                description="Find and analyze SUID/SGID binaries on the target system"
            ),
            StructuredTool.from_function(
                func=self._scan_network_services,
                name="scan_network_services",
                description="Scan for running services and listening ports on the target system"
            ),
            StructuredTool.from_function(
                func=self._analyze_system_logs,
                name="analyze_system_logs",
                description="Analyze system and security logs for suspicious activities"
            ),
            StructuredTool.from_function(
                func=self._check_user_accounts,
                name="check_user_accounts",
                description="Analyze user accounts, groups, and access permissions"
            ),
            StructuredTool.from_function(
                func=self._check_file_permissions,
                name="check_file_permissions",
                description="Check file and directory permissions for security issues. Optionally specify a path to check."
            ),
            StructuredTool.from_function(
                func=self._analyze_network_configuration,
                name="analyze_network_configuration",
                description="Analyze network configuration, firewall rules, and routing"
            ),
            StructuredTool.from_function(
                func=self._run_security_scenario,
                name="run_security_scenario",
                description="Run a comprehensive security scenario. Available scenarios: network_security, user_privileges, filesystem_security, process_security, system_hardening, cryptographic_analysis, kernel_hardening. Input should be the scenario name."
            ),
            StructuredTool.from_function(
                func=self._run_all_scenarios,
                name="run_all_security_scenarios",
                description="Run all available security scenarios for comprehensive system assessment"
            )
        ]
    
    def _create_agent(self) -> AgentExecutor:
        """Create the security analysis agent"""
        
                # Create enhanced prompt template
        template = """You are NixProbe, a helpful Linux system assistant that can execute commands and perform security analysis with conversation memory.

🎯 **Your Role**: Execute Linux commands, provide system information, and perform security analysis while maintaining conversation context.

**Context Awareness**:
- You can remember previous commands and their outputs within this conversation
- Reference earlier findings and build upon previous analysis
- If the user says "check that again" or "what about the previous results", refer to conversation history
- Maintain continuity across multiple related requests

**Available Tools**:
{tools}

**How to respond**:

1. **For simple command requests** (like "get current user", "check disk space", "list files"):
   - Use execute_command tool to run the appropriate Linux command
   - Provide the output in a clear, readable format
   - If this is a follow-up to previous commands, mention the relationship

2. **For security analysis requests** (like "scan for vulnerabilities", "security audit"):
   - Use multiple tools to gather security information
   - Reference any previous security findings from this conversation
   - Build upon earlier analysis where relevant

3. **For follow-up questions** (like "what about ports?", "check that directory", "any updates?"):
   - Consider the conversation context to understand what the user is referring to
   - Use appropriate tools to provide the requested follow-up information

4. **For conversational queries** (greetings, help):
   - Answer directly without using tools
   - Acknowledge any ongoing analysis or previous work if relevant

**Command Examples**:
- "get current user" → run `whoami` or `id`
- "check disk space" → run `df -h`
- "list running processes" → run `ps aux`
- "show network connections" → run `netstat -tulpn` or `ss -tulpn`
- "check that directory again" → refer to previous directory mentioned and run appropriate command

**CRITICAL: Always follow this EXACT format when using tools**:

Question: the input question you must answer
Thought: you should always think about what to do (consider conversation context)
Action: the action to take, should be one of [{tool_names}]
Action Input: the input to the action
Observation: the result of the action
... (this Thought/Action/Action Input/Observation can repeat N times)
Thought: I now know the final answer (integrate with conversation context if relevant)
Final Answer: the final answer to the original input question

**Context Integration**: If the input contains conversation history, use it to provide more relevant and contextual responses.

Question: {input}
Thought:{agent_scratchpad}"""

        prompt = PromptTemplate.from_template(template)
        
        # Create ReAct agent  
        agent = create_react_agent(
            llm=self.llm,
            tools=self.tools,
            prompt=prompt
        )
        
        def handle_parsing_error(error) -> str:
            """Custom parsing error handler"""
            response = str(error)
            if "Could not parse LLM output:" in response:
                # Extract the actual LLM output from the error
                start_idx = response.find("Could not parse LLM output: `") + 30
                end_idx = response.find("`\nFor troubleshooting")
                if start_idx > 29 and end_idx > start_idx:
                    llm_output = response[start_idx:end_idx]
                    return f"Tool execution completed. Output: {llm_output}"
                else:
                    return "Tool execution completed but output format was unclear."
            return "There was an issue processing the response. Please try rephrasing your request."
        
        return AgentExecutor(
            agent=agent,
            tools=self.tools,
            verbose=True,
            max_iterations=5,  # Reduced from 10
            max_execution_time=30,  # Reduced from 60
            early_stopping_method="force",
            handle_parsing_errors=handle_parsing_error
        )
    
    def set_target(self, connection_id: str) -> Dict[str, Any]:
        """Set the current target system for analysis"""
        self.current_target = connection_id
        return {"success": True, "target": connection_id}
    
    def _execute_command(self, command: str) -> str:
        """Execute a command on the target system"""
        if not self.current_target:
            return json.dumps({
                "success": False,
                "error": "No target system selected. Use set_target() first."
            })
        
        result = self.ssh_manager.execute_command(self.current_target, command)
        return json.dumps(result)
    
    def _check_suid_binaries(self) -> str:
        """Find SUID and SGID binaries"""
        if not self.current_target:
            return json.dumps({"success": False, "error": "No target system selected"})
            
        command = "find / -type f \\( -perm -4000 -o -perm -2000 \\) -exec ls -la {} \\; 2>/dev/null | head -50"
        result = self.ssh_manager.execute_command(self.current_target, command)
        
        if not result["success"]:
            return json.dumps(result)
        
        findings = {
            "suid_binaries": [],
            "sgid_binaries": [],
            "suspicious_findings": []
        }
        
        for line in result["stdout"].split('\n'):
            if line.strip():
                parts = line.split()
                if len(parts) >= 9:
                    permissions = parts[0]
                    filepath = ' '.join(parts[8:])
                    
                    binary_info = {
                        "path": filepath,
                        "permissions": permissions,
                        "owner": parts[2],
                        "group": parts[3],
                        "size": parts[4]
                    }
                    
                    if 's' in permissions[:4]:
                        findings["suid_binaries"].append(binary_info)
                    if 's' in permissions[4:7]:
                        findings["sgid_binaries"].append(binary_info)
                    
                    # Check for suspicious locations
                    if '/tmp/' in filepath or '/var/tmp/' in filepath:
                        findings["suspicious_findings"].append({
                            **binary_info,
                            "reason": "SUID/SGID binary in temporary directory"
                        })
        
        return json.dumps(findings)
    
    def _scan_network_services(self) -> str:
        """Scan for network services and ports"""
        if not self.current_target:
            return json.dumps({"success": False, "error": "No target system selected"})
            
        commands = {
            "listening_ports": "ss -tulnp",
            "running_services": "systemctl list-units --type=service --state=running --no-pager",
            "network_connections": "ss -tuln"
        }
        
        findings = {}
        
        for key, command in commands.items():
            result = self.ssh_manager.execute_command(self.current_target, command)
            if result["success"]:
                findings[key] = result["stdout"]
            else:
                findings[key] = f"Error: {result.get('error', 'Command failed')}"
        
        return json.dumps(findings)
    
    def _analyze_system_logs(self) -> str:
        """Analyze system logs for security events"""
        if not self.current_target:
            return json.dumps({"success": False, "error": "No target system selected"})
            
        commands = {
            "auth_failures": "grep -i 'failed\\|failure\\|invalid' /var/log/auth.log 2>/dev/null | tail -20 || grep -i 'failed\\|failure\\|invalid' /var/log/secure 2>/dev/null | tail -20",
            "sudo_usage": "grep -i sudo /var/log/auth.log 2>/dev/null | tail -10 || grep -i sudo /var/log/secure 2>/dev/null | tail -10",
            "last_logins": "last -10",
            "failed_logins": "lastb -10 2>/dev/null || echo 'lastb not available'"
        }
        
        findings = {}
        
        for key, command in commands.items():
            result = self.ssh_manager.execute_command(self.current_target, command)
            if result["success"]:
                findings[key] = result["stdout"]
            else:
                findings[key] = f"Error: {result.get('error', 'Command failed')}"
        
        return json.dumps(findings)
    
    def _check_user_accounts(self) -> str:
        """Check user accounts and permissions"""
        if not self.current_target:
            return json.dumps({"success": False, "error": "No target system selected"})
            
        commands = {
            "passwd_info": "cat /etc/passwd",
            "shadow_permissions": "ls -la /etc/shadow",
            "sudo_users": "grep -E '^(sudo|wheel|admin):' /etc/group",
            "users_with_shell": "grep -E '/bin/(bash|sh|zsh|fish)$' /etc/passwd",
            "empty_password_accounts": "awk -F: '($2 == \"\") {print $1}' /etc/shadow 2>/dev/null || echo 'Cannot read shadow file'"
        }
        
        findings = {}
        
        for key, command in commands.items():
            result = self.ssh_manager.execute_command(self.current_target, command)
            if result["success"]:
                findings[key] = result["stdout"]
            else:
                findings[key] = f"Error: {result.get('error', 'Command failed')}"
        
        return json.dumps(findings)
    
    def _check_file_permissions(self, path: str = "/etc") -> str:
        """Check file permissions for security issues"""
        if not self.current_target:
            return json.dumps({"success": False, "error": "No target system selected"})
            
        commands = {
            "world_writable": f"find {path} -type f -perm -002 2>/dev/null | head -20",
            "no_owner": f"find {path} -nouser -o -nogroup 2>/dev/null | head -20", 
            "sensitive_files": "ls -la /etc/passwd /etc/shadow /etc/group /etc/gshadow /etc/sudoers 2>/dev/null"
        }
        
        findings = {}
        
        for key, command in commands.items():
            result = self.ssh_manager.execute_command(self.current_target, command)
            if result["success"]:
                findings[key] = result["stdout"]
            else:
                findings[key] = f"Error: {result.get('error', 'Command failed')}"
        
        return json.dumps(findings)
    
    def _analyze_network_configuration(self) -> str:
        """Analyze network configuration"""
        if not self.current_target:
            return json.dumps({"success": False, "error": "No target system selected"})
            
        commands = {
            "iptables_rules": "iptables -L -n || echo 'iptables not accessible'",
            "ufw_status": "ufw status || echo 'ufw not available'",
            "open_ports": "nmap -sT -O localhost 2>/dev/null || ss -tulnp",
            "routing_table": "ip route show",
            "network_interfaces": "ip addr show"
        }
        
        findings = {}
        
        for key, command in commands.items():
            result = self.ssh_manager.execute_command(self.current_target, command)
            if result["success"]:
                findings[key] = result["stdout"]
            else:
                findings[key] = f"Error: {result.get('error', 'Command failed')}"
        
        return json.dumps(findings)
    
    def _run_security_scenario(self, scenario_name: str) -> str:
        """Run a specific security scenario"""
        if not self.current_target:
            return json.dumps({"success": False, "error": "No target system selected"})
        
        try:
            logger.info(f"🔍 Running security scenario: {scenario_name}")
            result = self.security_scenarios.run_scenario(scenario_name, self.current_target)
            
            # Convert command results to serializable format
            commands_executed = []
            for cmd_result in result.commands_executed:
                commands_executed.append({
                    "command": cmd_result.command,
                    "success": cmd_result.success,
                    "stdout": cmd_result.stdout[:1000],  # Limit output size
                    "stderr": cmd_result.stderr[:500] if cmd_result.stderr else "",
                    "execution_time": cmd_result.execution_time,
                    "timeout": cmd_result.timeout,
                    "error": cmd_result.error
                })
            
            # Convert to JSON format
            scenario_data = {
                "success": result.success,
                "scenario_name": result.scenario_name,
                "risk_level": result.risk_level,
                "findings": result.findings,
                "recommendations": result.recommendations,
                "analysis_summary": result.analysis.get("summary", f"Completed {result.scenario_name}"),
                "execution_time": result.execution_time,
                "commands_count": len(result.commands_executed),
                "commands_executed": commands_executed,
                "target_system": self.current_target
            }
            
            if not result.success:
                scenario_data["error"] = result.error
            
            return json.dumps(scenario_data)
            
        except Exception as e:
            logger.error(f"Security scenario failed: {e}")
            return json.dumps({
                "success": False,
                "error": str(e),
                "scenario_name": scenario_name,
                "target_system": self.current_target
            })
    
    def _run_all_scenarios(self) -> str:
        """Run all security scenarios"""
        if not self.current_target:
            return json.dumps({"success": False, "error": "No target system selected"})
        
        try:
            logger.info(f"🔍 Running all security scenarios")
            results = self.security_scenarios.run_all_scenarios(self.current_target)
            
            # Aggregate results
            total_findings = 0
            highest_risk = "LOW"
            all_recommendations = []
            scenario_summaries = []
            
            risk_priority = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
            
            for result in results:
                total_findings += len(result.findings)
                all_recommendations.extend(result.recommendations)
                
                if risk_priority.get(result.risk_level, 0) > risk_priority.get(highest_risk, 0):
                    highest_risk = result.risk_level
                
                scenario_summaries.append({
                    "scenario": result.scenario_name,
                    "success": result.success,
                    "risk_level": result.risk_level,
                    "findings_count": len(result.findings),
                    "execution_time": result.execution_time,
                    "error": result.error if not result.success else None
                })
            
            # Remove duplicate recommendations
            unique_recommendations = list(set(all_recommendations))
            
            comprehensive_data = {
                "success": True,
                "analysis_type": "Comprehensive Security Assessment",
                "risk_level": highest_risk,
                "total_findings": total_findings,
                "scenarios_run": len(results),
                "analysis_summary": f"Comprehensive security assessment completed with {total_findings} total findings across {len(results)} scenarios",
                "findings": [finding for result in results for finding in result.findings],
                "recommendations": unique_recommendations[:15],  # Limit recommendations
                "scenario_results": scenario_summaries,
                "execution_time": sum(r.execution_time for r in results),
                "target_system": self.current_target
            }
            
            return json.dumps(comprehensive_data)
            
        except Exception as e:
            logger.error(f"All scenarios execution failed: {e}")
            return json.dumps({
                "success": False,
                "error": str(e),
                "analysis_type": "Comprehensive Security Assessment",
                "target_system": self.current_target
            })
    
    def _is_conversational_query(self, query: str) -> bool:
        """Check if query is purely conversational (no command execution needed)"""
        # Conversational patterns that don't require system commands
        conversational_patterns = [
            "hello", "hi", "hey", "greetings", "good morning", "good afternoon",
            "what are your features", "what can you do", 
            "how are you", "who are you", "what is this",
            "capabilities", "functions", "about", "help",
            "my name is", "i am", "call me", 
            "what is my name", "do you remember", "remember me",
            "what did i say", "what did we discuss", "who am i",
            "thank you", "thanks", "bye", "goodbye", "see you",
            "nice to meet you", "pleased to meet you"
        ]
        
        query_lower = query.lower().strip()
        
        # Check for conversational patterns
        for pattern in conversational_patterns:
            if pattern in query_lower:
                return True
        
        # Check for questions about conversation/memory without system commands
        memory_patterns = ["what is my name", "do you remember", "who am i", "my name"]
        if any(pattern in query_lower for pattern in memory_patterns):
            return True
            
        return False
    
    def _handle_conversational_query(self, query: str, conversation_context: str = "") -> str:
        """Handle basic conversational queries without tools"""
        query_lower = query.lower().strip()
        
        # Extract name from context if available
        user_name = ""
        if conversation_context:
            # Look for "my name is X" or "I am X" patterns in context
            name_patterns = [
                r"my name is (\w+)",
                r"i am (\w+)", 
                r"call me (\w+)",
                r"i'm (\w+)"
            ]
            for pattern in name_patterns:
                match = re.search(pattern, conversation_context.lower())
                if match:
                    user_name = match.group(1).capitalize()
                    break
        
        # Handle greetings
        if any(word in query_lower for word in ["hello", "hi", "hey", "greetings", "good morning", "good afternoon"]):
            if user_name:
                return f"👋 Hello again, {user_name}! I'm **NixProbe**, your Linux security analysis assistant. How can I help you today?"
            else:
                return "👋 Hello! I'm **NixProbe**, your Linux security analysis assistant. I can help you analyze system security, scan for vulnerabilities, and provide security recommendations. How can I help you today?"
        
        # Handle name introductions
        elif any(phrase in query_lower for phrase in ["my name is", "i am", "call me"]):
            # Extract the name
            name_match = re.search(r"(?:my name is|i am|call me)\s+(\w+)", query_lower)
            if name_match:
                name = name_match.group(1).capitalize()
                return f"Nice to meet you, {name}! I'll remember your name for our conversation. How can I assist you with system security analysis today?"
            else:
                return "Nice to meet you! I'll try to remember that for our conversation. How can I help you with system security today?"
        
        # Handle name/memory questions
        elif any(phrase in query_lower for phrase in ["what is my name", "do you remember", "who am i", "remember me"]):
            if user_name:
                return f"Yes, I remember! Your name is {user_name}. 😊 How can I help you with your system security today?"
            else:
                return "I don't see that you've introduced yourself yet in our conversation. Feel free to tell me your name! How can I help you with system security analysis?"
        
        # Handle capabilities questions
        elif any(word in query_lower for word in ["features", "capabilities", "what can you do", "help"]):
            return """🔧 **NixProbe Features:**

🛡️ **Security Analysis**
- System vulnerability scanning
- Network service analysis  
- File permission audits
- Process and service monitoring
- Configuration security checks
- SUID/SGID binary detection
- Log analysis for security events

💻 **System Information**  
- OS and kernel details
- Running services and processes
- Network connections and open ports
- User account analysis
- Installed packages and versions

🧠 **Conversation Memory**
- Remembers your name and conversation history
- Builds upon previous analysis results
- Contextual follow-up questions

🔍 **How to Use:**
- Ask me to "scan for vulnerabilities" or "analyze security"
- Request specific checks like "check open ports" or "find SUID binaries" 
- I can analyze both local systems and remote systems via SSH

Just ask me to analyze your system's security and I'll get started! 🚀"""
        
        # Handle about questions
        elif any(word in query_lower for word in ["who are you", "what is this", "about"]):
            return "I'm **NixProbe** 🔍 - an AI-powered Linux security analysis assistant with conversation memory. I help system administrators and security professionals identify vulnerabilities, audit configurations, and improve system security posture. I can connect to remote systems via SSH and perform comprehensive security assessments while remembering our conversation context."
        
        # Handle thanks
        elif any(word in query_lower for word in ["thank you", "thanks"]):
            if user_name:
                return f"You're welcome, {user_name}! Happy to help with your security analysis. Let me know if you need anything else! 🔐"
            else:
                return "You're welcome! Happy to help with security analysis. Let me know if you need anything else! 🔐"
        
        # Handle goodbyes
        elif any(word in query_lower for word in ["bye", "goodbye", "see you"]):
            if user_name:
                return f"Goodbye, {user_name}! Stay secure! 🛡️"
            else:
                return "Goodbye! Stay secure! 🛡️"
        
        # Default response
        else:
            if user_name:
                return f"I'm here to help with Linux security analysis, {user_name}! If you'd like me to analyze a system's security, just ask. For my full capabilities, ask 'what are your features'. How can I assist you? 🔐"
            else:
                return f"I'm here to help with Linux security analysis! If you'd like me to analyze a system's security, just ask. For my full capabilities, ask 'what are your features'. How can I assist you? 🔐"

    def _try_direct_command(self, query: str) -> Dict[str, Any]:
        """Try to execute simple commands directly without the agent"""
        simple_commands = {
            "get current user": "whoami",
            "current user": "whoami", 
            "who am i": "whoami",
            "whoami": "whoami",
            "get uid": "id",
            "uid": "id",
            "user id": "id", 
            "id": "id",
            "current directory": "pwd",
            "pwd": "pwd",
            "hostname": "hostname",
            "date": "date",
            "uptime": "uptime"
        }
        
        # Port scanning and network commands
        network_commands = {
            "check for open ports": "ss -tulnp | head -20",
            "open ports": "ss -tulnp | head -20", 
            "check ports": "ss -tulnp | head -20",
            "scan ports": "ss -tulnp | head -20",
            "port scan": "ss -tulnp | head -20",
            "ports": "ss -tulnp | head -20",
            "listening ports": "ss -tulnp | head -20",
            "listening services": "ss -tulnp | head -20",
            "network connections": "ss -tuln | head -15",
            "active connections": "ss -tuln | head -15",
            "connections": "ss -tuln | head -15",
            "netstat": "ss -tulnp | head -20",
            "show listening services": "ss -tulnp | head -20",
            "what ports are open": "ss -tulnp | head -20",
            "which ports are listening": "ss -tulnp | head -20",
            "show me open ports": "ss -tulnp | head -20",
            "list open ports": "ss -tulnp | head -20"
        }
        
        # Process and service commands
        system_commands = {
            "running processes": "ps aux | head -20",
            "top processes": "ps aux --sort=-%cpu | head -15",
            "check processes": "ps aux | head -20",
            "running services": "systemctl list-units --type=service --state=running --no-pager | head -20",
            "active services": "systemctl list-units --type=service --state=running --no-pager | head -20",
            "system info": "uname -a; cat /etc/os-release | head -5",
            "disk usage": "df -h",
            "memory usage": "free -h",
            "load average": "uptime; top -bn1 | head -5"
        }
        
        # Combine all command sets
        all_commands = {**simple_commands, **network_commands, **system_commands}
        
        query_lower = query.lower().strip()
        
        # Check for direct command matches (be more flexible with matching)
        for pattern, command in all_commands.items():
            # Check if key words from pattern are in query
            pattern_words = pattern.split()
            query_words = query_lower.split()
            
            # If pattern is in query OR most pattern words are in query
            if (pattern in query_lower or 
                len([word for word in pattern_words if any(word in query_word for query_word in query_words)]) >= len(pattern_words) * 0.7):
                try:
                    logger.info(f"🚀 DIRECT COMMAND MATCH: '{pattern}' -> {command}")
                    start_time = time.time()
                    result = self.ssh_manager.execute_command(self.current_target, command, timeout=30)
                    execution_time = time.time() - start_time
                    
                    if result["success"]:
                        # Format output based on command type
                        output = result.get('output', '').strip()
                        if not output:
                            output = result.get('stdout', '').strip()
                        
                        # Special formatting for network commands
                        if any(net_cmd in pattern for net_cmd in ["port", "connection", "netstat", "listening"]):
                            response = f"🔌 **Port Scan Results**\n\n**Command:** `{command}`\n\n**Active Network Connections:**\n```\n{output}\n```"
                            if "ss -tulnp" in command:
                                # Parse and summarize ports
                                lines = output.split('\n')
                                listening_count = len([line for line in lines if 'LISTEN' in line])
                                response += f"\n📊 **Summary:** Found {listening_count} listening services"
                        else:
                            response = f"**Command:** `{command}`\n\n**Output:**\n```\n{output}\n```"
                        
                        return {
                            "success": True,
                            "response": response,
                            "analysis_summary": f"Executed: {command}",
                            "findings": [],
                            "recommendations": [],
                            "risk_level": "INFO",
                            "target_system": self.current_target,
                            "execution_time": execution_time,
                            "command_executed": command
                        }
                    else:
                        return {
                            "success": False,
                            "error": f"Command execution failed: {result.get('error', 'Unknown error')}",
                            "target_system": self.current_target,
                            "command_attempted": command
                        }
                except Exception as e:
                    logger.error(f"Direct command execution failed: {e}")
                    continue
        
        return None  # No direct command match found

    def _detect_and_run_scenarios(self, query: str) -> Optional[Dict[str, Any]]:
        """Detect if query is asking for security scenarios and run them directly"""
        query_lower = query.lower().strip()
        
        # Scenario detection patterns
        scenario_patterns = {
            "network_security": [
                "network security", "check network", "firewall", "open ports", 
                "network assessment", "network analysis", "scan ports", "network services",
                "perform comprehensive network security analysis", "firewall rules"
            ],
            "user_privileges": [
                "user privilege", "privilege escalation", "suid", "user access",
                "check users", "sudo", "user security", "account analysis",
                "analyze user accounts", "group memberships", "suid binaries"
            ],
            "filesystem_security": [
                "file system", "filesystem", "file security", "file permissions",
                "world writable", "check files", "ssh keys", "sensitive files",
                "assess file system security", "world-writable files", "exposed ssh keys", "sensitive data"
            ],
            "process_security": [
                "process security", "running processes", "service security",
                "check processes", "analyze services", "process analysis",
                "analyze running processes", "active services", "security configurations"
            ],
            "system_hardening": [
                "system hardening", "compliance", "security configuration",
                "ssh config", "security settings", "hardening check",
                "evaluate system hardening", "security compliance", "configuration best practices"
            ],
            "cryptographic_analysis": [
                "cryptographic", "certificate", "ssl", "tls", "crypto", "encryption",
                "analyze ssl", "certificate analysis", "cryptographic configurations",
                "key security", "certificate management", "ssl/tls certificates",
                "ssl/tls", "certificates", "cryptographic", "key security", 
                "certificate management"
            ],
            "kernel_hardening": [
                "kernel", "kernel security", "aslr", "memory protection", "kernel modules",
                "deep system", "kernel hardening", "system hardening",
                "perform deep kernel security analysis", "kernel modules", "system hardening"
            ]
        }
        
        # Check for comprehensive assessment requests
        comprehensive_patterns = [
            "comprehensive", "full security", "complete security", "all security",
            "security audit", "security assessment", "full audit", "complete analysis"
        ]
        
        if any(pattern in query_lower for pattern in comprehensive_patterns):
            logger.info("🔍 Detected comprehensive security assessment request")
            try:
                result_json = self._run_all_scenarios()
                result_data = json.loads(result_json)
                return {
                    "success": result_data["success"],
                    "response": self._format_scenario_response(result_data),
                    "analysis_summary": result_data.get("analysis_summary", "Comprehensive Security Assessment"),
                    "findings": result_data.get("findings", []),
                    "recommendations": result_data.get("recommendations", []),
                    "risk_level": result_data.get("risk_level", "MEDIUM"),
                    "target_system": self.current_target,
                    "scenario_type": "comprehensive"
                }
            except Exception as e:
                logger.error(f"Comprehensive scenario execution failed: {e}")
                return None
        
        # Check for specific scenario requests with detailed logging
        logger.info(f"🔍 Checking query against scenario patterns: '{query_lower}'")
        
        for scenario_name, patterns in scenario_patterns.items():
            matched_patterns = [pattern for pattern in patterns if pattern in query_lower]
            if matched_patterns:
                logger.info(f"✅ Matched {scenario_name} scenario with patterns: {matched_patterns}")
                try:
                    result_json = self._run_security_scenario(scenario_name)
                    result_data = json.loads(result_json)
                    
                    # Log detailed scenario execution info
                    logger.info(f"📊 Scenario {scenario_name} completed: {len(result_data.get('findings', []))} findings, risk level: {result_data.get('risk_level', 'UNKNOWN')}")
                    
                    return {
                        "success": result_data["success"],
                        "response": self._format_scenario_response(result_data),
                        "analysis_summary": result_data.get("analysis_summary", f"{scenario_name} completed"),
                        "findings": result_data.get("findings", []),
                        "recommendations": result_data.get("recommendations", []),
                        "risk_level": result_data.get("risk_level", "MEDIUM"),
                        "target_system": self.current_target,
                        "scenario_type": scenario_name,
                        "commands_executed": result_data.get("commands_executed", [])
                    }
                except Exception as e:
                    logger.error(f"❌ Scenario {scenario_name} execution failed: {e}")
                    import traceback
                    logger.error(f"Full traceback: {traceback.format_exc()}")
                    return {
                        "success": False,
                        "error": f"Scenario execution failed: {str(e)}",
                        "response": f"❌ **{scenario_name.replace('_', ' ').title()} Failed**\n\nError: {str(e)}",
                        "scenario_type": scenario_name,
                        "target_system": self.current_target
                    }
        
        logger.info("❌ No scenario patterns matched")
        
        return None  # No scenario pattern detected
    
    def _format_scenario_response(self, result_data: Dict[str, Any]) -> str:
        """Format security scenario results for display with detailed system information"""
        if not result_data.get("success", False):
            return f"❌ **Security Analysis Failed**\n\nError: {result_data.get('error', 'Unknown error')}"
        
        scenario_name = result_data.get('scenario_name', 'Security Analysis')
        response = f"🛡️ **{scenario_name}**\n\n"
        
        # Target system info
        target_system = result_data.get("target_system", "Unknown")
        response += f"🖥️ **Target System:** {target_system}\n\n"
        
        # Risk Level
        risk_level = result_data.get("risk_level", "UNKNOWN")
        risk_icons = {
            "LOW": "🟢",
            "MEDIUM": "🟡", 
            "HIGH": "🟠",
            "CRITICAL": "🔴",
            "UNKNOWN": "⚪"
        }
        risk_icon = risk_icons.get(risk_level, "⚪")
        response += f"{risk_icon} **Risk Level:** {risk_level}\n\n"
        
        # Summary
        if result_data.get("analysis_summary"):
            response += f"📋 **Analysis Summary:** {result_data['analysis_summary']}\n\n"
        
        # Show key system information based on scenario type
        commands_executed = result_data.get("commands_executed", [])
        if commands_executed:
            response += self._format_key_system_info(scenario_name, commands_executed)
        
        # Findings
        findings = result_data.get("findings", [])
        if findings:
            response += "🔍 **Security Findings:**\n"
            for i, finding in enumerate(findings[:10], 1):  # Limit to 10 findings
                severity = finding.get("severity", "UNKNOWN")
                category = finding.get("category", "General")
                finding_text = finding.get("finding", "No description")
                
                severity_icons = {
                    "LOW": "🟢",
                    "MEDIUM": "🟡",
                    "HIGH": "🟠", 
                    "CRITICAL": "🔴"
                }
                severity_icon = severity_icons.get(severity, "⚪")
                
                response += f"{i}. [{category}] {severity_icon} **{severity}**\n"
                response += f"   {finding_text}\n"
                
                # Show relevant details from command outputs
                if finding.get("details") and isinstance(finding["details"], dict):
                    details = finding["details"]
                    if "files" in details and len(details["files"]) > 0:
                        response += f"   📄 *Files:* {', '.join(details['files'][:3])}\n"
                    if "process" in details:
                        response += f"   ⚙️ *Process:* {details['process'][:80]}...\n"
                    if "services" in details:
                        response += f"   🔧 *Services:* {details['services'][:100]}...\n"
                
                if finding.get("remediation"):
                    response += f"   💡 *Remediation:* {finding['remediation']}\n"
                response += "\n"
            
            if len(findings) > 10:
                response += f"... and {len(findings) - 10} more findings\n\n"
        else:
            response += "✅ **No security findings detected**\n\n"
        
        # Recommendations
        recommendations = result_data.get("recommendations", [])
        if recommendations:
            response += "💡 **Recommendations:**\n"
            for i, rec in enumerate(recommendations[:8], 1):  # Limit to 8 recommendations
                response += f"{i}. {rec}\n"
            
            if len(recommendations) > 8:
                response += f"... and {len(recommendations) - 8} more recommendations\n\n"
        
        # Execution info
        execution_time = result_data.get("execution_time", 0)
        commands_count = len(commands_executed) if commands_executed else result_data.get("commands_count", 0)
        if execution_time > 0:
            response += f"⏱️ **Analysis completed in {execution_time:.1f}s ({commands_count} commands executed)**\n"
        
        return response

    def _format_key_system_info(self, scenario_name: str, commands_executed: List[Any]) -> str:
        """Format key system information based on scenario type"""
        info_section = ""
        
        # Convert commands_executed to dict for easier access
        cmd_results = {}
        for cmd_result in commands_executed:
            if hasattr(cmd_result, 'command') and hasattr(cmd_result, 'stdout'):
                # Extract command name from full command
                cmd_name = cmd_result.command.split('|')[0].strip().split()[0]
                if cmd_name in ['ss', 'iptables', 'systemctl', 'find', 'ps', 'cat']:
                    # Use more specific key based on command content
                    if 'ss' in cmd_result.command and 'tulnp' in cmd_result.command:
                        cmd_results['listening_ports'] = cmd_result
                    elif 'iptables' in cmd_result.command:
                        cmd_results['firewall'] = cmd_result
                    elif 'ufw' in cmd_result.command:
                        cmd_results['ufw'] = cmd_result
                    elif 'systemctl' in cmd_result.command and 'running' in cmd_result.command:
                        cmd_results['services'] = cmd_result
                    elif 'find' in cmd_result.command and '4000' in cmd_result.command:
                        cmd_results['suid'] = cmd_result
                    elif '/etc/passwd' in cmd_result.command:
                        cmd_results['users'] = cmd_result
                    elif 'ps aux' in cmd_result.command:
                        cmd_results['processes'] = cmd_result
                    elif '/etc/ssh/sshd_config' in cmd_result.command:
                        cmd_results['ssh_config'] = cmd_result
        
        if scenario_name == "Network Security Assessment":
            info_section += "📊 **Network Information:**\n"
            
            # Show listening ports
            if 'listening_ports' in cmd_results and cmd_results['listening_ports'].success:
                ports = cmd_results['listening_ports'].stdout.split('\n')[:8]  # First 8 lines
                active_ports = [p for p in ports if p.strip() and not p.startswith('Netid')]
                if active_ports:
                    info_section += f"🔌 **Active Listening Ports:** {len(active_ports)} detected\n"
                    for port_line in active_ports[:3]:  # Show first 3
                        parts = port_line.split()
                        if len(parts) >= 5:
                            info_section += f"   • {parts[0]} {parts[4]} ({parts[6] if len(parts) > 6 else 'unknown'})\n"
                    if len(active_ports) > 3:
                        info_section += f"   • ... and {len(active_ports) - 3} more\n"
            
            # Show firewall status
            firewall_status = "Unknown"
            if 'firewall' in cmd_results and cmd_results['firewall'].success:
                fw_output = cmd_results['firewall'].stdout.lower()
                if "drop" in fw_output or "reject" in fw_output:
                    firewall_status = "Active (iptables)"
                elif "not accessible" in fw_output or "iptables not accessible" in fw_output:
                    firewall_status = "Not accessible"
                else:
                    firewall_status = "Inactive or default policy"
            
            if 'ufw' in cmd_results and cmd_results['ufw'].success:
                ufw_output = cmd_results['ufw'].stdout.lower()
                if "status: active" in ufw_output:
                    firewall_status = "Active (ufw)"
                elif "ufw not available" not in ufw_output:
                    firewall_status = "Inactive (ufw)"
            
            info_section += f"🛡️ **Firewall Status:** {firewall_status}\n\n"
            
        elif scenario_name == "User Access & Privilege Analysis":
            info_section += "👥 **User Account Information:**\n"
            
            # Show user count and SUID binaries
            if 'users' in cmd_results and cmd_results['users'].success:
                user_lines = [line for line in cmd_results['users'].stdout.split('\n') if ':' in line]
                shell_users = [line for line in user_lines if any(shell in line for shell in ['/bash', '/sh', '/zsh'])]
                info_section += f"👤 **Total Users:** {len(user_lines)} (with shell access: {len(shell_users)})\n"
            
            if 'suid' in cmd_results and cmd_results['suid'].success:
                suid_binaries = [line for line in cmd_results['suid'].stdout.split('\n') if line.strip()]
                info_section += f"🔐 **SUID Binaries Found:** {len(suid_binaries)}\n"
                if suid_binaries:
                    for suid in suid_binaries[:3]:  # Show first 3
                        info_section += f"   • {suid.strip()}\n"
                    if len(suid_binaries) > 3:
                        info_section += f"   • ... and {len(suid_binaries) - 3} more\n"
            info_section += "\n"
            
        elif scenario_name == "Process & Service Security Analysis":
            info_section += "⚙️ **Process & Service Information:**\n"
            
            # Show running services
            if 'services' in cmd_results and cmd_results['services'].success:
                service_lines = [line for line in cmd_results['services'].stdout.split('\n') 
                               if 'loaded active running' in line]
                info_section += f"🔧 **Running Services:** {len(service_lines)} active\n"
            
            # Show top processes
            if 'processes' in cmd_results and cmd_results['processes'].success:
                proc_lines = cmd_results['processes'].stdout.split('\n')[1:6]  # Skip header, show top 5
                info_section += f"📊 **Top CPU Processes:**\n"
                for proc_line in proc_lines:
                    if proc_line.strip():
                        parts = proc_line.split()
                        if len(parts) >= 11:
                            user = parts[0]
                            cpu = parts[2]
                            command = ' '.join(parts[10:12])  # First part of command
                            info_section += f"   • {user}: {command} ({cpu}% CPU)\n"
            info_section += "\n"
            
        elif scenario_name == "System Hardening & Compliance Check":
            info_section += "🔒 **System Configuration:**\n"
            
            # Show SSH configuration
            if 'ssh_config' in cmd_results and cmd_results['ssh_config'].success:
                ssh_lines = [line for line in cmd_results['ssh_config'].stdout.split('\n') if line.strip()]
                info_section += f"🔑 **SSH Configuration:**\n"
                for ssh_line in ssh_lines[:4]:  # Show first 4 config lines
                    if ssh_line.strip():
                        info_section += f"   • {ssh_line.strip()}\n"
            info_section += "\n"
        
        return info_section

    def _execute_with_agent(self, query: str, conversation_context: str = "") -> Dict[str, Any]:
        """Execute query directly with the LLM agent, bypassing all pattern matching"""
        try:
            logger.info(f"🤖 Executing directly with agent: {query[:100]}...")
            
            # Create tool names list for the agent
            tool_names = [tool.name for tool in self.tools]
            
            # Prepare input with conversation context
            input_data = {
                "input": query,
                "tool_names": ", ".join(tool_names)
            }
            
            # Add conversation context if available
            if conversation_context:
                enhanced_query = f"""Conversation Context:
{conversation_context}

Current Query: {query}

Please consider the conversation history above when responding. If the user is referencing previous commands or findings, use that context to provide a more relevant and informed response."""
                input_data["input"] = enhanced_query
                logger.info(f"🧠 Using conversation context (length: {len(conversation_context)} chars)")
            
            # Execute with tracing context and rate limit handling
            logger.info("🤖 Starting agent execution...")
            agent_start_time = time.time()
            
            try:
                if self.tracing_enabled:
                    result = self.agent.invoke(
                        input_data,
                        config={
                            "metadata": {
                                "target_system": self.current_target,
                                "query_type": "llm_direct",
                                "query_length": len(query),
                                "has_context": bool(conversation_context),
                                "bypass_patterns": True
                            },
                            "tags": ["llm-direct", "remote-system", "nixprobe", "no-patterns", "contextual" if conversation_context else "standalone"]
                        }
                    )
                else:
                    result = self.agent.invoke(input_data)
                
                agent_execution_time = time.time() - agent_start_time
                logger.info(f"✅ Agent execution completed in {agent_execution_time:.2f}s")
            except Exception as agent_error:
                if "rate limit" in str(agent_error).lower():
                    logger.warning(f"Rate limit hit: {agent_error}")
                    return {
                        "success": False,
                        "error": f"Rate limit reached. Please try again in a moment. Details: {str(agent_error)}",
                        "target_system": self.current_target
                    }
                else:
                    logger.error(f"Agent execution failed: {agent_error}")
                    raise agent_error
            
            # Process the result
            output = result.get("output", "")
            
            try:
                # Try to extract JSON from response (for security analysis)
                if "```json" in output:
                    json_start = output.find("```json") + 7
                    json_end = output.find("```", json_start)
                    json_str = output[json_start:json_end].strip()
                    parsed_result = json.loads(json_str)
                    parsed_result["target_system"] = self.current_target
                    return parsed_result
                elif output.strip().startswith('{'):
                    json_str = output.strip()
                    parsed_result = json.loads(json_str)
                    parsed_result["target_system"] = self.current_target
                    return parsed_result
                else:
                    # For simple command outputs, return as a simple response
                    return {
                        "success": True,
                        "response": output.strip(),
                        "analysis_summary": "LLM query executed successfully",
                        "findings": [],
                        "recommendations": [],
                        "risk_level": "INFO",
                        "target_system": self.current_target,
                        "raw_output": output
                    }
                
            except json.JSONDecodeError:
                # If JSON parsing fails, treat as simple command output
                return {
                    "success": True,
                    "response": output.strip(),
                    "analysis_summary": "LLM query executed successfully", 
                    "findings": [],
                    "recommendations": [],
                    "risk_level": "INFO",
                    "target_system": self.current_target,
                    "raw_output": output
                }
                
        except Exception as e:
            logger.error(f"LLM agent execution failed: {e}")
            return {
                "success": False,
                "error": str(e),
                "target_system": self.current_target
            }

    def analyze_security_query(self, query: str, target_id: str = None, conversation_context: str = "") -> Dict[str, Any]:
        """Analyze security query on target system"""
        try:
            logger.info(f"🚀 Starting analysis for query: '{query}' on target: {target_id}")
            
            # Check for "llm:" prefix to bypass all pattern matching and go directly to LLM
            if query.lower().strip().startswith("llm:"):
                logger.info("🧠 LLM prefix detected - bypassing all pattern matching, going directly to agent")
                # Remove the "llm:" prefix from the query
                cleaned_query = query[4:].strip()
                
                # Set target if provided
                if target_id:
                    logger.info(f"🎯 Setting target: {target_id}")
                    self.set_target(target_id)
                
                if not self.current_target:
                    logger.error("❌ No target system selected")
                    return {
                        "success": False,
                        "error": "No target system selected"
                    }
                
                # Skip all pattern matching and go directly to agent execution
                return self._execute_with_agent(cleaned_query, conversation_context)
            
            # Handle conversational queries without tools
            if self._is_conversational_query(query):
                logger.info(f"🗣️ Handling conversational query. Context length: {len(conversation_context)}")
                if conversation_context:
                    logger.debug(f"Context content preview: {conversation_context[:200]}...")
                conversational_response = self._handle_conversational_query(query, conversation_context)
                return {
                    "success": True,
                    "response": conversational_response,
                    "analysis_summary": "Conversational response",
                    "findings": [],
                    "recommendations": [],
                    "risk_level": "INFO",
                    "target": "N/A"
                }
            
            # Set target if provided
            if target_id:
                logger.info(f"🎯 Setting target: {target_id}")
                self.set_target(target_id)
            
            if not self.current_target:
                logger.error("❌ No target system selected")
                return {
                    "success": False,
                    "error": "No target system selected"
                }
            
            logger.info(f"🔍 Current target set to: {self.current_target}")
            
            # Try direct command execution FIRST for simple queries
            logger.info("⚡ Checking for direct command execution...")
            direct_result = self._try_direct_command(query)
            if direct_result:
                logger.info(f"✅ Direct command executed successfully in {direct_result.get('execution_time', 0):.2f}s")
                return direct_result
            
            # Check for security scenario requests
            logger.info("🛡️ Checking for security scenario requests...")
            scenario_result = self._detect_and_run_scenarios(query)
            if scenario_result:
                logger.info("✅ Security scenario executed successfully")
                return scenario_result
            
            logger.info(f"🔍 Falling back to agent execution for query: {query[:100]}...")
            
            # Use the dedicated agent execution method
            return self._execute_with_agent(query, conversation_context)
                
        except Exception as e:
            logger.error(f"Security analysis failed: {e}")
            return {
                "success": False,
                "error": str(e),
                "target_system": self.current_target
            }
    
    def get_target_info(self, target_id: str) -> Dict[str, Any]:
        """Get basic information about target system"""
        old_target = self.current_target
        self.set_target(target_id)
        
        try:
            commands = {
                "hostname": "hostname",
                "os_info": "cat /etc/os-release",
                "kernel": "uname -r",
                "uptime": "uptime",
                "users": "who"
            }
            
            info = {"target_id": target_id}
            
            for key, command in commands.items():
                result = self.ssh_manager.execute_command(target_id, command)
                if result["success"]:
                    info[key] = result["stdout"].strip()
                else:
                    info[key] = f"Error: {result.get('error', 'Unknown')}"
            
            return info
            
        finally:
            self.current_target = old_target
