"""
Remote Security Analyzer for NixProbe
Performs security analysis on remote Linux systems via SSH
"""

import os
import json
import logging
import re
from typing import Dict, Any, List, Optional
from dataclasses import dataclass
from datetime import datetime

# LangChain imports
from langchain.agents import AgentExecutor, create_react_agent
from langchain.tools import StructuredTool
from langchain.prompts import PromptTemplate

from ssh_manager import SSHManager
from llm_providers import create_llm_provider, get_provider_info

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
            max_iterations=10,
            max_execution_time=60,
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
        
        query_lower = query.lower().strip()
        
        # Check for direct command matches
        for pattern, command in simple_commands.items():
            if pattern in query_lower:
                try:
                    result = self.ssh_manager.execute_command(self.current_target, command)
                    if result["success"]:
                        return {
                            "success": True,
                            "response": f"**Command:** `{command}`\n\n**Output:**\n```\n{result['output'].strip()}\n```",
                            "analysis_summary": f"Executed command: {command}",
                            "findings": [],
                            "recommendations": [],
                            "risk_level": "INFO",
                            "target_system": self.current_target
                        }
                    else:
                        return {
                            "success": False,
                            "error": f"Command execution failed: {result.get('error', 'Unknown error')}",
                            "target_system": self.current_target
                        }
                except Exception as e:
                    logger.error(f"Direct command execution failed: {e}")
                    continue
        
        return None  # No direct command match found

    def analyze_security_query(self, query: str, target_id: str = None, conversation_context: str = "") -> Dict[str, Any]:
        """Analyze security query on target system"""
        try:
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
                self.set_target(target_id)
            
            if not self.current_target:
                return {
                    "success": False,
                    "error": "No target system selected"
                }
            
            # Try direct command execution first for simple queries
            direct_result = self._try_direct_command(query)
            if direct_result:
                return direct_result
            
            logger.info(f"🔍 Analyzing security query on {self.current_target}: {query[:100]}...")
            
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
            try:
                if self.tracing_enabled:
                    result = self.agent.invoke(
                        input_data,
                        config={
                            "metadata": {
                                "target_system": self.current_target,
                                "query_type": "command_execution",
                                "query_length": len(query),
                                "has_context": bool(conversation_context)
                            },
                            "tags": ["command-execution", "remote-system", "nixprobe", "contextual" if conversation_context else "standalone"]
                        }
                    )
                else:
                    result = self.agent.invoke(input_data)
            except Exception as agent_error:
                if "rate limit" in str(agent_error).lower():
                    logger.warning(f"Rate limit hit, falling back to direct command execution: {agent_error}")
                    # Try direct command execution for simple queries
                    if any(cmd in query.lower() for cmd in ["whoami", "id", "pwd", "date", "hostname"]):
                        try:
                            direct_result = self.ssh_manager.execute_command(self.current_target, query.lower())
                            if direct_result["success"]:
                                return {
                                    "success": True,
                                    "response": direct_result["output"],
                                    "analysis_summary": "Command executed successfully",
                                    "findings": [],
                                    "recommendations": [],
                                    "risk_level": "INFO",
                                    "target_system": self.current_target
                                }
                        except Exception as direct_error:
                            logger.error(f"Direct command execution also failed: {direct_error}")
                    
                    return {
                        "success": False,
                        "error": f"Rate limit reached. Please try again in a moment. Details: {str(agent_error)}",
                        "target_system": self.current_target
                    }
                else:
                    # If it's another type of error, try direct command execution as fallback
                    logger.warning(f"Agent failed with error: {agent_error}")
                    direct_fallback = self._try_direct_command(query)
                    if direct_fallback:
                        return direct_fallback
                    else:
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
                        "analysis_summary": "Command executed successfully",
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
                    "analysis_summary": "Command executed successfully", 
                    "findings": [],
                    "recommendations": [],
                    "risk_level": "INFO",
                    "target_system": self.current_target,
                    "raw_output": output
                }
                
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
