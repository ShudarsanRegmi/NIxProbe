#!/usr/bin/env python3
"""
NixProbe Security Analysis Tool
LangChain-based security analysis system for Linux systems
"""

import os
import json
import subprocess
import logging
from typing import Dict, List, Any, Optional
from datetime import datetime
from dataclasses import dataclass

from langchain_openai import ChatOpenAI
from langchain.schema import HumanMessage, SystemMessage
from langchain.tools import BaseTool, StructuredTool
from langchain.agents import create_react_agent, AgentExecutor
from langchain_core.prompts import PromptTemplate

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# 🔑 OpenAI API key - Load from environment variable for security
OPENAI_API_KEY = os.getenv("OPENAI_API_KEY", "")

@dataclass
class SecurityFinding:
    """Structure for security analysis findings"""
    category: str
    severity: str  # LOW, MEDIUM, HIGH, CRITICAL
    finding: str
    details: Dict[str, Any]
    remediation: Optional[str] = None
    timestamp: str = None

    def __post_init__(self):
        if self.timestamp is None:
            self.timestamp = datetime.now().isoformat()

class SecurityAnalyzer:
    """Main security analysis class using LangChain"""
    
    def __init__(self, api_key: str = None):
        self.api_key = api_key or OPENAI_API_KEY
        self.llm = ChatOpenAI(
            model="gpt-4-turbo-preview",
            api_key=self.api_key,
            temperature=0.1  # Lower temperature for more consistent security analysis
        )
        self.tools = self._initialize_tools()
        self.agent = self._create_agent()
        
    def _initialize_tools(self) -> List[BaseTool]:
        """Initialize security analysis tools"""
        return [
            StructuredTool.from_function(
                func=self._check_suid_binaries,
                name="check_suid_binaries",
                description="Find and analyze SUID/SGID binaries on the system for potential security risks"
            ),
            StructuredTool.from_function(
                func=self._scan_services_and_ports,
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
                description="Display and analyze current firewall rules and configuration"
            ),
            StructuredTool.from_function(
                func=self._check_vulnerable_packages,
                name="check_vulnerable_packages",
                description="Check for known vulnerable packages using package manager information"
            ),
            StructuredTool.from_function(
                func=self._get_system_inventory,
                name="system_inventory",
                description="Get basic system information including OS version, kernel, and package counts"
            )
        ]
    
    def _create_agent(self) -> AgentExecutor:
        """Create the security analysis agent"""
        
        security_prompt = PromptTemplate.from_template("""
You are a Linux security analyst expert. Your job is to analyze security questions and provide detailed, actionable security analysis.

STRICT OUTPUT FORMAT REQUIREMENTS:
1. Always structure your response as JSON with the following format:
{{
    "analysis_summary": "Brief summary of the analysis performed",
    "findings": [
        {{
            "category": "SUID_BINARIES|SERVICES_PORTS|SECURITY_LOGS|FIREWALL|VULNERABILITIES|SYSTEM_INFO",
            "severity": "LOW|MEDIUM|HIGH|CRITICAL", 
            "finding": "Specific finding description",
            "details": {{}},
            "remediation": "Specific remediation steps if applicable"
        }}
    ],
    "recommendations": [
        "Prioritized list of security recommendations"
    ],
    "risk_level": "LOW|MEDIUM|HIGH|CRITICAL"
}}

2. Be specific and actionable in your analysis
3. Always include severity levels and remediation steps
4. Focus on actual security implications, not just technical details
5. Prioritize findings by risk level

You have access to the following tools:
{tools}

Previous conversation:
{chat_history}

Human question: {input}

Use the available tools to gather security information, then provide a comprehensive security analysis in the required JSON format.

{agent_scratchpad}
""")
        
        # Create agent using the new create_react_agent function
        agent = create_react_agent(
            llm=self.llm,
            tools=self.tools,
            prompt=security_prompt
        )
        
        return AgentExecutor(
            agent=agent,
            tools=self.tools,
            verbose=True,
            handle_parsing_errors=True,
            max_iterations=10
        )
    
    def _safe_command(self, cmd: str, timeout: int = 30, shell: bool = True) -> Dict[str, Any]:
        """Safely execute system commands with error handling"""
        try:
            result = subprocess.run(
                cmd, 
                capture_output=True, 
                text=True, 
                timeout=timeout,
                check=False,
                shell=shell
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
        logger.info("Checking for SUID/SGID binaries")
        
        # Find SUID binaries - use shell=True for proper pipe handling
        suid_result = self._safe_command("find / -type f -perm -4000 2>/dev/null | head -30")
        
        # Find SGID binaries  
        sgid_result = self._safe_command("find / -type f -perm -2000 2>/dev/null | head -20")
        
        findings = []
        
        # Known risky SUID binaries to flag
        risky_suid = ['sudo', 'su', 'passwd', 'newgrp', 'gpasswd', 'chfn', 'chsh', 
                     'mount', 'umount', 'pkexec', 'polkit-agent-helper-1']
        
        if suid_result["success"]:
            suid_files = [f.strip() for f in suid_result["stdout"].split('\n') if f.strip()]
            for suid_file in suid_files:
                # Get file details
                stat_result = self._safe_command(f"stat -c '%a %U:%G %n' '{suid_file}'")
                
                # Check if it's a risky binary
                is_risky = any(risky in suid_file for risky in risky_suid)
                
                if stat_result["success"]:
                    findings.append({
                        "type": "SUID",
                        "path": suid_file,
                        "details": stat_result["stdout"].strip(),
                        "risky": is_risky,
                        "basename": os.path.basename(suid_file)
                    })
        
        if sgid_result["success"]:
            sgid_files = [f.strip() for f in sgid_result["stdout"].split('\n') if f.strip()]
            for sgid_file in sgid_files:
                stat_result = self._safe_command(f"stat -c '%a %U:%G %n' '{sgid_file}'")
                if stat_result["success"]:
                    findings.append({
                        "type": "SGID", 
                        "path": sgid_file,
                        "details": stat_result["stdout"].strip(),
                        "risky": False,
                        "basename": os.path.basename(sgid_file)
                    })
        
        return json.dumps({
            "suid_sgid_binaries": findings,
            "total_suid": len([f for f in findings if f["type"] == "SUID"]),
            "total_sgid": len([f for f in findings if f["type"] == "SGID"]),
            "risky_suid_count": len([f for f in findings if f.get("risky", False)])
        })
    
    def _scan_services_and_ports(self) -> str:
        """Scan for running services and listening ports"""
        logger.info("Scanning services and ports")
        
        # Get listening ports with more details
        netstat_result = self._safe_command("ss -tlnp")
        
        # Get running services
        systemctl_result = self._safe_command("systemctl list-units --type=service --state=running --no-pager")
        
        # Get network connections
        connections_result = self._safe_command("ss -tuln")
        
        findings = {
            "listening_ports": [],
            "running_services": [],
            "network_summary": {
                "tcp_listeners": 0,
                "udp_listeners": 0,
                "external_facing": []
            }
        }
        
        # Common risky ports to highlight
        risky_ports = {'21': 'FTP', '22': 'SSH', '23': 'Telnet', '25': 'SMTP', 
                      '53': 'DNS', '80': 'HTTP', '110': 'POP3', '143': 'IMAP',
                      '443': 'HTTPS', '993': 'IMAPS', '995': 'POP3S', '3389': 'RDP',
                      '5432': 'PostgreSQL', '3306': 'MySQL', '1433': 'MSSQL', '27017': 'MongoDB'}
        
        if netstat_result["success"]:
            lines = netstat_result["stdout"].split('\n')
            for line in lines[1:]:  # Skip header
                if line.strip() and ('LISTEN' in line or 'listening' in line.lower()):
                    parts = line.split()
                    if len(parts) >= 4:
                        local_addr = parts[3]
                        port = local_addr.split(':')[-1] if ':' in local_addr else ''
                        
                        # Check if it's externally accessible
                        is_external = not local_addr.startswith('127.') and not local_addr.startswith('::1')
                        
                        port_info = {
                            "protocol": parts[0],
                            "local_address": local_addr,
                            "port": port,
                            "process": parts[-1] if len(parts) > 4 else "unknown",
                            "external_facing": is_external,
                            "service_name": risky_ports.get(port, "unknown")
                        }
                        
                        findings["listening_ports"].append(port_info)
                        
                        if parts[0].startswith('tcp'):
                            findings["network_summary"]["tcp_listeners"] += 1
                        elif parts[0].startswith('udp'):
                            findings["network_summary"]["udp_listeners"] += 1
                        
                        if is_external:
                            findings["network_summary"]["external_facing"].append(port_info)
        
        if systemctl_result["success"]:
            lines = systemctl_result["stdout"].split('\n')
            for line in lines[1:]:  # Skip header
                if "loaded active running" in line and line.strip():
                    parts = line.split()
                    if len(parts) > 0:
                        service_name = parts[0]
                        service_description = " ".join(parts[4:]) if len(parts) > 4 else ""
                        findings["running_services"].append({
                            "name": service_name,
                            "description": service_description.strip()
                        })
        
        return json.dumps(findings)
    
    def _analyze_security_logs(self) -> str:
        """Analyze recent security events in logs"""
        logger.info("Analyzing security logs")
        
        findings = {
            "auth_events": [],
            "security_warnings": [],
            "failed_logins": 0,
            "successful_logins": 0,
            "suspicious_activities": [],
            "log_sources": []
        }
        
        # Check different log sources
        log_sources = [
            ("/var/log/auth.log", "auth_log"),
            ("/var/log/secure", "secure_log"),
            ("/var/log/syslog", "syslog")
        ]
        
        for log_path, log_type in log_sources:
            if os.path.exists(log_path):
                findings["log_sources"].append(log_type)
                
                # Read recent auth events
                auth_result = self._safe_command(f"tail -n 200 {log_path} 2>/dev/null")
                
                if auth_result["success"]:
                    lines = auth_result["stdout"].split('\n')
                    for line in lines:
                        line = line.strip()
                        if not line:
                            continue
                            
                        # Authentication events
                        if "Failed password" in line or "authentication failure" in line:
                            findings["failed_logins"] += 1
                            # Extract IP if possible
                            import re
                            ip_match = re.search(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', line)
                            findings["auth_events"].append({
                                "type": "failed_login", 
                                "details": line,
                                "source_ip": ip_match.group() if ip_match else "unknown",
                                "timestamp": line.split()[0:3] if len(line.split()) >= 3 else []
                            })
                            
                        elif "Accepted password" in line or "Accepted publickey" in line:
                            findings["successful_logins"] += 1 
                            ip_match = re.search(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', line)
                            findings["auth_events"].append({
                                "type": "successful_login", 
                                "details": line,
                                "source_ip": ip_match.group() if ip_match else "unknown",
                                "timestamp": line.split()[0:3] if len(line.split()) >= 3 else []
                            })
                        
                        # Suspicious activities
                        suspicious_patterns = [
                            "sudo:", "su:", "Invalid user", "Connection closed by", 
                            "break-in attempt", "attack", "intrusion"
                        ]
                        
                        for pattern in suspicious_patterns:
                            if pattern.lower() in line.lower():
                                findings["suspicious_activities"].append({
                                    "pattern": pattern,
                                    "details": line,
                                    "log_source": log_type
                                })
        
        # Check journal logs for security events
        journal_result = self._safe_command("journalctl -n 100 --priority=warning --no-pager -q")
        if journal_result["success"]:
            lines = journal_result["stdout"].split('\n')
            for line in lines[:15]:  # Limit to 15 most recent warnings
                if line.strip() and any(word in line.lower() for word in ['fail', 'error', 'denied', 'invalid']):
                    findings["security_warnings"].append({
                        "source": "journal",
                        "details": line.strip()
                    })
        
        # Add analysis summary
        findings["analysis_summary"] = {
            "total_failed_logins": findings["failed_logins"],
            "total_successful_logins": findings["successful_logins"],
            "suspicious_event_count": len(findings["suspicious_activities"]),
            "warning_count": len(findings["security_warnings"]),
            "log_sources_available": findings["log_sources"]
        }
        
        return json.dumps(findings)
    
    def _check_firewall_rules(self) -> str:
        """Check current firewall configuration"""
        logger.info("Checking firewall rules")
        
        findings = {
            "ufw_status": {},
            "iptables_rules": [],
            "firewall_active": False
        }
        
        # Check UFW status
        ufw_result = self._safe_command(["ufw", "status", "verbose"])
        if ufw_result["success"]:
            findings["ufw_status"] = {
                "output": ufw_result["stdout"],
                "active": "Status: active" in ufw_result["stdout"]
            }
            findings["firewall_active"] = findings["ufw_status"]["active"]
        
        # Check iptables rules
        iptables_result = self._safe_command(["iptables", "-L", "-n"])
        if iptables_result["success"]:
            findings["iptables_rules"] = iptables_result["stdout"].split('\n')
        
        return json.dumps(findings)
    
    def _check_vulnerable_packages(self) -> str:
        """Check for packages with known vulnerabilities"""
        logger.info("Checking for vulnerable packages")
        
        findings = {
            "package_count": 0,
            "upgrade_available": [],
            "security_updates": [],
            "outdated_packages": [],
            "package_manager": "unknown"
        }
        
        # Detect package manager
        if os.path.exists('/usr/bin/apt'):
            findings["package_manager"] = "apt"
            
            # Check for available upgrades
            apt_result = self._safe_command("apt list --upgradable 2>/dev/null")
            if apt_result["success"]:
                lines = apt_result["stdout"].split('\n')
                for line in lines[1:]:  # Skip header
                    if line.strip() and "upgradable" in line:
                        parts = line.split('/')
                        if len(parts) > 0:
                            package_name = parts[0]
                            findings["upgrade_available"].append({
                                "name": package_name,
                                "details": line.strip()
                            })
            
            # Check for security updates
            security_result = self._safe_command("apt list --upgradable 2>/dev/null | grep -i security")
            if security_result["success"] and security_result["stdout"].strip():
                for line in security_result["stdout"].split('\n'):
                    if line.strip():
                        findings["security_updates"].append(line.strip())
            
            # Get total package count
            count_result = self._safe_command("dpkg -l | wc -l")
            if count_result["success"]:
                try:
                    findings["package_count"] = int(count_result["stdout"].strip()) - 5  # Subtract header lines
                except:
                    findings["package_count"] = 0
                    
        elif os.path.exists('/usr/bin/yum') or os.path.exists('/usr/bin/dnf'):
            findings["package_manager"] = "yum/dnf"
            
            # Check for security updates
            security_result = self._safe_command("yum check-update --security 2>/dev/null || dnf check-update --security 2>/dev/null")
            if security_result["success"]:
                findings["security_updates"] = security_result["stdout"].split('\n')
                
        elif os.path.exists('/usr/bin/pacman'):
            findings["package_manager"] = "pacman"
            
            # Check for updates
            pacman_result = self._safe_command("pacman -Qu")
            if pacman_result["success"]:
                lines = pacman_result["stdout"].split('\n')
                for line in lines:
                    if line.strip():
                        findings["upgrade_available"].append({
                            "name": line.split()[0] if line.split() else "unknown",
                            "details": line.strip()
                        })
        
        # Add summary statistics
        findings["summary"] = {
            "total_upgrades": len(findings["upgrade_available"]),
            "security_upgrades": len(findings["security_updates"]),
            "needs_attention": len(findings["security_updates"]) > 0 or len(findings["upgrade_available"]) > 10
        }
        
        return json.dumps(findings)
    
    def _get_system_inventory(self) -> str:
        """Get basic system information"""
        logger.info("Getting system inventory")
        
        findings = {}
        
        # OS information
        os_result = self._safe_command(["lsb_release", "-a"])
        if os_result["success"]:
            findings["os_info"] = os_result["stdout"]
        
        # Kernel information
        kernel_result = self._safe_command(["uname", "-a"])
        if kernel_result["success"]:
            findings["kernel_info"] = kernel_result["stdout"].strip()
        
        # Uptime
        uptime_result = self._safe_command(["uptime"])
        if uptime_result["success"]:
            findings["uptime"] = uptime_result["stdout"].strip()
        
        # Memory info
        memory_result = self._safe_command(["free", "-h"])
        if memory_result["success"]:
            findings["memory_info"] = memory_result["stdout"]
        
        return json.dumps(findings)
    
    def analyze_security_query(self, query: str) -> Dict[str, Any]:
        """Main method to analyze security queries"""
        try:
            logger.info(f"Analyzing security query: {query}")
            
            # Execute the agent
            result = self.agent.invoke({
                "input": query,
                "chat_history": ""
            })
            
            # Try to parse the result as JSON
            try:
                if isinstance(result.get("output"), str):
                    # Try to extract JSON from the response
                    output = result["output"]
                    if "```json" in output:
                        json_start = output.find("```json") + 7
                        json_end = output.find("```", json_start)
                        json_str = output[json_start:json_end].strip()
                    else:
                        json_str = output
                    
                    parsed_result = json.loads(json_str)
                    return parsed_result
                else:
                    return result
            except json.JSONDecodeError:
                # If JSON parsing fails, return structured response
                return {
                    "analysis_summary": "Security analysis completed", 
                    "findings": [],
                    "recommendations": ["Review the raw output for details"],
                    "risk_level": "MEDIUM",
                    "raw_output": result.get("output", str(result))
                }
                
        except Exception as e:
            logger.error(f"Error in security analysis: {str(e)}")
            return {
                "analysis_summary": "Error during security analysis",
                "findings": [],
                "recommendations": ["Check system permissions and try again"],
                "risk_level": "HIGH",
                "error": str(e)
            }

def main():
    """Main function for testing the security analyzer"""
    analyzer = SecurityAnalyzer()
    
    # Test queries
    test_queries = [
        "Check for SUID binaries on the system",
        "What services are running and listening on ports?", 
        "Analyze recent security events in logs",
        "Show me current firewall rules",
        "Are there any vulnerable packages installed?"
    ]
    
    print("🛡️  NixProbe Security Analysis Tool")
    print("=" * 50)
    
    while True:
        print("\nExample queries:")
        for i, query in enumerate(test_queries, 1):
            print(f"{i}. {query}")
        
        user_input = input("\nEnter your security query (or 'quit' to exit): ").strip()
        
        if user_input.lower() in ['quit', 'exit', 'q']:
            break
            
        if user_input.isdigit() and 1 <= int(user_input) <= len(test_queries):
            query = test_queries[int(user_input) - 1]
        else:
            query = user_input
        
        if query:
            print(f"\n🔍 Analyzing: {query}")
            print("-" * 50)
            
            result = analyzer.analyze_security_query(query)
            
            # Pretty print the result
            print(json.dumps(result, indent=2))
            print("-" * 50)

if __name__ == "__main__":
    main()
