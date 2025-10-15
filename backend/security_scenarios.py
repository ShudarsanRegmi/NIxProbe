"""
Security Scenarios for NixProbe
Implements comprehensive cybersecurity assessment scenarios with timeout handling
"""

import asyncio
import json
import logging
import time
from concurrent.futures import ThreadPoolExecutor, as_completed, TimeoutError
from typing import Dict, Any, List, Optional, Tuple
from dataclasses import dataclass
from datetime import datetime

logger = logging.getLogger(__name__)

@dataclass
class CommandResult:
    """Result of a command execution"""
    command: str
    success: bool
    stdout: str = ""
    stderr: str = ""
    exit_code: int = 0
    error: str = ""
    execution_time: float = 0.0
    timeout: bool = False

@dataclass
class ScenarioResult:
    """Result of a security scenario"""
    scenario_name: str
    success: bool
    commands_executed: List[CommandResult]
    analysis: Dict[str, Any]
    risk_level: str
    findings: List[Dict[str, Any]]
    recommendations: List[str]
    execution_time: float
    error: str = ""

class SecurityScenarios:
    """Implements comprehensive cybersecurity assessment scenarios"""
    
    def __init__(self, ssh_manager):
        self.ssh_manager = ssh_manager
        self.executor = ThreadPoolExecutor(max_workers=5)
        
    def execute_command_with_timeout(self, connection_id: str, command: str, timeout: int = 20) -> CommandResult:
        """Execute a single command with timeout handling"""
        start_time = time.time()
        
        try:
            # Submit command execution to thread pool with timeout
            future = self.executor.submit(
                self.ssh_manager.execute_command, 
                connection_id, 
                command, 
                timeout
            )
            
            # Wait for completion with timeout
            result = future.result(timeout=timeout + 10)  # Add buffer for SSH timeout
            execution_time = time.time() - start_time
            
            return CommandResult(
                command=command,
                success=result["success"],
                stdout=result.get("stdout", ""),
                stderr=result.get("stderr", ""),
                exit_code=result.get("exit_code", 0),
                error=result.get("error", ""),
                execution_time=execution_time,
                timeout=False
            )
            
        except TimeoutError:
            execution_time = time.time() - start_time
            logger.warning(f"Command timeout after {timeout}s: {command[:50]}...")
            return CommandResult(
                command=command,
                success=False,
                error=f"Command timed out after {timeout}s",
                execution_time=execution_time,
                timeout=True
            )
        except Exception as e:
            execution_time = time.time() - start_time
            logger.error(f"Command execution failed: {e}")
            return CommandResult(
                command=command,
                success=False,
                error=str(e),
                execution_time=execution_time,
                timeout=False
            )

    def execute_commands_parallel(self, connection_id: str, commands: Dict[str, str], timeout: int = 20) -> Dict[str, CommandResult]:
        """Execute multiple commands in parallel with timeout handling"""
        results = {}
        
        # Submit all commands to thread pool
        futures = {}
        for key, command in commands.items():
            future = self.executor.submit(
                self.execute_command_with_timeout,
                connection_id,
                command,
                timeout
            )
            futures[key] = future
        
        # Collect results as they complete
        for key, future in futures.items():
            try:
                results[key] = future.result(timeout=timeout + 20)  # Extra buffer
            except Exception as e:
                logger.error(f"Failed to get result for {key}: {e}")
                results[key] = CommandResult(
                    command=commands[key],
                    success=False,
                    error=str(e),
                    timeout=True
                )
        
        return results

    # Scenario 1: Network Security Assessment
    def network_security_assessment(self, connection_id: str) -> ScenarioResult:
        """Comprehensive network security analysis"""
        scenario_name = "Network Security Assessment"
        start_time = time.time()
        
        logger.info(f"🌐 Starting {scenario_name} on {connection_id}")
        
        commands = {
            "listening_ports": "ss -tulnp | head -50",
            "firewall_iptables": "sudo iptables -L -n || iptables -L -n 2>/dev/null || echo 'iptables not accessible'",
            "firewall_ufw": "sudo ufw status verbose || ufw status verbose 2>/dev/null || echo 'ufw not available'",
            "routing_table": "ip route show || route -n",
            "network_interfaces": "ip addr show || ifconfig -a",
            "active_connections": "ss -tuln | head -30",
            "network_services": "systemctl list-units --type=service --state=running --no-pager | grep -E '(ssh|ftp|http|dns|smtp|pop|imap|snmp)' || echo 'No network services found'",
            "open_files_network": "lsof -i | head -30 || echo 'lsof not available'",
            "arp_table": "arp -a || ip neigh show",
            "dns_config": "cat /etc/resolv.conf"
        }
        
        try:
            # Check if connection is available first
            test_result = self.ssh_manager.execute_command(connection_id, "echo 'connection_test'", timeout=5)
            if not test_result.get("success", False):
                return ScenarioResult(
                    scenario_name=scenario_name,
                    success=False,
                    commands_executed=[],
                    analysis={},
                    risk_level="UNKNOWN",
                    findings=[],
                    recommendations=[],
                    execution_time=0.0,
                    error=f"Connection not available: {test_result.get('error', 'Unknown connection error')}"
                )
            
            # Execute commands in parallel with reduced timeout
            results = self.execute_commands_parallel(connection_id, commands, timeout=20)
            
            # Analyze results
            analysis = self._analyze_network_security(results)
            
            execution_time = time.time() - start_time
            
            return ScenarioResult(
                scenario_name=scenario_name,
                success=True,
                commands_executed=list(results.values()),
                analysis=analysis,
                risk_level=analysis.get("risk_level", "MEDIUM"),
                findings=analysis.get("findings", []),
                recommendations=analysis.get("recommendations", []),
                execution_time=execution_time
            )
            
        except Exception as e:
            execution_time = time.time() - start_time
            logger.error(f"Network security assessment failed: {e}")
            return ScenarioResult(
                scenario_name=scenario_name,
                success=False,
                commands_executed=[],
                analysis={},
                risk_level="UNKNOWN",
                findings=[],
                recommendations=[],
                execution_time=execution_time,
                error=str(e)
            )

    def _analyze_network_security(self, results: Dict[str, CommandResult]) -> Dict[str, Any]:
        """Analyze network security results"""
        findings = []
        recommendations = []
        risk_factors = []
        
        # Analyze listening ports
        if results["listening_ports"].success:
            ports_data = results["listening_ports"].stdout
            open_ports = self._extract_listening_ports(ports_data)
            
            # Check for risky ports
            risky_ports = ["21", "23", "135", "139", "445", "1433", "3389", "5432"]
            for port in open_ports:
                if port["port"] in risky_ports:
                    findings.append({
                        "category": "Network Security",
                        "severity": "HIGH",
                        "finding": f"Risky service detected on port {port['port']}/{port['protocol']}",
                        "details": port,
                        "remediation": f"Review necessity of service on port {port['port']} and implement proper access controls"
                    })
                    risk_factors.append("risky_ports")
        
        # Analyze firewall status
        firewall_active = False
        if results["firewall_iptables"].success:
            iptables_output = results["firewall_iptables"].stdout.lower()
            if "drop" in iptables_output or "reject" in iptables_output:
                firewall_active = True
        
        if results["firewall_ufw"].success:
            ufw_output = results["firewall_ufw"].stdout.lower()
            if "status: active" in ufw_output:
                firewall_active = True
        
        if not firewall_active:
            findings.append({
                "category": "Network Security",
                "severity": "HIGH",
                "finding": "No active firewall detected",
                "details": {"iptables": results["firewall_iptables"].stdout[:200], "ufw": results["firewall_ufw"].stdout[:200]},
                "remediation": "Enable and configure a firewall (ufw or iptables) to control network access"
            })
            risk_factors.append("no_firewall")
        
        # Check for network services
        if results["network_services"].success:
            services_output = results["network_services"].stdout
            if services_output and "No network services found" not in services_output:
                service_count = len([line for line in services_output.split('\n') if line.strip()])
                findings.append({
                    "category": "Network Security",
                    "severity": "MEDIUM",
                    "finding": f"Found {service_count} running network services",
                    "details": {"services": services_output},
                    "remediation": "Review running network services and disable unnecessary ones"
                })
        
        # Generate recommendations
        if not firewall_active:
            recommendations.append("Enable and configure a host-based firewall")
        recommendations.append("Regularly audit open ports and running services")
        recommendations.append("Implement network segmentation where possible")
        recommendations.append("Monitor network connections for suspicious activity")
        
        # Determine risk level
        if len(risk_factors) >= 2:
            risk_level = "HIGH"
        elif len(risk_factors) >= 1:
            risk_level = "MEDIUM"
        else:
            risk_level = "LOW"
        
        return {
            "risk_level": risk_level,
            "findings": findings,
            "recommendations": recommendations,
            "summary": f"Network security assessment found {len(findings)} issues with {len(risk_factors)} risk factors",
            "open_ports_count": len(open_ports) if 'open_ports' in locals() else 0,
            "firewall_active": firewall_active
        }

    def _extract_listening_ports(self, ss_output: str) -> List[Dict[str, str]]:
        """Extract listening ports from ss command output"""
        ports = []
        lines = ss_output.split('\n')[1:]  # Skip header
        
        for line in lines:
            if not line.strip():
                continue
            parts = line.split()
            if len(parts) >= 5:
                protocol = parts[0].upper()
                local_address = parts[4]
                if ':' in local_address:
                    try:
                        port = local_address.split(':')[-1]
                        if port.isdigit():
                            ports.append({
                                "protocol": protocol,
                                "port": port,
                                "address": local_address,
                                "process": ' '.join(parts[6:]) if len(parts) > 6 else "unknown"
                            })
                    except:
                        continue
        
        return ports

    # Scenario 2: User Access & Privilege Escalation Analysis
    def user_privilege_analysis(self, connection_id: str) -> ScenarioResult:
        """Analyze user accounts and privilege escalation risks"""
        scenario_name = "User Access & Privilege Analysis"
        start_time = time.time()
        
        logger.info(f"👥 Starting {scenario_name} on {connection_id}")
        
        commands = {
            "passwd_file": "cat /etc/passwd",
            "group_file": "cat /etc/group",
            "shadow_perms": "ls -la /etc/shadow /etc/passwd /etc/group",
            "suid_binaries": "find / -type f -perm -4000 2>/dev/null | head -50",
            "sgid_binaries": "find / -type f -perm -2000 2>/dev/null | head -50",
            "sudo_users": "grep -E '^(sudo|wheel|admin):' /etc/group",
            "sudo_config": "sudo cat /etc/sudoers 2>/dev/null | head -20 || echo 'sudoers not accessible'",
            "last_logins": "last -n 20",
            "failed_logins": "lastb -n 20 2>/dev/null || echo 'lastb not available'",
            "current_users": "who",
            "user_processes": "ps aux | head -30",
            "root_processes": "ps -eo pid,user,cmd | grep '^[[:space:]]*[0-9]*[[:space:]]*root' | head -20"
        }
        
        try:
            # Check connection first
            test_result = self.ssh_manager.execute_command(connection_id, "echo 'connection_test'", timeout=5)
            if not test_result.get("success", False):
                return ScenarioResult(
                    scenario_name=scenario_name,
                    success=False,
                    commands_executed=[],
                    analysis={},
                    risk_level="UNKNOWN",
                    findings=[],
                    recommendations=[],
                    execution_time=0.0,
                    error=f"Connection not available: {test_result.get('error', 'Unknown connection error')}"
                )
            
            results = self.execute_commands_parallel(connection_id, commands, timeout=20)
            analysis = self._analyze_user_privileges(results)
            
            execution_time = time.time() - start_time
            
            return ScenarioResult(
                scenario_name=scenario_name,
                success=True,
                commands_executed=list(results.values()),
                analysis=analysis,
                risk_level=analysis.get("risk_level", "MEDIUM"),
                findings=analysis.get("findings", []),
                recommendations=analysis.get("recommendations", []),
                execution_time=execution_time
            )
            
        except Exception as e:
            execution_time = time.time() - start_time
            logger.error(f"User privilege analysis failed: {e}")
            return ScenarioResult(
                scenario_name=scenario_name,
                success=False,
                commands_executed=[],
                analysis={},
                risk_level="UNKNOWN",
                findings=[],
                recommendations=[],
                execution_time=execution_time,
                error=str(e)
            )

    def _analyze_user_privileges(self, results: Dict[str, CommandResult]) -> Dict[str, Any]:
        """Analyze user privilege results"""
        findings = []
        recommendations = []
        risk_factors = []
        
        # Analyze SUID binaries
        if results["suid_binaries"].success:
            suid_output = results["suid_binaries"].stdout
            suid_bins = [line.strip() for line in suid_output.split('\n') if line.strip()]
            
            # Check for suspicious SUID binaries
            suspicious_suid = ["/tmp", "/var/tmp", "/home", "/usr/local/bin"]
            for binary in suid_bins:
                for suspicious_path in suspicious_suid:
                    if suspicious_path in binary:
                        findings.append({
                            "category": "Privilege Escalation",
                            "severity": "HIGH",
                            "finding": f"SUID binary in suspicious location: {binary}",
                            "details": {"binary": binary},
                            "remediation": "Review and validate the necessity of SUID binaries in user-writable directories"
                        })
                        risk_factors.append("suspicious_suid")
            
            # Check for excessive SUID binaries
            if len(suid_bins) > 30:
                findings.append({
                    "category": "Privilege Escalation", 
                    "severity": "MEDIUM",
                    "finding": f"Large number of SUID binaries detected: {len(suid_bins)}",
                    "details": {"count": len(suid_bins), "binaries": suid_bins[:10]},
                    "remediation": "Audit SUID binaries and remove unnecessary ones"
                })
                risk_factors.append("excessive_suid")
        
        # Analyze user accounts
        if results["passwd_file"].success:
            passwd_lines = results["passwd_file"].stdout.split('\n')
            shell_users = []
            
            for line in passwd_lines:
                if ':' in line:
                    parts = line.split(':')
                    if len(parts) >= 7:
                        username = parts[0]
                        uid = parts[2]
                        shell = parts[6]
                        
                        if shell.endswith(('bash', 'sh', 'zsh', 'fish')):
                            shell_users.append({"user": username, "uid": uid, "shell": shell})
            
            # Check for non-standard UIDs with shell access
            for user in shell_users:
                try:
                    uid = int(user["uid"])
                    if uid == 0 and user["user"] != "root":
                        findings.append({
                            "category": "User Security",
                            "severity": "CRITICAL",
                            "finding": f"Non-root user with UID 0: {user['user']}",
                            "details": user,
                            "remediation": "Investigate and remove unauthorized users with root privileges"
                        })
                        risk_factors.append("uid_zero_user")
                except ValueError:
                    continue
        
        # Analyze failed logins
        if results["failed_logins"].success:
            failed_output = results["failed_logins"].stdout
            if failed_output and "lastb not available" not in failed_output:
                failed_lines = [line for line in failed_output.split('\n') if line.strip()]
                if len(failed_lines) > 10:
                    findings.append({
                        "category": "Authentication Security",
                        "severity": "MEDIUM", 
                        "finding": f"High number of failed login attempts: {len(failed_lines)}",
                        "details": {"failed_attempts": len(failed_lines)},
                        "remediation": "Implement account lockout policies and monitor for brute force attacks"
                    })
                    risk_factors.append("failed_logins")
        
        recommendations.extend([
            "Regularly audit user accounts and remove unused ones",
            "Implement strong password policies",
            "Use sudo instead of direct root access",
            "Monitor and log authentication events",
            "Regularly review SUID/SGID binaries"
        ])
        
        # Determine risk level
        if "uid_zero_user" in risk_factors:
            risk_level = "CRITICAL"
        elif len(risk_factors) >= 2:
            risk_level = "HIGH"
        elif len(risk_factors) >= 1:
            risk_level = "MEDIUM"
        else:
            risk_level = "LOW"
        
        return {
            "risk_level": risk_level,
            "findings": findings,
            "recommendations": recommendations,
            "summary": f"User privilege analysis found {len(findings)} issues with {len(risk_factors)} risk factors",
            "suid_count": len(suid_bins) if 'suid_bins' in locals() else 0,
            "shell_users": len(shell_users) if 'shell_users' in locals() else 0
        }

    # Scenario 3: File System Security Check
    def filesystem_security_check(self, connection_id: str) -> ScenarioResult:
        """Assess file system security and data protection"""
        scenario_name = "File System Security Check"
        start_time = time.time()
        
        logger.info(f"📁 Starting {scenario_name} on {connection_id}")
        
        commands = {
            "world_writable": "find / -type f -perm -002 2>/dev/null | head -30",
            "no_owner_files": "find / \\( -nouser -o -nogroup \\) 2>/dev/null | head -30",
            "ssh_keys": "find /home /root -name '*.pub' -o -name 'id_*' -o -name '*.pem' 2>/dev/null | head -20",
            "config_passwords": "find /etc -name '*.conf' -exec grep -l -i 'password' {} \\; 2>/dev/null | head -15",
            "sensitive_files": "ls -la /etc/passwd /etc/shadow /etc/group /etc/gshadow /etc/sudoers /etc/ssh/sshd_config 2>/dev/null",
            "tmp_permissions": "ls -ld /tmp /var/tmp",
            "home_permissions": "ls -la /home/ 2>/dev/null | head -20",
            "recently_modified": "find /etc /usr/bin /usr/sbin -type f -mtime -1 2>/dev/null | head -20",
            "large_files": "find / -type f -size +100M 2>/dev/null | head -10",
            "mount_options": "mount | grep -E '(noexec|nosuid|nodev|rw,)'",
            "disk_usage": "df -h",
            "backup_files": "find / -name '*.bak' -o -name '*.backup' -o -name '*~' 2>/dev/null | head -20"
        }
        
        try:
            # Check connection first
            test_result = self.ssh_manager.execute_command(connection_id, "echo 'connection_test'", timeout=5)
            if not test_result.get("success", False):
                return ScenarioResult(
                    scenario_name=scenario_name,
                    success=False,
                    commands_executed=[],
                    analysis={},
                    risk_level="UNKNOWN",
                    findings=[],
                    recommendations=[],
                    execution_time=0.0,
                    error=f"Connection not available: {test_result.get('error', 'Unknown connection error')}"
                )
            
            results = self.execute_commands_parallel(connection_id, commands, timeout=25)  # Reduced timeout
            analysis = self._analyze_filesystem_security(results)
            
            execution_time = time.time() - start_time
            
            return ScenarioResult(
                scenario_name=scenario_name,
                success=True,
                commands_executed=list(results.values()),
                analysis=analysis,
                risk_level=analysis.get("risk_level", "MEDIUM"),
                findings=analysis.get("findings", []),
                recommendations=analysis.get("recommendations", []),
                execution_time=execution_time
            )
            
        except Exception as e:
            execution_time = time.time() - start_time
            logger.error(f"Filesystem security check failed: {e}")
            return ScenarioResult(
                scenario_name=scenario_name,
                success=False,
                commands_executed=[],
                analysis={},
                risk_level="UNKNOWN",
                findings=[],
                recommendations=[],
                execution_time=execution_time,
                error=str(e)
            )

    def _analyze_filesystem_security(self, results: Dict[str, CommandResult]) -> Dict[str, Any]:
        """Analyze filesystem security results"""
        findings = []
        recommendations = []
        risk_factors = []
        
        # Check world-writable files
        if results["world_writable"].success:
            writable_files = [line.strip() for line in results["world_writable"].stdout.split('\n') if line.strip()]
            if writable_files:
                findings.append({
                    "category": "File Permissions",
                    "severity": "HIGH",
                    "finding": f"Found {len(writable_files)} world-writable files",
                    "details": {"files": writable_files[:5], "total_count": len(writable_files)},
                    "remediation": "Review and restrict permissions on world-writable files"
                })
                risk_factors.append("world_writable")
        
        # Check files without owner
        if results["no_owner_files"].success:
            no_owner_files = [line.strip() for line in results["no_owner_files"].stdout.split('\n') if line.strip()]
            if no_owner_files:
                findings.append({
                    "category": "File Ownership",
                    "severity": "MEDIUM",
                    "finding": f"Found {len(no_owner_files)} files without valid owner/group",
                    "details": {"files": no_owner_files[:5], "total_count": len(no_owner_files)},
                    "remediation": "Assign proper ownership to orphaned files or remove them"
                })
                risk_factors.append("orphaned_files")
        
        # Check SSH keys
        if results["ssh_keys"].success:
            ssh_keys = [line.strip() for line in results["ssh_keys"].stdout.split('\n') if line.strip()]
            if ssh_keys:
                findings.append({
                    "category": "Cryptographic Keys",
                    "severity": "MEDIUM",
                    "finding": f"Found {len(ssh_keys)} SSH keys/certificates",
                    "details": {"keys": ssh_keys},
                    "remediation": "Audit SSH keys, ensure proper permissions (600), and remove unused keys"
                })
        
        # Check config files with passwords
        if results["config_passwords"].success:
            config_files = [line.strip() for line in results["config_passwords"].stdout.split('\n') if line.strip()]
            if config_files:
                findings.append({
                    "category": "Data Protection",
                    "severity": "HIGH",
                    "finding": f"Found {len(config_files)} configuration files containing 'password'",
                    "details": {"files": config_files},
                    "remediation": "Review configuration files for hardcoded passwords and use secure credential storage"
                })
                risk_factors.append("config_passwords")
        
        # Check sensitive file permissions
        if results["sensitive_files"].success:
            sensitive_output = results["sensitive_files"].stdout
            for line in sensitive_output.split('\n'):
                if '/etc/shadow' in line and not line.startswith('-rw-r-----'):
                    findings.append({
                        "category": "File Permissions",
                        "severity": "CRITICAL",
                        "finding": "Incorrect permissions on /etc/shadow file",
                        "details": {"permissions": line},
                        "remediation": "Set correct permissions: chmod 640 /etc/shadow"
                    })
                    risk_factors.append("shadow_perms")
        
        recommendations.extend([
            "Implement regular file permission audits",
            "Use encryption for sensitive data at rest",
            "Implement secure backup procedures",
            "Monitor file system changes",
            "Use mount options like noexec, nosuid where appropriate"
        ])
        
        # Determine risk level
        if "shadow_perms" in risk_factors:
            risk_level = "CRITICAL"
        elif len(risk_factors) >= 2:
            risk_level = "HIGH"
        elif len(risk_factors) >= 1:
            risk_level = "MEDIUM"
        else:
            risk_level = "LOW"
        
        return {
            "risk_level": risk_level,
            "findings": findings,
            "recommendations": recommendations,
            "summary": f"Filesystem security check found {len(findings)} issues with {len(risk_factors)} risk factors"
        }

    # Scenario 4: Process & Service Security Analysis  
    def process_service_analysis(self, connection_id: str) -> ScenarioResult:
        """Analyze running processes and service security"""
        scenario_name = "Process & Service Security Analysis"
        start_time = time.time()
        
        logger.info(f"⚙️ Starting {scenario_name} on {connection_id}")
        
        commands = {
            "running_processes": "ps aux --sort=-%cpu | head -30",
            "root_processes": "ps -eo pid,user,cmd --no-headers | grep '^[[:space:]]*[0-9]*[[:space:]]*root' | head -20",
            "network_processes": "lsof -i -P -n | head -30 || netstat -tulpn | head -30",
            "systemd_services": "systemctl list-units --type=service --state=running --no-pager",
            "enabled_services": "systemctl list-unit-files --type=service --state=enabled --no-pager | head -30",
            "failed_services": "systemctl list-units --type=service --state=failed --no-pager",
            "listening_services": "ss -tulpn | grep LISTEN | head -20",
            "process_tree": "pstree -p | head -30",
            "service_dependencies": "systemctl list-dependencies --no-pager | head -20",
            "cron_jobs": "crontab -l 2>/dev/null || echo 'No crontab'; ls -la /etc/cron* 2>/dev/null | head -10",
            "init_scripts": "ls -la /etc/init.d/ 2>/dev/null | head -20",
            "startup_services": "ls -la /etc/systemd/system/*.service 2>/dev/null | head -15"
        }
        
        try:
            # Check connection first
            test_result = self.ssh_manager.execute_command(connection_id, "echo 'connection_test'", timeout=5)
            if not test_result.get("success", False):
                return ScenarioResult(
                    scenario_name=scenario_name,
                    success=False,
                    commands_executed=[],
                    analysis={},
                    risk_level="UNKNOWN", 
                    findings=[],
                    recommendations=[],
                    execution_time=0.0,
                    error=f"Connection not available: {test_result.get('error', 'Unknown connection error')}"
                )
            
            results = self.execute_commands_parallel(connection_id, commands, timeout=20)
            analysis = self._analyze_process_security(results)
            
            execution_time = time.time() - start_time
            
            return ScenarioResult(
                scenario_name=scenario_name,
                success=True,
                commands_executed=list(results.values()),
                analysis=analysis,
                risk_level=analysis.get("risk_level", "MEDIUM"),
                findings=analysis.get("findings", []),
                recommendations=analysis.get("recommendations", []),
                execution_time=execution_time
            )
            
        except Exception as e:
            execution_time = time.time() - start_time
            logger.error(f"Process service analysis failed: {e}")
            return ScenarioResult(
                scenario_name=scenario_name,
                success=False,
                commands_executed=[],
                analysis={},
                risk_level="UNKNOWN",
                findings=[],
                recommendations=[],
                execution_time=execution_time,
                error=str(e)
            )

    def _analyze_process_security(self, results: Dict[str, CommandResult]) -> Dict[str, Any]:
        """Analyze process and service security"""
        findings = []
        recommendations = []
        risk_factors = []
        
        # Analyze processes running as root
        if results["root_processes"].success:
            root_processes = [line.strip() for line in results["root_processes"].stdout.split('\n') if line.strip()]
            
            # Check for suspicious processes
            suspicious_patterns = ['/tmp/', '/var/tmp/', '/home/', 'nc ', 'netcat', 'bash -i', '/dev/shm/']
            for process in root_processes:
                for pattern in suspicious_patterns:
                    if pattern in process.lower():
                        findings.append({
                            "category": "Process Security",
                            "severity": "HIGH",
                            "finding": f"Suspicious process running as root: {process[:100]}",
                            "details": {"process": process},
                            "remediation": "Investigate suspicious processes and terminate if malicious"
                        })
                        risk_factors.append("suspicious_root_process")
        
        # Analyze failed services
        if results["failed_services"].success:
            failed_output = results["failed_services"].stdout
            failed_services = [line for line in failed_output.split('\n') if 'failed' in line.lower()]
            
            if failed_services:
                findings.append({
                    "category": "Service Management",
                    "severity": "MEDIUM",
                    "finding": f"Found {len(failed_services)} failed services",
                    "details": {"failed_services": failed_services},
                    "remediation": "Investigate and fix failed services or disable them if unnecessary"
                })
        
        # Analyze network-listening processes
        if results["network_processes"].success:
            network_output = results["network_processes"].stdout
            # Look for processes listening on all interfaces (0.0.0.0)
            if "0.0.0.0:" in network_output:
                findings.append({
                    "category": "Network Security",
                    "severity": "MEDIUM",
                    "finding": "Services listening on all interfaces (0.0.0.0)",
                    "details": {"network_info": network_output[:500]},
                    "remediation": "Restrict services to listen only on necessary interfaces"
                })
                risk_factors.append("services_all_interfaces")
        
        # Check cron jobs
        if results["cron_jobs"].success:
            cron_output = results["cron_jobs"].stdout
            if cron_output and "No crontab" not in cron_output:
                # Look for suspicious cron patterns
                suspicious_cron = ['wget', 'curl', '/tmp/', 'bash -c', '>/dev/null']
                for pattern in suspicious_cron:
                    if pattern in cron_output:
                        findings.append({
                            "category": "Scheduled Tasks",
                            "severity": "HIGH",
                            "finding": f"Suspicious pattern in cron jobs: {pattern}",
                            "details": {"cron_output": cron_output},
                            "remediation": "Review and validate all cron jobs for malicious activity"
                        })
                        risk_factors.append("suspicious_cron")
                        break
        
        recommendations.extend([
            "Regularly audit running processes and services",
            "Implement process monitoring and alerting",
            "Use service accounts with minimal privileges",
            "Monitor and log service failures",
            "Review and validate scheduled tasks"
        ])
        
        # Determine risk level
        if "suspicious_root_process" in risk_factors or "suspicious_cron" in risk_factors:
            risk_level = "HIGH"
        elif len(risk_factors) >= 1:
            risk_level = "MEDIUM"
        else:
            risk_level = "LOW"
        
        return {
            "risk_level": risk_level,
            "findings": findings,
            "recommendations": recommendations,
            "summary": f"Process security analysis found {len(findings)} issues with {len(risk_factors)} risk factors"
        }

    # Scenario 5: System Hardening & Compliance Check
    def system_hardening_check(self, connection_id: str) -> ScenarioResult:
        """Evaluate system hardening and security compliance"""
        scenario_name = "System Hardening & Compliance Check"
        start_time = time.time()
        
        logger.info(f"🔒 Starting {scenario_name} on {connection_id}")
        
        commands = {
            "os_version": "cat /etc/os-release; uname -a",
            "kernel_version": "uname -r; cat /proc/version",
            "security_updates": "apt list --upgradable 2>/dev/null | grep -i security || yum check-update --security 2>/dev/null || echo 'Package manager check failed'",
            "ssh_config": "grep -E '(PasswordAuthentication|PermitRootLogin|Protocol|PubkeyAuthentication|PermitEmptyPasswords)' /etc/ssh/sshd_config",
            "password_policy": "grep -E '(PASS_MAX_DAYS|PASS_MIN_DAYS|PASS_WARN_AGE|PASS_MIN_LEN)' /etc/login.defs",
            "pam_config": "ls -la /etc/pam.d/ | head -10; grep -E '(pam_|auth|password)' /etc/pam.d/common-auth 2>/dev/null | head -5",
            "audit_status": "systemctl status auditd 2>/dev/null || service auditd status 2>/dev/null || echo 'auditd not available'",
            "selinux_status": "getenforce 2>/dev/null || sestatus 2>/dev/null || echo 'SELinux not available'",
            "apparmor_status": "aa-status 2>/dev/null || systemctl status apparmor 2>/dev/null || echo 'AppArmor not available'",
            "installed_packages": "dpkg -l | wc -l || rpm -qa | wc -l || echo 'Package count unavailable'",
            "security_packages": "dpkg -l | grep -E '(ssh|ssl|security|audit|fail2ban)' || rpm -qa | grep -E '(ssh|ssl|security|audit|fail2ban)' || echo 'Security packages check failed'",
            "kernel_modules": "lsmod | head -20",
            "sysctl_security": "sysctl -a 2>/dev/null | grep -E '(net.ipv4|net.ipv6|kernel)' | head -20",
            "file_integrity": "which aide || which tripwire || which samhain || echo 'No file integrity tool found'"
        }
        
        try:
            # Check connection first
            test_result = self.ssh_manager.execute_command(connection_id, "echo 'connection_test'", timeout=5)
            if not test_result.get("success", False):
                return ScenarioResult(
                    scenario_name=scenario_name,
                    success=False,
                    commands_executed=[],
                    analysis={},
                    risk_level="UNKNOWN",
                    findings=[],
                    recommendations=[],
                    execution_time=0.0,
                    error=f"Connection not available: {test_result.get('error', 'Unknown connection error')}"
                )
            
            results = self.execute_commands_parallel(connection_id, commands, timeout=20)
            analysis = self._analyze_system_hardening(results)
            
            execution_time = time.time() - start_time
            
            return ScenarioResult(
                scenario_name=scenario_name,
                success=True,
                commands_executed=list(results.values()),
                analysis=analysis,
                risk_level=analysis.get("risk_level", "MEDIUM"),
                findings=analysis.get("findings", []),
                recommendations=analysis.get("recommendations", []),
                execution_time=execution_time
            )
            
        except Exception as e:
            execution_time = time.time() - start_time
            logger.error(f"System hardening check failed: {e}")
            return ScenarioResult(
                scenario_name=scenario_name,
                success=False,
                commands_executed=[],
                analysis={},
                risk_level="UNKNOWN",
                findings=[],
                recommendations=[],
                execution_time=execution_time,
                error=str(e)
            )

    def _analyze_system_hardening(self, results: Dict[str, CommandResult]) -> Dict[str, Any]:
        """Analyze system hardening and compliance"""
        findings = []
        recommendations = []
        risk_factors = []
        
        # Analyze SSH configuration
        if results["ssh_config"].success:
            ssh_config = results["ssh_config"].stdout.lower()
            
            if "permitrootlogin yes" in ssh_config:
                findings.append({
                    "category": "SSH Security",
                    "severity": "HIGH",
                    "finding": "SSH root login is enabled",
                    "details": {"config": ssh_config},
                    "remediation": "Set PermitRootLogin to 'no' in /etc/ssh/sshd_config"
                })
                risk_factors.append("ssh_root_login")
            
            if "passwordauthentication yes" in ssh_config:
                findings.append({
                    "category": "SSH Security",
                    "severity": "MEDIUM",
                    "finding": "SSH password authentication is enabled",
                    "details": {"config": ssh_config},
                    "remediation": "Consider disabling password authentication and use key-based authentication"
                })
        
        # Check for security updates
        if results["security_updates"].success:
            updates_output = results["security_updates"].stdout
            if updates_output and "Package manager check failed" not in updates_output:
                # Count available updates
                update_lines = [line for line in updates_output.split('\n') if line.strip() and not line.startswith('Listing')]
                if len(update_lines) > 0:
                    findings.append({
                        "category": "System Updates",
                        "severity": "MEDIUM",
                        "finding": f"Security updates available: {len(update_lines)} packages",
                        "details": {"updates": update_lines[:5]},
                        "remediation": "Apply security updates as soon as possible"
                    })
                    risk_factors.append("pending_updates")
        
        # Check SELinux/AppArmor status
        mandatory_access_control = False
        if results["selinux_status"].success:
            selinux_output = results["selinux_status"].stdout.lower()
            if "enforcing" in selinux_output or "enabled" in selinux_output:
                mandatory_access_control = True
        
        if results["apparmor_status"].success and not mandatory_access_control:
            apparmor_output = results["apparmor_status"].stdout.lower()
            if "active" in apparmor_output or "loaded" in apparmor_output:
                mandatory_access_control = True
        
        if not mandatory_access_control:
            findings.append({
                "category": "Access Control",
                "severity": "MEDIUM",
                "finding": "No mandatory access control system (SELinux/AppArmor) detected",
                "details": {"selinux": results["selinux_status"].stdout, "apparmor": results["apparmor_status"].stdout},
                "remediation": "Enable and configure SELinux or AppArmor for additional security"
            })
            risk_factors.append("no_mac")
        
        # Check audit system
        if results["audit_status"].success:
            audit_output = results["audit_status"].stdout.lower()
            if "inactive" in audit_output or "not" in audit_output:
                findings.append({
                    "category": "Logging & Monitoring",
                    "severity": "MEDIUM",
                    "finding": "Audit system (auditd) is not active",
                    "details": {"audit_status": audit_output},
                    "remediation": "Enable and configure auditd for security event logging"
                })
        
        # Check file integrity tools
        if results["file_integrity"].success:
            integrity_output = results["file_integrity"].stdout
            if "No file integrity tool found" in integrity_output:
                findings.append({
                    "category": "File Integrity",
                    "severity": "MEDIUM",
                    "finding": "No file integrity monitoring tool detected",
                    "details": {"tools_checked": "AIDE, Tripwire, Samhain"},
                    "remediation": "Install and configure a file integrity monitoring tool (AIDE, Tripwire, etc.)"
                })
        
        recommendations.extend([
            "Implement regular security update procedures",
            "Harden SSH configuration according to security standards",
            "Enable and configure mandatory access controls",
            "Implement comprehensive audit logging",
            "Deploy file integrity monitoring",
            "Regular security configuration reviews"
        ])
        
        # Determine risk level
        if "ssh_root_login" in risk_factors:
            risk_level = "HIGH"
        elif len(risk_factors) >= 2:
            risk_level = "MEDIUM"
        elif len(risk_factors) >= 1:
            risk_level = "LOW"
        else:
            risk_level = "LOW"
        
        return {
            "risk_level": risk_level,
            "findings": findings,
            "recommendations": recommendations,
            "summary": f"System hardening check found {len(findings)} issues with {len(risk_factors)} risk factors",
            "mandatory_access_control": mandatory_access_control
        }

    def run_scenario(self, scenario_name: str, connection_id: str) -> ScenarioResult:
        """Run a specific security scenario"""
        scenario_map = {
            "network_security": self.network_security_assessment,
            "user_privileges": self.user_privilege_analysis,
            "filesystem_security": self.filesystem_security_check,
            "process_security": self.process_service_analysis,
            "system_hardening": self.system_hardening_check
        }
        
        if scenario_name not in scenario_map:
            return ScenarioResult(
                scenario_name=scenario_name,
                success=False,
                commands_executed=[],
                analysis={},
                risk_level="UNKNOWN",
                findings=[],
                recommendations=[],
                execution_time=0.0,
                error=f"Unknown scenario: {scenario_name}"
            )
        
        return scenario_map[scenario_name](connection_id)

    def run_all_scenarios(self, connection_id: str) -> List[ScenarioResult]:
        """Run all available security scenarios"""
        scenarios = [
            "network_security", 
            "user_privileges", 
            "filesystem_security", 
            "process_security", 
            "system_hardening"
        ]
        results = []
        
        for scenario in scenarios:
            try:
                result = self.run_scenario(scenario, connection_id)
                results.append(result)
                logger.info(f"✅ Completed {scenario} - Risk: {result.risk_level}")
            except Exception as e:
                logger.error(f"❌ Failed {scenario}: {e}")
                results.append(ScenarioResult(
                    scenario_name=scenario,
                    success=False,
                    commands_executed=[],
                    analysis={},
                    risk_level="UNKNOWN",
                    findings=[],
                    recommendations=[],
                    execution_time=0.0,
                    error=str(e)
                ))
        
        return results

    def __del__(self):
        """Cleanup thread pool"""
        if hasattr(self, 'executor'):
            self.executor.shutdown(wait=False)
