"""
SSH Connection Manager for NixProbe
Handles secure connections to target Linux systems
"""

import paramiko
import socket
import logging
import json
import time
from typing import Dict, Any, Optional, List
from dataclasses import dataclass
from io import StringIO

logger = logging.getLogger(__name__)

@dataclass
class SSHConnection:
    """SSH connection configuration"""
    host: str
    port: int = 22
    username: str = ""
    password: str = ""
    private_key_path: str = ""
    private_key_passphrase: str = ""
    timeout: int = 30
    name: str = ""  # Friendly name for the connection

class SSHManager:
    """Manages SSH connections to target systems"""
    
    def __init__(self):
        self.connections: Dict[str, paramiko.SSHClient] = {}
        self.connection_configs: Dict[str, SSHConnection] = {}
    
    def add_connection(self, connection_id: str, config: SSHConnection) -> Dict[str, Any]:
        """Add a new SSH connection configuration"""
        try:
            # Store the configuration
            self.connection_configs[connection_id] = config
            
            # Test the connection
            test_result = self.test_connection(connection_id)
            
            return {
                "success": True,
                "connection_id": connection_id,
                "host": config.host,
                "port": config.port,
                "username": config.username,
                "test_result": test_result
            }
        except Exception as e:
            logger.error(f"Failed to add connection {connection_id}: {e}")
            return {
                "success": False,
                "error": str(e)
            }
    
    def test_connection(self, connection_id: str) -> Dict[str, Any]:
        """Test SSH connection without storing it"""
        if connection_id not in self.connection_configs:
            return {"success": False, "error": "Connection not found"}
        
        config = self.connection_configs[connection_id]
        client = None
        
        try:
            client = paramiko.SSHClient()
            client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            
            # Prepare authentication
            auth_kwargs = {
                "hostname": config.host,
                "port": config.port,
                "username": config.username,
                "timeout": config.timeout
            }
            
            if config.private_key_path:
                # Use private key authentication
                try:
                    if config.private_key_passphrase:
                        pkey = paramiko.RSAKey.from_private_key_file(
                            config.private_key_path, 
                            password=config.private_key_passphrase
                        )
                    else:
                        pkey = paramiko.RSAKey.from_private_key_file(config.private_key_path)
                    auth_kwargs["pkey"] = pkey
                except Exception as key_error:
                    # Try other key types
                    try:
                        if config.private_key_passphrase:
                            pkey = paramiko.Ed25519Key.from_private_key_file(
                                config.private_key_path,
                                password=config.private_key_passphrase
                            )
                        else:
                            pkey = paramiko.Ed25519Key.from_private_key_file(config.private_key_path)
                        auth_kwargs["pkey"] = pkey
                    except:
                        return {"success": False, "error": f"Invalid private key: {str(key_error)}"}
            elif config.password:
                # Use password authentication
                auth_kwargs["password"] = config.password
            else:
                return {"success": False, "error": "No authentication method provided"}
            
            # Connect
            client.connect(**auth_kwargs)
            
            # Test with a simple command
            stdin, stdout, stderr = client.exec_command("whoami", timeout=10)
            username = stdout.read().decode().strip()
            
            return {
                "success": True,
                "connected_as": username,
                "host": config.host,
                "port": config.port,
                "message": "Connection successful"
            }
            
        except paramiko.AuthenticationException:
            return {"success": False, "error": "Authentication failed"}
        except paramiko.SSHException as e:
            return {"success": False, "error": f"SSH error: {str(e)}"}
        except socket.timeout:
            return {"success": False, "error": "Connection timeout"}
        except Exception as e:
            return {"success": False, "error": f"Connection failed: {str(e)}"}
        finally:
            if client:
                client.close()
    
    def get_connection(self, connection_id: str) -> Optional[paramiko.SSHClient]:
        """Get or create an SSH connection"""
        if connection_id not in self.connection_configs:
            logger.error(f"Connection {connection_id} not configured")
            return None
        
        # Check if we have an active connection
        if connection_id in self.connections:
            client = self.connections[connection_id]
            try:
                # Test if connection is still alive
                transport = client.get_transport()
                if transport and transport.is_active():
                    return client
                else:
                    # Connection is dead, remove it
                    del self.connections[connection_id]
            except:
                # Connection is bad, remove it
                if connection_id in self.connections:
                    del self.connections[connection_id]
        
        # Create new connection
        config = self.connection_configs[connection_id]
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        
        try:
            # Authentication setup
            auth_kwargs = {
                "hostname": config.host,
                "port": config.port,
                "username": config.username,
                "timeout": config.timeout
            }
            
            if config.private_key_path:
                try:
                    if config.private_key_passphrase:
                        pkey = paramiko.RSAKey.from_private_key_file(
                            config.private_key_path, 
                            password=config.private_key_passphrase
                        )
                    else:
                        pkey = paramiko.RSAKey.from_private_key_file(config.private_key_path)
                    auth_kwargs["pkey"] = pkey
                except:
                    # Try Ed25519
                    if config.private_key_passphrase:
                        pkey = paramiko.Ed25519Key.from_private_key_file(
                            config.private_key_path,
                            password=config.private_key_passphrase
                        )
                    else:
                        pkey = paramiko.Ed25519Key.from_private_key_file(config.private_key_path)
                    auth_kwargs["pkey"] = pkey
            elif config.password:
                auth_kwargs["password"] = config.password
            
            client.connect(**auth_kwargs)
            self.connections[connection_id] = client
            logger.info(f"✅ SSH connection established to {config.host}")
            return client
            
        except Exception as e:
            logger.error(f"Failed to connect to {config.host}: {e}")
            client.close()
            return None
    
    def execute_command(self, connection_id: str, command: str, timeout: int = 30) -> Dict[str, Any]:
        """Execute a command on the remote system"""
        client = self.get_connection(connection_id)
        if not client:
            return {
                "success": False,
                "error": f"No connection available for {connection_id}"
            }
        
        try:
            logger.info(f"Executing command on {connection_id}: {command[:50]}...")
            
            stdin, stdout, stderr = client.exec_command(command, timeout=timeout)
            
            # Read output
            stdout_data = stdout.read().decode('utf-8', errors='replace')
            stderr_data = stderr.read().decode('utf-8', errors='replace')
            exit_code = stdout.channel.recv_exit_status()
            
            return {
                "success": True,
                "stdout": stdout_data,
                "stderr": stderr_data,
                "exit_code": exit_code,
                "command": command
            }
            
        except socket.timeout:
            return {
                "success": False,
                "error": f"Command timeout after {timeout}s",
                "command": command
            }
        except Exception as e:
            logger.error(f"Command execution failed: {e}")
            return {
                "success": False,
                "error": str(e),
                "command": command
            }
    
    def list_connections(self) -> List[Dict[str, Any]]:
        """List all configured connections"""
        connections = []
        for conn_id, config in self.connection_configs.items():
            is_active = conn_id in self.connections and \
                       self.connections[conn_id].get_transport() and \
                       self.connections[conn_id].get_transport().is_active()
            
            connections.append({
                "id": conn_id,
                "name": config.name or conn_id,
                "host": config.host,
                "port": config.port,
                "username": config.username,
                "active": is_active
            })
        
        return connections
    
    def remove_connection(self, connection_id: str) -> Dict[str, Any]:
        """Remove a connection"""
        try:
            # Close active connection if exists
            if connection_id in self.connections:
                self.connections[connection_id].close()
                del self.connections[connection_id]
            
            # Remove configuration
            if connection_id in self.connection_configs:
                del self.connection_configs[connection_id]
            
            return {"success": True, "message": f"Connection {connection_id} removed"}
        except Exception as e:
            return {"success": False, "error": str(e)}
    
    def close_all(self):
        """Close all connections"""
        for client in self.connections.values():
            try:
                client.close()
            except:
                pass
        self.connections.clear()
