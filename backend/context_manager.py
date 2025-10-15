#!/usr/bin/env python3
"""
Context Manager for NixProbe
Manages conversation context and memory for multi-turn interactions
"""

import os
import json
import uuid
import logging
from typing import Dict, Any, List, Optional
from datetime import datetime, timedelta
from dataclasses import dataclass, asdict
from collections import deque

logger = logging.getLogger(__name__)

@dataclass
class Message:
    """Represents a single message in the conversation"""
    role: str  # "user", "assistant", "system"
    content: str
    timestamp: datetime
    metadata: Optional[Dict[str, Any]] = None
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for JSON serialization"""
        result = asdict(self)
        result["timestamp"] = self.timestamp.isoformat()
        return result
    
    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Message":
        """Create from dictionary"""
        data["timestamp"] = datetime.fromisoformat(data["timestamp"])
        return cls(**data)

@dataclass
class ConversationSession:
    """Represents a conversation session"""
    session_id: str
    created_at: datetime
    last_active: datetime
    target_system: Optional[str] = None
    messages: List[Message] = None
    context_summary: Optional[str] = None
    
    def __post_init__(self):
        if self.messages is None:
            self.messages = []
    
    def add_message(self, role: str, content: str, metadata: Optional[Dict[str, Any]] = None):
        """Add a message to the session"""
        message = Message(
            role=role,
            content=content,
            timestamp=datetime.now(),
            metadata=metadata or {}
        )
        self.messages.append(message)
        self.last_active = datetime.now()
    
    def get_recent_messages(self, limit: int = 10) -> List[Message]:
        """Get recent messages from the conversation"""
        return list(self.messages[-limit:])
    
    def get_conversation_context(self, max_tokens: int = 2000) -> str:
        """Get conversation context formatted for LLM"""
        if not self.messages:
            return ""
        
        context_parts = []
        
        # Add context summary if available
        if self.context_summary:
            context_parts.append(f"Previous context: {self.context_summary}")
        
        # Add recent messages
        recent_messages = self.get_recent_messages(20)  # Get more messages for context
        
        context_parts.append("Recent conversation:")
        for msg in recent_messages[-10:]:  # Only show last 10 for context
            timestamp = msg.timestamp.strftime("%H:%M:%S")
            if msg.role == "user":
                context_parts.append(f"[{timestamp}] User: {msg.content}")
            elif msg.role == "assistant":
                # Truncate long responses to save tokens
                content = msg.content[:200] + "..." if len(msg.content) > 200 else msg.content
                context_parts.append(f"[{timestamp}] Assistant: {content}")
        
        full_context = "\n".join(context_parts)
        
        # Truncate if too long (rough token estimation: 1 token ≈ 4 chars)
        if len(full_context) > max_tokens * 4:
            full_context = full_context[-(max_tokens * 4):]
            full_context = "..." + full_context[full_context.find("\n") + 1:]
        
        return full_context
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for JSON serialization"""
        return {
            "session_id": self.session_id,
            "created_at": self.created_at.isoformat(),
            "last_active": self.last_active.isoformat(),
            "target_system": self.target_system,
            "messages": [msg.to_dict() for msg in self.messages],
            "context_summary": self.context_summary
        }
    
    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ConversationSession":
        """Create from dictionary"""
        data["created_at"] = datetime.fromisoformat(data["created_at"])
        data["last_active"] = datetime.fromisoformat(data["last_active"])
        data["messages"] = [Message.from_dict(msg) for msg in data.get("messages", [])]
        return cls(**data)

class ContextManager:
    """Manages conversation sessions and context"""
    
    def __init__(self, max_sessions: int = 100, session_timeout_hours: int = 24):
        self.sessions: Dict[str, ConversationSession] = {}
        self.max_sessions = max_sessions
        self.session_timeout = timedelta(hours=session_timeout_hours)
        
        # Create context storage directory
        self.context_dir = "context_storage"
        os.makedirs(self.context_dir, exist_ok=True)
        
        # Load existing sessions
        self._load_sessions()
        
        logger.info("✅ Context Manager initialized")
    
    def create_session(self, target_system: Optional[str] = None) -> str:
        """Create a new conversation session"""
        session_id = str(uuid.uuid4())
        
        session = ConversationSession(
            session_id=session_id,
            created_at=datetime.now(),
            last_active=datetime.now(),
            target_system=target_system
        )
        
        # Add system message to establish context
        system_prompt = f"""You are NixProbe, a helpful Linux security analysis assistant. 
You can execute commands, perform security analysis, and maintain conversation context.

Current session: {session_id}
Target system: {target_system or 'Not specified'}
Session started: {session.created_at.strftime('%Y-%m-%d %H:%M:%S')}

Key capabilities:
- Execute Linux commands and analyze output
- Perform security vulnerability scans
- Analyze system configurations and logs
- Maintain conversation context across multiple requests
- Remember previous commands and findings within this session

Always consider the conversation history when responding to maintain context and continuity."""

        session.add_message("system", system_prompt, {"type": "session_init"})
        
        self.sessions[session_id] = session
        self._cleanup_old_sessions()
        self._save_session(session_id)
        
        logger.info(f"📝 Created new session: {session_id}")
        return session_id
    
    def get_session(self, session_id: str) -> Optional[ConversationSession]:
        """Get a conversation session"""
        if session_id not in self.sessions:
            # Try to load from disk
            self._load_session(session_id)
        
        session = self.sessions.get(session_id)
        if session:
            # Update last active time
            session.last_active = datetime.now()
        
        return session
    
    def add_user_message(self, session_id: str, message: str, metadata: Optional[Dict[str, Any]] = None) -> bool:
        """Add a user message to the session"""
        session = self.get_session(session_id)
        if not session:
            return False
        
        session.add_message("user", message, metadata)
        self._save_session(session_id)
        return True
    
    def add_assistant_message(self, session_id: str, message: str, metadata: Optional[Dict[str, Any]] = None) -> bool:
        """Add an assistant message to the session"""
        session = self.get_session(session_id)
        if not session:
            return False
        
        session.add_message("assistant", message, metadata)
        self._save_session(session_id)
        return True
    
    def get_conversation_context(self, session_id: str, max_tokens: int = 2000) -> str:
        """Get formatted conversation context for LLM"""
        session = self.get_session(session_id)
        if not session:
            return ""
        
        return session.get_conversation_context(max_tokens)
    
    def update_context_summary(self, session_id: str, summary: str) -> bool:
        """Update the context summary for a session"""
        session = self.get_session(session_id)
        if not session:
            return False
        
        session.context_summary = summary
        self._save_session(session_id)
        return True
    
    def set_target_system(self, session_id: str, target_system: str) -> bool:
        """Set the target system for a session"""
        session = self.get_session(session_id)
        if not session:
            return False
        
        session.target_system = target_system
        session.add_message("system", f"Target system changed to: {target_system}", {"type": "target_change"})
        self._save_session(session_id)
        return True
    
    def list_sessions(self, active_only: bool = True) -> List[Dict[str, Any]]:
        """List conversation sessions"""
        sessions = []
        cutoff = datetime.now() - self.session_timeout if active_only else None
        
        for session in self.sessions.values():
            if cutoff and session.last_active < cutoff:
                continue
            
            sessions.append({
                "session_id": session.session_id,
                "created_at": session.created_at.isoformat(),
                "last_active": session.last_active.isoformat(),
                "target_system": session.target_system,
                "message_count": len(session.messages),
                "age_hours": (datetime.now() - session.created_at).total_seconds() / 3600
            })
        
        return sorted(sessions, key=lambda x: x["last_active"], reverse=True)
    
    def delete_session(self, session_id: str) -> bool:
        """Delete a conversation session"""
        if session_id in self.sessions:
            del self.sessions[session_id]
        
        # Remove from disk
        session_file = os.path.join(self.context_dir, f"{session_id}.json")
        if os.path.exists(session_file):
            os.remove(session_file)
        
        logger.info(f"🗑️ Deleted session: {session_id}")
        return True
    
    def _cleanup_old_sessions(self):
        """Clean up old or excess sessions"""
        now = datetime.now()
        
        # Remove expired sessions
        expired_sessions = [
            sid for sid, session in self.sessions.items()
            if now - session.last_active > self.session_timeout
        ]
        
        for sid in expired_sessions:
            self.delete_session(sid)
        
        # Remove excess sessions (keep most recent)
        if len(self.sessions) > self.max_sessions:
            sessions_by_activity = sorted(
                self.sessions.items(),
                key=lambda x: x[1].last_active
            )
            
            excess_count = len(self.sessions) - self.max_sessions
            for sid, _ in sessions_by_activity[:excess_count]:
                self.delete_session(sid)
        
        logger.debug(f"🧹 Cleanup completed. Active sessions: {len(self.sessions)}")
    
    def _save_session(self, session_id: str):
        """Save session to disk"""
        session = self.sessions.get(session_id)
        if not session:
            return
        
        session_file = os.path.join(self.context_dir, f"{session_id}.json")
        try:
            with open(session_file, 'w') as f:
                json.dump(session.to_dict(), f, indent=2)
        except Exception as e:
            logger.error(f"Failed to save session {session_id}: {e}")
    
    def _load_session(self, session_id: str) -> bool:
        """Load session from disk"""
        session_file = os.path.join(self.context_dir, f"{session_id}.json")
        
        if not os.path.exists(session_file):
            return False
        
        try:
            with open(session_file, 'r') as f:
                data = json.load(f)
            
            session = ConversationSession.from_dict(data)
            self.sessions[session_id] = session
            return True
        except Exception as e:
            logger.error(f"Failed to load session {session_id}: {e}")
            return False
    
    def _load_sessions(self):
        """Load all sessions from disk"""
        if not os.path.exists(self.context_dir):
            return
        
        for filename in os.listdir(self.context_dir):
            if filename.endswith('.json'):
                session_id = filename[:-5]  # Remove .json extension
                self._load_session(session_id)
        
        logger.info(f"📁 Loaded {len(self.sessions)} sessions from disk")
    
    def get_session_stats(self) -> Dict[str, Any]:
        """Get statistics about sessions"""
        now = datetime.now()
        active_sessions = [s for s in self.sessions.values() if now - s.last_active < self.session_timeout]
        
        return {
            "total_sessions": len(self.sessions),
            "active_sessions": len(active_sessions),
            "oldest_session": min([s.created_at for s in self.sessions.values()]).isoformat() if self.sessions else None,
            "newest_session": max([s.created_at for s in self.sessions.values()]).isoformat() if self.sessions else None,
            "total_messages": sum(len(s.messages) for s in self.sessions.values()),
            "average_messages_per_session": sum(len(s.messages) for s in self.sessions.values()) / len(self.sessions) if self.sessions else 0
        }

# Global context manager instance
context_manager = ContextManager()

def get_context_manager() -> ContextManager:
    """Get the global context manager instance"""
    return context_manager

if __name__ == "__main__":
    """Test the context manager"""
    print("🧠 Context Manager Test")
    print("=" * 50)
    
    # Create a test session
    session_id = context_manager.create_session("test-system")
    print(f"Created session: {session_id}")
    
    # Add some messages
    context_manager.add_user_message(session_id, "Hello, can you help me analyze my system security?")
    context_manager.add_assistant_message(session_id, "Hello! I'd be happy to help analyze your system security. What specific aspects would you like me to check?")
    context_manager.add_user_message(session_id, "Check for open ports")
    context_manager.add_assistant_message(session_id, "I'll scan for open ports using netstat. Here are the results: ...")
    
    # Get context
    context = context_manager.get_conversation_context(session_id)
    print(f"\nConversation Context:\n{context}")
    
    # Show session stats
    stats = context_manager.get_session_stats()
    print(f"\nSession Stats: {json.dumps(stats, indent=2)}")
    
    print("\n✅ Context Manager test completed!")
