#!/usr/bin/env python3
"""
LLM Provider Abstraction for NixProbe
Supports multiple LLM providers: OpenAI, Google Gemini, etc.
"""

import os
import logging
from abc import ABC, abstractmethod
from typing import Dict, Any, Optional
from dataclasses import dataclass

logger = logging.getLogger(__name__)

@dataclass
class LLMConfig:
    """Configuration for LLM providers"""
    provider: str  # "openai" or "gemini"
    model: str
    api_key: str
    temperature: float = 0.1
    max_tokens: Optional[int] = None
    base_url: Optional[str] = None

class LLMProvider(ABC):
    """Abstract base class for LLM providers"""
    
    def __init__(self, config: LLMConfig):
        self.config = config
        self.client = None
    
    @abstractmethod
    def initialize(self) -> None:
        """Initialize the LLM client"""
        pass
    
    @abstractmethod
    def get_langchain_llm(self):
        """Return LangChain-compatible LLM instance"""
        pass
    
    @property
    @abstractmethod
    def is_available(self) -> bool:
        """Check if the provider is available and configured"""
        pass

class OpenAIProvider(LLMProvider):
    """OpenAI LLM provider implementation"""
    
    def __init__(self, config: LLMConfig):
        super().__init__(config)
        self.initialize()
    
    def initialize(self) -> None:
        """Initialize OpenAI client"""
        try:
            from langchain_openai import ChatOpenAI
            
            self.client = ChatOpenAI(
                model=self.config.model,
                api_key=self.config.api_key,
                temperature=self.config.temperature,
                max_tokens=self.config.max_tokens,
                base_url=self.config.base_url
            )
            logger.info(f"✅ OpenAI provider initialized with model: {self.config.model}")
            
        except ImportError:
            logger.error("❌ langchain_openai not installed. Install with: pip install langchain-openai")
            raise
        except Exception as e:
            logger.error(f"❌ Failed to initialize OpenAI provider: {e}")
            raise
    
    def get_langchain_llm(self):
        """Return LangChain-compatible OpenAI LLM"""
        return self.client
    
    @property
    def is_available(self) -> bool:
        """Check if OpenAI is available"""
        return self.client is not None and bool(self.config.api_key)

class GeminiProvider(LLMProvider):
    """Google Gemini LLM provider implementation"""
    
    def __init__(self, config: LLMConfig):
        super().__init__(config)
        self.initialize()
    
    def initialize(self) -> None:
        """Initialize Gemini client"""
        try:
            from langchain_google_genai import ChatGoogleGenerativeAI
            
            self.client = ChatGoogleGenerativeAI(
                model=self.config.model,
                google_api_key=self.config.api_key,
                temperature=self.config.temperature,
                max_tokens=self.config.max_tokens
            )
            logger.info(f"✅ Gemini provider initialized with model: {self.config.model}")
            
        except ImportError:
            logger.error("❌ langchain_google_genai not installed. Install with: pip install langchain-google-genai")
            raise
        except Exception as e:
            logger.error(f"❌ Failed to initialize Gemini provider: {e}")
            raise
    
    def get_langchain_llm(self):
        """Return LangChain-compatible Gemini LLM"""
        return self.client
    
    @property
    def is_available(self) -> bool:
        """Check if Gemini is available"""
        return self.client is not None and bool(self.config.api_key)

class LLMFactory:
    """Factory class to create LLM providers"""
    
    PROVIDERS = {
        "openai": OpenAIProvider,
        "gemini": GeminiProvider
    }
    
    DEFAULT_MODELS = {
        "openai": "gpt-4o-mini",
        "gemini": "gemini-1.5-pro"
    }
    
    @classmethod
    def create_from_env(cls) -> LLMProvider:
        """Create LLM provider from environment variables"""
        provider_name = os.getenv("LLM_PROVIDER", "openai").lower()
        
        if provider_name not in cls.PROVIDERS:
            raise ValueError(f"Unsupported LLM provider: {provider_name}. Supported: {list(cls.PROVIDERS.keys())}")
        
        # Get configuration from environment
        config = cls._get_config_from_env(provider_name)
        
        # Create provider
        provider_class = cls.PROVIDERS[provider_name]
        return provider_class(config)
    
    @classmethod
    def _get_config_from_env(cls, provider_name: str) -> LLMConfig:
        """Get LLM configuration from environment variables"""
        if provider_name == "openai":
            api_key = os.getenv("OPENAI_API_KEY")
            if not api_key:
                raise ValueError("OPENAI_API_KEY environment variable is required for OpenAI provider")
            
            return LLMConfig(
                provider="openai",
                model=os.getenv("OPENAI_MODEL", cls.DEFAULT_MODELS["openai"]),
                api_key=api_key,
                temperature=float(os.getenv("LLM_TEMPERATURE", "0.1")),
                max_tokens=int(os.getenv("LLM_MAX_TOKENS")) if os.getenv("LLM_MAX_TOKENS") else None,
                base_url=os.getenv("OPENAI_BASE_URL")
            )
        
        elif provider_name == "gemini":
            api_key = os.getenv("GEMINI_API_KEY") or os.getenv("GOOGLE_API_KEY")
            if not api_key:
                raise ValueError("GEMINI_API_KEY or GOOGLE_API_KEY environment variable is required for Gemini provider")
            
            return LLMConfig(
                provider="gemini",
                model=os.getenv("GEMINI_MODEL", cls.DEFAULT_MODELS["gemini"]),
                api_key=api_key,
                temperature=float(os.getenv("LLM_TEMPERATURE", "0.1")),
                max_tokens=int(os.getenv("LLM_MAX_TOKENS")) if os.getenv("LLM_MAX_TOKENS") else None
            )
        
        else:
            raise ValueError(f"Unknown provider: {provider_name}")
    
    @classmethod
    def get_available_providers(cls) -> Dict[str, Dict[str, Any]]:
        """Get information about available providers"""
        providers_info = {}
        
        for provider_name in cls.PROVIDERS.keys():
            try:
                config = cls._get_config_from_env(provider_name)
                provider_class = cls.PROVIDERS[provider_name]
                provider = provider_class(config)
                
                providers_info[provider_name] = {
                    "available": provider.is_available,
                    "model": config.model,
                    "configured": bool(config.api_key)
                }
            except Exception as e:
                providers_info[provider_name] = {
                    "available": False,
                    "model": cls.DEFAULT_MODELS.get(provider_name, "unknown"),
                    "configured": False,
                    "error": str(e)
                }
        
        return providers_info

# Convenience function for easy import
def create_llm_provider() -> LLMProvider:
    """Create and return an LLM provider based on environment configuration"""
    return LLMFactory.create_from_env()

def get_provider_info() -> Dict[str, Any]:
    """Get information about all available providers"""
    return LLMFactory.get_available_providers()

if __name__ == "__main__":
    """Test the LLM providers"""
    print("🧠 LLM Provider Test")
    print("=" * 50)
    
    # Show available providers
    providers = get_provider_info()
    for name, info in providers.items():
        status = "✅ Available" if info["available"] else "❌ Not Available"
        print(f"{name.upper()}: {status} - Model: {info['model']}")
        if not info["configured"]:
            print(f"  ⚠️ Missing API key configuration")
        if "error" in info:
            print(f"  ❌ Error: {info['error']}")
    
    print("\n" + "=" * 50)
    
    # Try to create a provider
    try:
        provider = create_llm_provider()
        print(f"✅ Successfully created {provider.config.provider} provider")
        print(f"Model: {provider.config.model}")
        print(f"Temperature: {provider.config.temperature}")
        
        # Test LangChain integration
        llm = provider.get_langchain_llm()
        print(f"✅ LangChain LLM instance created: {type(llm).__name__}")
        
    except Exception as e:
        print(f"❌ Failed to create LLM provider: {e}")
        print("\n💡 Set the required environment variables:")
        print("   - For OpenAI: OPENAI_API_KEY")
        print("   - For Gemini: GEMINI_API_KEY or GOOGLE_API_KEY")
        print("   - Optional: LLM_PROVIDER (openai/gemini), LLM_TEMPERATURE, etc.")
