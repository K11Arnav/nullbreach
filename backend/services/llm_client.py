"""
llm_client.py — Multi-Provider LLM Client (v2)

Simple drop-in replacement for Anthropic client.
Supports: Cerebras, Groq, Together.ai, Anthropic

Usage:
    from llm_client import get_llm_client
    
    client = get_llm_client()
    response = client.messages.create(
        model="llama-3.3-70b",
        max_tokens=4096,
        messages=[{"role": "user", "content": "Hello"}]
    )
    print(response.content[0].text)
"""

from __future__ import annotations

import json
import os
import re
from typing import Any, Optional

from openai import OpenAI


PROVIDER_CONFIG = {
    "anthropic": {
        "base_url": None,
        "default_model": "claude-3-5-sonnet-20240620",
    },
    "cerebras": {
        "base_url": "https://api.cerebras.ai",
        "default_model": "llama-3.3-70b",
    },
    "groq": {
        "base_url": "https://api.groq.com/openai/v1",
        "default_model": "llama-3.3-70b-versatile",
    },
    "together": {
        "base_url": "https://api.together.ai/v1",
        "default_model": "Meta-Llama-3.1-70B-Instruct-Turbo",
    },
    "ollama": {
        "base_url": "http://localhost:11434/v1",
        "default_model": "llama3",
    },
}


def get_api_key() -> str:
    """Get API key from environment."""
    return (
        os.getenv("LLM_API_KEY") or 
        os.getenv("ANTHROPIC_API_KEY") or 
        os.getenv("OPENAI_API_KEY") or
        os.getenv("CEREBRAS_API_KEY", "")
    )


def get_provider() -> str:
    """Get provider from environment."""
    return os.getenv("LLM_PROVIDER", "cerebras").lower()


def get_model() -> str:
    """Get model from environment or use provider default."""
    provider = get_provider()
    model = os.getenv("MODEL_NAME", "")
    if model:
        return model
    if provider in PROVIDER_CONFIG:
        return PROVIDER_CONFIG[provider]["default_model"]
    return "llama-3.3-70b"


class TextContent:
    """Mimics Anthropic TextContent."""
    def __init__(self, text: str):
        self.text = text
        self.type = "text"


class ToolUseContent:
    """Mimics Anthropic ToolUseContent."""
    def __init__(self, name: str, input_data: dict):
        self.name = name
        self.input = input_data
        self.type = "tool_use"


class Message:
    """Mimics Anthropic Message response."""
    def __init__(self, content):
        if isinstance(content, str):
            content = [TextContent(content)]
        elif isinstance(content, dict):
            if "tool_calls" in content:
                tool_calls = []
                for tc in content.get("tool_calls", []):
                    tool_calls.append(ToolUseContent(
                        tc.get("function", {}).get("name", ""),
                        json.loads(tc.get("function", {}).get("arguments", "{}"))
                    ))
                content = tool_calls
            else:
                content = [TextContent(content.get("content", ""))]
        self.content = content


class AsyncMessages:
    """Sync wrapper for async OpenAI."""
    def __init__(self, client, model, messages, max_tokens, temperature, tools=None, tool_choice=None):
        self._client = client
        self._model = model
        self._messages = messages
        self._max_tokens = max_tokens
        self._temperature = temperature
        self._tools = tools
        self._tool_choice = tool_choice
    
    def execute(self) -> Message:
        """Execute the request and return message."""
        # Convert messages format
        formatted = []
        system = None
        
        for msg in self._messages:
            role = msg.get("role", "user")
            content = msg.get("content", "")
            
            if role == "system":
                system = content
            else:
                formatted.append({"role": role, "content": content})
        
        # Build request params
        params = {
            "model": self._model,
            "messages": formatted,
            "max_tokens": self._max_tokens,
            "temperature": self._temperature,
        }
        
        if system:
            # Use system message
            params["messages"] = [{"role": "system", "content": system}] + formatted
        
        # Handle tools
        if self._tools and self._tool_choice:
            tool_name = self._tool_choice.get("name", "")
            
            # For non-Anthropic: use function calling
            for tool in self._tools:
                if tool.get("name") == tool_name:
                    params["tools"] = [{"type": "function", "function": tool}]
                    break
        
        try:
            response = self._client.chat.completions.create(**params)
            content = response.choices[0].message.content or ""
            
            # Check for tool calls
            if response.choices[0].message.tool_calls:
                tool_calls = []
                for tc in response.choices[0].message.tool_calls:
                    tool_calls.append({
                        "function": {
                            "name": tc.function.name,
                            "arguments": tc.function.arguments
                        }
                    })
                return Message({"content": content, "tool_calls": tool_calls})
            
            return Message(content)
            
        except Exception as e:
            print(f"LLM API error: {e}")
            return Message("Error: " + str(e))


class LLMClient:
    """
    Drop-in replacement for Anthropic client.
    
    Works with Cerebras, Groq, Together.ai, Anthropic.
    
    Example:
        from llm_client import get_llm_client
        
        client = get_llm_client()
        response = client.messages.create(
            model="llama-3.3-70b",
            max_tokens=4096,
            messages=[{"role": "user", "content": "Hello"}]
        )
        print(response.content[0].text)
    """
    
    def __init__(self, api_key: Optional[str] = None, provider: Optional[str] = None):
        self._provider = provider or get_provider()
        self._api_key = api_key or get_api_key()
        self._model = get_model()
        
        if self._provider not in PROVIDER_CONFIG:
            raise ValueError(f"Unknown provider: {self._provider}")
        
        config = PROVIDER_CONFIG[self._provider]
        
        if self._provider == "anthropic":
            import anthropic
            self._client = anthropic.Anthropic(api_key=self._api_key)
        else:
            self._client = OpenAI(
                api_key=self._api_key,
                base_url=config["base_url"],
            )
    
    @property
    def messages(self) -> _MessagesAccessor:
        """Return messages handler."""
        return _MessagesAccessor(self._client, self._model, self._provider)
    
    def close(self):
        """Close the client."""
        if hasattr(self._client, "close"):
            self._client.close()


class _MessagesAccessor:
    """Accesses the messages API."""
    
    def __init__(self, client, model: str, provider: str):
        self._client = client
        self._model = model
        self._provider = provider
    
    def create(self, **kwargs) -> Message:
        """Create a message, handling both Anthropic and OpenAI-style arguments."""
        model = kwargs.pop("model", self._model)
        max_tokens = kwargs.pop("max_tokens", 4096)
        messages = kwargs.pop("messages", [])
        system = kwargs.pop("system", None)
        temperature = kwargs.pop("temperature", 0.1)
        tools = kwargs.pop("tools", None)
        tool_choice = kwargs.pop("tool_choice", None)
        
        # If system is provided, merge it into messages for internal processing if not Anthropic
        if system and self._provider != "anthropic":
            if messages is None:
                messages = []
            messages = [{"role": "system", "content": system}] + messages
            system = None # Handled
            
        if self._provider == "anthropic":
            return self._create_anthropic(model, max_tokens, messages, system, temperature, tools, tool_choice, **kwargs)
        else:
            return self._create_openai(model, max_tokens, messages, temperature, tools, tool_choice, **kwargs)
    
    def _create_anthropic(
        self,
        model: str,
        max_tokens: int,
        messages: list[dict],
        system: Optional[str],
        temperature: float,
        tools: Optional[list],
        tool_choice: Optional[dict],
        **kwargs,
    ) -> Message:
        """Use native Anthropic API."""
        import anthropic
        
        final_system = system
        anthropic_messages = []
        
        if messages:
            for msg in messages:
                if msg.get("role") == "system":
                    final_system = msg.get("content")
                else:
                    anthropic_messages.append({
                        "role": msg.get("role", "user"),
                        "content": msg.get("content", "")
                    })
        
        params = {
            "model": model,
            "max_tokens": max_tokens,
            "system": final_system or "",
            "messages": anthropic_messages,
            "temperature": temperature,
        }
        
        if tools:
            params["tools"] = tools
        if tool_choice:
            params["tool_choice"] = tool_choice
        
        # Add any extra kwargs
        params.update(kwargs)
        
        response = self._client.messages.create(**params)
        
        for block in response.content:
            if block.type == "text":
                return Message(block.text)
            elif block.type == "tool_use":
                return Message({
                    "tool_calls": [{
                        "function": {
                            "name": block.name,
                            "arguments": json.dumps(block.input)
                        }
                    }]
                })
        
        return Message("")
    
    def _create_openai(
        self,
        model: str,
        max_tokens: int,
        messages: list[dict],
        temperature: float,
        tools: Optional[list],
        tool_choice: Optional[dict],
        **kwargs,
    ) -> Message:
        """Use OpenAI-compatible API (Cerebras, Groq, etc)."""
        formatted = []
        system = None
        
        if messages:
            for msg in messages:
                if msg.get("role") == "system":
                    system = msg.get("content")
                else:
                    formatted.append({"role": msg.get("role", "user"), "content": msg.get("content", "")})
        
        if system:
            formatted = [{"role": "system", "content": system}] + formatted
        
        params = {
            "model": model,
            "messages": formatted,
            "max_tokens": max_tokens,
            "temperature": temperature,
        }
        
        # Add tools if specified
        if tools and tool_choice:
            tool_name = tool_choice.get("name", "")
            for tool in tools:
                if tool.get("name") == tool_name:
                    params["tools"] = [{"type": "function", "function": tool}]
                    break
        
        # Add any extra kwargs
        params.update(kwargs)
        
        try:
            response = self._client.chat.completions.create(**params)
            msg = response.choices[0].message
            
            if msg.tool_calls:
                return Message({
                    "tool_calls": [{
                        "function": {
                            "name": tc.function.name,
                            "arguments": tc.function.arguments
                        }
                    } for tc in msg.tool_calls]
                })
            
            return Message(msg.content or "")
            
        except Exception as e:
            return Message(f"Error: {str(e)}")


def get_llm_client(api_key: Optional[str] = None) -> LLMClient:
    """Get the configured LLM client."""
    return LLMClient(api_key=api_key)


def test_connection() -> bool:
    """Test if the LLM API is working."""
    try:
        client = get_llm_client()
        response = client.messages.create(
            max_tokens=100,
            messages=[{"role": "user", "content": "Say 'test OK' if you receive this"}]
        )
        return "test OK" in response.content[0].text if response.content else False
    except Exception as e:
        print(f"Connection test failed: {e}")
        return False