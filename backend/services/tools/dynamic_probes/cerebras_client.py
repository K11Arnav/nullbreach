# backend/tools/dynamic_probes/cerebras_client.py

from backend.services.llm_client import get_llm_client
import json

import asyncio

async def call_llm(messages=None, system=None, tools=None, tool_choice=None, max_tokens=4096, **kwargs):
    """
    Wrapper for llm_client.py that bridges the format gap.
    """
    client = get_llm_client()
    
    # Handle aliases used in some call sites
    if not system and "system_prompt" in kwargs:
        system = kwargs["system_prompt"]
    
    if not messages and "user_prompt" in kwargs:
        messages = [{"role": "user", "content": kwargs["user_prompt"]}]
    
    # 1. Adapt tool_choice: User uses {"type": "function", "function": {"name": "..."}}
    # llm_client.py expects {"name": "..."}
    adapted_choice = tool_choice
    if isinstance(tool_choice, dict) and "function" in tool_choice:
        adapted_choice = {"name": tool_choice["function"]["name"]}
    elif isinstance(tool_choice, dict) and "type" in tool_choice and tool_choice["type"] == "function":
        if "function" in tool_choice:
             adapted_choice = {"name": tool_choice["function"]["name"]}
    elif isinstance(tool_choice, str):
        adapted_choice = {"name": tool_choice}

    # 2. Adapt tools: User uses OpenAI-style list [{"type": "function", "function": {...}}]
    adapted_tools = []
    for tool in (tools or []):
        if isinstance(tool, dict) and "function" in tool:
            f = tool["function"]
            new_tool = {
                "name": f.get("name"),
                "description": f.get("description"),
                "input_schema": f.get("parameters", {})
            }
            adapted_tools.append(new_tool)
        else:
            adapted_tools.append(tool)

    # Use to_thread since llm_client is sync
    return await asyncio.to_thread(
        client.messages.create,
        system=system,
        messages=messages,
        tools=adapted_tools,
        tool_choice=adapted_choice,
        max_tokens=max_tokens
    )

def extract_tool_call(response) -> dict:
    """
    Extract tool call input from a response.
    llm_client response.content is a list of ToolUseContent.
    """
    if not response or not hasattr(response, 'content'):
        return {}
    
    for block in response.content:
        # ToolUseContent from llm_client has .name and .input
        if hasattr(block, 'type') and block.type == "tool_use":
            return block.input
    return {}

def extract_raw_text(response) -> str:
    """Extract all text content from response before tool calls."""
    if not response or not hasattr(response, 'content'):
        return ""
    
    parts = []
    for block in response.content:
        if block.type == "text":
            parts.append(block.text)
        elif block.type == "tool_use":
            # Extract tool call arguments as readable JSON for transparency
            parts.append(f"\n[Tool call: {block.name}]\n{json.dumps(block.input, indent=2)}")
    return "\n".join(parts)
