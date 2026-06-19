import os
import sys
import json
from pathlib import Path
from dotenv import load_dotenv

sys.path.insert(0, str(Path(__file__).parent))
from agents.shared.config import load_agent_config, create_adapter

load_dotenv()

async def main():
    agent_id, api_key, agent_name = load_agent_config("communications")
    
    from band import Agent
    
    adapter = create_adapter("llama-3.1-8b-instant", "System prompt test", 4096)
    agent = Agent.create(
        adapter=adapter,
        agent_id=agent_id,
        api_key=api_key,
    )
    
    # Let's get the tool schemas like groq_adapter does
    # Since groq_adapter has a wrapper or on_message receives tools
    # Let's print the tools schema from agent's tools if we can find them
    # Wait, the tool schemas are returned by tools.get_openai_tool_schemas()
    # In order to get a valid `tools` object, let's look at what agent has
    # Or let's see how AgentRuntime is structured
    runtime = agent._runtime
    # Let's search inside agent's runtime attributes
    print(dir(runtime))
    
if __name__ == "__main__":
    import asyncio
    asyncio.run(main())
