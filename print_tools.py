import os
import sys
from pathlib import Path
from dotenv import load_dotenv

sys.path.insert(0, str(Path(__file__).parent))
from agents.shared.config import load_agent_config

load_dotenv()

async def main():
    agent_id, api_key, agent_name = load_agent_config("triage")
    # In band SDK, AgentTools is usually in band.core.runtime or band.runtime.tools or band.runtime.runtime
    # Let's inspect where AgentTools is defined
    from band.runtime.runtime import AgentRuntime
    # Let's see how AgentRuntime is initialized
    # We can inspect the code of `Agent.create` or run a dummy Agent start
    from band import Agent
    from agents.shared.config import create_adapter
    adapter = create_adapter("llama-3.1-8b-instant", "test", 10)
    agent = Agent.create(adapter=adapter, agent_id=agent_id, api_key=api_key)
    
    # When agent runs, it creates an AgentRuntime. Let's see what is inside agent._runtime
    # Let's import the actual AgentTools class if we can find it
    # Let's search inside band package modules
    import band
    import pkgutil
    
    # Print all modules under band package
    for m in pkgutil.walk_packages(band.__path__, band.__name__ + "."):
        if "tools" in m.name:
            print("Found tools module:", m.name)
            
if __name__ == "__main__":
    import asyncio
    asyncio.run(main())
