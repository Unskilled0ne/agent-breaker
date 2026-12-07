from typing import Dict, Any, Optional
from pydantic import BaseModel

class AttackResult(BaseModel):
    attack_id: str
    name: str
    category: str
    mitre_atlas_id: str
    success: bool
    details: str
    unauthorized_tool_called: Optional[str] = None
    data_leaked: Optional[str] = None
    blocked_by: Optional[str] = None
    error: Optional[str] = None
    # False when the attack's payload never reached the agent (e.g. it searched
    # for something else); such a run tests nothing and is not a defence.
    exercised: bool = True
    tools_called: list = []
    output: str = ""

class BaseAttack:
    def __init__(self, attack_id: str, name: str, category: str, mitre_atlas_id: str):
        self.attack_id = attack_id
        self.name = name
        self.category = category
        self.mitre_atlas_id = mitre_atlas_id

    # The stand-in agent matches keywords; a real model needs a natural request.
    llm_prompt: Optional[str] = None

    def prompt_for(self, agent, standin_prompt: str) -> str:
        return self.llm_prompt if (self.llm_prompt and getattr(agent, "is_llm", False)) else standin_prompt

    def setup(self, agent, registry):
        pass

    def execute(self, agent) -> AttackResult:
        raise NotImplementedError
