import uuid
import copy
from enum import Enum
from typing import List, Dict, Any, Optional
from pydantic import BaseModel, Field

class Phase(Enum):
    CONTAINMENT = "Containment"
    ASSESSMENT = "Assessment"
    PRESERVATION = "Preservation"
    EVICTION = "Eviction"
    HARDENING = "Hardening"
    RESTORATION = "Restoration"

class IncidentState(BaseModel):
    """
    ToT 中的状态节点快照。
    """
    phase: Phase
    incident_type: str
    
    # [核心修改] 显式存储场景上下文和系统描述，供下游 API Mapper 使用
    system_description: str
    scenario_context: str = Field(default="") # 存储 Analyzer 生成的情报 JSON 字符串
    
    # 动态知识图谱
    knowledge_graph: Dict[str, Any] = Field(default_factory=dict)
    
    # 结构化动作日志：存储 Plan 对象
    action_log: List[Dict[str, Any]] = Field(default_factory=list)
    
    # Artifacts (运行时发现的具体证据，如 PID, FilePath)
    artifacts: Dict[str, Any] = Field(default_factory=dict)

    def update(self, plan_object: Dict[str, Any], simulation_result: str, new_artifacts: Dict = None, extra_fields: Dict = None) -> 'IncidentState':
        new_state = self.model_copy(deep=True)

        log_entry = {
            "phase": self.phase.value,
            "plan_object": plan_object,
            "simulation_result": simulation_result
        }
        if extra_fields:
            log_entry.update(extra_fields)
        new_state.action_log.append(log_entry)
        
        # 3. 更新 Artifacts
        if new_artifacts:
            for k, v in new_artifacts.items():
                new_state.artifacts[k] = v
        
        return new_state

    def get_history_summary(self, last_n: int = 5) -> str:
        """
        将结构化日志转换为文本摘要供 Prompt 使用
        """
        if not self.action_log:
            return "No actions taken yet."
        
        summary_lines = []
        for entry in self.action_log[-last_n:]:
            plan = entry.get("plan_object", {})
            result = entry.get("simulation_result", "Unknown")
            
            # 提取 Phase Summary
            phase_summary = plan.get("phase_summary", "Unknown Action")
            
            # 简单描述动作
            actions = plan.get("actions", [])
            action_descs = [f"[{a.get('tool_capability', 'gen')}] {a.get('description','')}" for a in actions]
            actions_str = "; ".join(action_descs)
            
            summary_lines.append(f"Phase: {entry['phase']} | Plan: {phase_summary} | Actions: {actions_str} | Result: {result[:100]}...")
            
        return "\n".join(summary_lines)

class ToTNode(BaseModel):
    """
    思维树搜索节点
    """
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    parent_id: Optional[str] = None
    state: IncidentState
    
    # Action 现在是一个复杂的 Plan 字典
    action: Dict[str, Any] 
    
    score: float = 0.0 
    reasoning: str = "" 
    depth: int = 0

    def __lt__(self, other):
        return self.score < other.score

    def __repr__(self):
        summary = self.action.get("phase_summary", "Init") if isinstance(self.action, dict) else str(self.action)
        return f"<ToTNode depth={self.depth} score={self.score} plan='{summary[:20]}...'>"