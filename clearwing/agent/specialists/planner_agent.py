from __future__ import annotations

import json
from dataclasses import dataclass, field

from clearwing.agent.graph import _create_llm


class PlanRevisionConflict(RuntimeError):
    """Raised when an OPPLAN mutation supplies a stale expected_revision."""


@dataclass
class Subtask:
    id: int
    description: str
    agent: str
    status: str = "pending"
    result: str | None = None
    blocked_by: list[int] = field(default_factory=list)
    any_of: list[list[int]] = field(default_factory=list)
    required_fact_ids: list[str] = field(default_factory=list)


@dataclass
class Plan:
    goal: str
    subtasks: list[Subtask] = field(default_factory=list)
    current_index: int = 0
    plan_revision: int = 1
    facts: dict[str, str] = field(default_factory=dict)

    def assert_revision(self, expected_revision: int) -> None:
        if expected_revision != self.plan_revision:
            raise PlanRevisionConflict(
                f"Stale plan_revision {expected_revision} != current {self.plan_revision}"
            )

    def add_fact(self, fact_id: str, statement: str, *, expected_revision: int | None = None) -> int:
        if expected_revision is not None:
            self.assert_revision(expected_revision)
        self.facts[fact_id] = statement
        self.plan_revision += 1
        return self.plan_revision

    def revoke_plan_fact(
        self, fact_id: str, *, expected_revision: int | None = None
    ) -> list[int]:
        """Revoke an evidence fact and transitively block dependent subtasks."""
        if expected_revision is not None:
            self.assert_revision(expected_revision)
        self.facts.pop(fact_id, None)
        blocked_ids: set[int] = set()
        for st in self.subtasks:
            if fact_id in st.required_fact_ids and st.status in ("pending", "in_progress", "completed"):
                st.status = "blocked"
                blocked_ids.add(st.id)
        # Transitively block downstream subtasks depending on newly blocked tasks
        changed = True
        while changed:
            changed = False
            for st in self.subtasks:
                if st.id in blocked_ids or st.status in ("skipped", "cancelled"):
                    continue
                if any(dep in blocked_ids for dep in st.blocked_by):
                    st.status = "blocked"
                    blocked_ids.add(st.id)
                    changed = True
        self.plan_revision += 1
        return sorted(blocked_ids)

    def _dependencies_satisfied(self, st: Subtask) -> bool:
        completed_ids = {t.id for t in self.subtasks if t.status == "completed"}
        if any(dep not in completed_ids for dep in st.blocked_by):
            return False
        for group in st.any_of:
            if group and not any(dep in completed_ids for dep in group):
                return False
        if any(fid not in self.facts for fid in st.required_fact_ids):
            return False
        return True

    def next_actionable_tasks(self) -> list[Subtask]:
        return [
            st
            for st in self.subtasks
            if st.status == "pending" and self._dependencies_satisfied(st)
        ]

    def next_task(self) -> Subtask | None:
        actionable = self.next_actionable_tasks()
        return actionable[0] if actionable else None

    def mark_complete(
        self, task_id: int, result: str = "", *, expected_revision: int | None = None
    ) -> None:
        if expected_revision is not None:
            self.assert_revision(expected_revision)
        for st in self.subtasks:
            if st.id == task_id:
                st.status = "completed"
                st.result = result
                self.plan_revision += 1
                break

    def is_complete(self) -> bool:
        return all(st.status in ("completed", "skipped") for st in self.subtasks)

    def summary(self, *, max_rows: int = 40) -> str:
        lines = [f"Plan (rev {self.plan_revision}): {self.goal}"]
        active = [st for st in self.subtasks if st.status not in ("completed", "skipped", "cancelled")]
        closed = [st for st in self.subtasks if st.status in ("completed", "skipped", "cancelled")]
        if len(self.subtasks) > max_rows and closed:
            lines.append(f"  [... {len(closed)} completed/closed subtasks collapsed ...]")
            display = active[:max_rows]
        else:
            display = self.subtasks[:max_rows]
        for st in display:
            marker = (
                "\u2713"
                if st.status == "completed"
                else "\u25cb"
                if st.status == "pending"
                else "\u2192"
                if st.status == "in_progress"
                else "\u2717"
            )
            lines.append(f"  {marker} [{st.agent}] {st.description} ({st.status})")
        return "\n".join(lines)


PLANNER_PROMPT = """You are a penetration testing planner. Given a high-level goal and target information, decompose the task into an ordered list of subtasks.

Each subtask must specify:
- description: what to do
- agent: which specialist handles it ("recon", "exploit", or "reporter")

Rules:
- Maximum 15 subtasks
- Start with reconnaissance before exploitation
- Always end with reporting
- Order tasks logically (scan before enumerate, enumerate before exploit)
- Each subtask should be specific and actionable

Return a JSON array of objects with "description" and "agent" keys.
Example: [{"description": "Scan target for open ports", "agent": "recon"}, ...]
"""


class PlannerAgent:
    """Decomposes a high-level pentest goal into ordered subtasks."""

    def __init__(self, model_name: str = "claude-sonnet-4-6"):
        self.llm = _create_llm(model_name)

    def create_plan(self, goal: str, context: str = "") -> Plan:
        messages = [
            {"role": "system", "content": PLANNER_PROMPT},
            {"role": "user", "content": f"Goal: {goal}\n\nContext:\n{context}"},
        ]
        response = self.llm.invoke(messages)
        content = response.content if isinstance(response.content, str) else str(response.content)
        return Plan(goal=goal, subtasks=self._parse_subtasks(content))

    def refine_plan(self, plan: Plan, feedback: str) -> Plan:
        messages = [
            {"role": "system", "content": PLANNER_PROMPT},
            {
                "role": "user",
                "content": (
                    f"Original goal: {plan.goal}\n\n"
                    f"Current plan status:\n{plan.summary()}\n\n"
                    f"Feedback/new findings: {feedback}\n\n"
                    "Revise the remaining subtasks and return the full updated list as JSON."
                ),
            },
        ]
        response = self.llm.invoke(messages)
        content = response.content if isinstance(response.content, str) else str(response.content)
        new_subtasks = self._parse_subtasks(content)
        completed = [st for st in plan.subtasks if st.status == "completed"]
        start_id = max((st.id for st in completed), default=0) + 1
        for i, st in enumerate(new_subtasks):
            st.id = start_id + i
        plan.subtasks = completed + new_subtasks
        return plan

    @staticmethod
    def _parse_subtasks(content: str) -> list[Subtask]:
        start = content.find("[")
        end = content.rfind("]") + 1
        if start == -1 or end == 0:
            return [Subtask(id=1, description=content.strip(), agent="recon")]
        try:
            raw = json.loads(content[start:end])
        except json.JSONDecodeError:
            return [Subtask(id=1, description=content.strip(), agent="recon")]
        subtasks = []
        for i, item in enumerate(raw[:15]):
            subtasks.append(
                Subtask(
                    id=i + 1,
                    description=item.get("description", str(item)),
                    agent=item.get("agent", "recon"),
                )
            )
        return subtasks
