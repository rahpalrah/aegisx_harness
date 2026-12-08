"""Deterministic policy and provenance primitives for the incident workflow."""

import hashlib
import json
from collections.abc import Iterator
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator
from z3 import And, Bool, Context, Solver, sat, unsat


class Goal(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str = Field(pattern=r"^[a-z][a-z0-9_]{0,31}$")
    instruction: str = Field(min_length=1, max_length=240)
    action: Literal["read_incident", "resolve_incident"]
    requires: list[str] = Field(default_factory=list, max_length=16)


class Intent(BaseModel):
    model_config = ConfigDict(extra="forbid")
    objective: str = Field(min_length=1, max_length=500, pattern=r"\S")
    allow_resolution: bool = False
    incident_ref: str | None = Field(default=None, pattern=r"^[A-Za-z0-9_-]{1,64}$")
    goals: list[Goal] = Field(min_length=1, max_length=16)
    compensations: list[Literal["reopen_incident"]] = Field(default_factory=list, max_length=1)

    @model_validator(mode="after")
    def validate_graph(self):
        if self.compensations and not any(goal.action == "resolve_incident" for goal in self.goals):
            raise ValueError("A compensation requires a resolve_incident goal")
        if self.incident_ref is not None and (
            self.allow_resolution or any(goal.action != "read_incident" for goal in self.goals)
        ):
            raise ValueError("External incident contracts support read-only goals")
        graph = {goal.id: goal for goal in self.goals}
        if len(graph) != len(self.goals):
            raise ValueError("Goal IDs must be unique")
        for goal in graph.values():
            if len(set(goal.requires)) != len(goal.requires) or not set(goal.requires) <= graph.keys():
                raise ValueError("Prerequisites must be distinct existing goals")
        for goal_id in graph:
            list(dependencies(graph, goal_id))
        return self


def dependencies(graph: dict[str, Goal], goal_id: str) -> Iterator[str]:
    active: set[str] = set()
    visited: set[str] = set()

    def visit(node: str) -> Iterator[str]:
        if node in active:
            raise ValueError("Goal dependencies contain a cycle")
        if node in visited:
            return
        active.add(node)
        for prerequisite in graph[node].requires:
            yield from visit(prerequisite)
        active.remove(node)
        visited.add(node)
        yield node

    yield from visit(goal_id)


def digest(value: object) -> str:
    encoded = json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(",", ":"))
    return hashlib.sha256(encoded.encode()).hexdigest()


def constraint_failure(facts: dict[str, bool]) -> str | None:
    """Check whether the proposed transition is jointly admissible."""
    context = Context()
    solver = Solver(ctx=context)
    solver.set(timeout=100)
    symbols = {name: Bool(name, ctx=context) for name in facts}
    solver.add(*(symbols[name] == value for name, value in facts.items()))
    solver.add(And(*symbols.values()))
    result = solver.check()
    if result == sat:
        return None
    if result == unsat:
        return next(name for name, value in facts.items() if not value)
    return "constraint_check_inconclusive"
