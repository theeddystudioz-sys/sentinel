"""Base classes and metadata for pluggable Sentinel skills."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from .context import SkillContext
    from ..models import SkillResult


@dataclass(frozen=True)
class SkillSpec:
    name: str
    title: str
    description: str
    category: str
    parameters: dict[str, dict[str, Any]] = field(default_factory=dict)
    requires_authorization: bool = True
    network_access: bool = True
    external_access: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "title": self.title,
            "description": self.description,
            "category": self.category,
            "parameters": self.parameters,
            "external_access": self.external_access,
        }


class Skill(ABC):
    """A single, auditable capability that Sentinel's agent may invoke."""

    spec: SkillSpec

    @abstractmethod
    def run(self, ctx: SkillContext, args: dict[str, Any]) -> SkillResult:
        """Execute the skill using only the provided context and validated args."""

    def __repr__(self) -> str:
        return f"<Skill {self.spec.name}>"
