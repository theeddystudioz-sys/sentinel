"""Skill discovery, parameter validation and scope-guarded execution."""

from __future__ import annotations

import importlib
import inspect
import pkgutil
from typing import Any

from ..models import SkillResult
from ..scope import ScopeError
from .base import Skill, SkillSpec
from .context import SkillContext


class SkillError(ValueError):
    """Raised for invalid skill names or arguments."""


class SkillRegistry:
    def __init__(self, ctx: SkillContext, enabled: list[str] | None = None) -> None:
        self.ctx = ctx
        self._skills: dict[str, Skill] = {}
        self.enabled = set(enabled if enabled is not None else ctx.config.skills.enabled)
        self.discover()

    def discover(self) -> None:
        """Auto-import every skill_*.py module in this package and register Skill subclasses."""
        package = __name__.rsplit(".", 1)[0]
        for module_info in pkgutil.iter_modules([__import__("pathlib").Path(__file__).parent.__str__()]):
            if not module_info.name.startswith("skill_"):
                continue
            module = importlib.import_module(f"{package}.{module_info.name}")
            for _, obj in inspect.getmembers(module, inspect.isclass):
                if issubclass(obj, Skill) and obj is not Skill and not inspect.isabstract(obj):
                    instance = obj()
                    self.register(instance)

    def register(self, skill: Skill) -> None:
        if not isinstance(skill, Skill) or not getattr(skill, "spec", None):
            raise SkillError("Skill must define a SkillSpec")
        self._skills[skill.spec.name] = skill

    def names(self) -> list[str]:
        return sorted(self._skills)

    def enabled_names(self) -> list[str]:
        return sorted(name for name in self._skills if name in self.enabled)

    def specs(self) -> list[dict[str, Any]]:
        return [
            self._skills[name].spec.to_dict()
            for name in self.enabled_names()
        ]

    def get(self, name: str) -> Skill:
        try:
            return self._skills[name]
        except KeyError:
            raise SkillError(f"Unknown skill: {name!r}. Available: {', '.join(self.names())}") from None

    def validate_args(self, spec: SkillSpec, args: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(args, dict):
            raise SkillError("Skill args must be a JSON object")
        cleaned: dict[str, Any] = {}
        for key, value in args.items():
            schema = spec.parameters.get(key)
            if schema is None:
                raise SkillError(f"Unsupported parameter {key!r} for skill {spec.name!r}")
            expected = schema.get("type")
            if expected == "string" and not isinstance(value, str):
                raise SkillError(f"Parameter {key!r} must be a string")
            elif expected == "integer" and (not isinstance(value, int) or isinstance(value, bool)):
                raise SkillError(f"Parameter {key!r} must be an integer")
            elif expected == "boolean" and not isinstance(value, bool):
                raise SkillError(f"Parameter {key!r} must be a boolean")
            elif expected == "array" and not isinstance(value, list):
                raise SkillError(f"Parameter {key!r} must be an array")
            if "enum" in schema and value not in schema["enum"]:
                raise SkillError(f"Parameter {key!r} must be one of {schema['enum']}")
            if expected == "string" and key in ("host", "target"):
                # Deny-by-default hostname/IP check before the skill even resolves anything.
                self.ctx.scope.check_hostname(value)
            cleaned[key] = value
        return cleaned

    def execute(self, name: str, args: dict[str, Any] | None = None) -> SkillResult:
        args = args or {}
        validated: dict[str, Any] = {}
        try:
            skill = self.get(name)
            spec = skill.spec
            if name not in self.enabled:
                result = SkillResult(skill=name, status="skipped", message=f"Skill {name!r} is disabled")
            elif name != "report_writer" and self.ctx.cancel_requested():
                self.ctx.audit.record("skill_skipped", skill=name, reason="assessment cancelled")
                result = SkillResult(skill=name, status="skipped", message="Assessment cancelled")
            elif spec.network_access and self.ctx.config.proxy.enabled and not self.ctx.config.proxy.active:
                message = "Proxy is enabled but host/port is missing; refusing a direct connection"
                self.ctx.audit.record("scope_denied", skill=name, reason=message)
                result = SkillResult(skill=name, status="error", message=message)
            elif spec.requires_authorization:
                try:
                    self.ctx.scope.require_authorization()
                except ScopeError as exc:
                    result = SkillResult(skill=name, status="error", message=str(exc))
                else:
                    result = None
            else:
                result = None
            if result is None and spec.external_access and not self.ctx.config.skills.allow_external_lookups:
                result = SkillResult(
                    skill=name,
                    status="skipped",
                    message="External advisory lookups are disabled. Set skills.allow_external_lookups=true to enable "
                            "(sends product/version strings to api.osv.dev).",
                )
            if result is None:
                try:
                    validated = self.validate_args(spec, args)
                except ScopeError as exc:
                    self.ctx.audit.record("skill_rejected", skill=name, args=args, reason=str(exc))
                    self.ctx.audit.record("scope_denied", skill=name, args=args, reason=str(exc))
                    result = SkillResult(skill=name, status="error", message=str(exc))
                except SkillError as exc:
                    self.ctx.audit.record("skill_rejected", skill=name, args=args, reason=str(exc))
                    result = SkillResult(skill=name, status="error", message=str(exc))
            if result is None:
                self.ctx.audit.record("skill_start", skill=name, args=validated)
                try:
                    result = skill.run(self.ctx, validated)
                except ScopeError as exc:
                    self.ctx.audit.record("scope_denied", skill=name, args=validated, reason=str(exc))
                    result = SkillResult(skill=name, status="error", message=f"Scope violation: {exc}")
                except Exception as exc:  # noqa: BLE001 - keep the assessment running
                    self.ctx.errors.append(f"{name}: {type(exc).__name__}: {exc}")
                    self.ctx.audit.record("skill_error", skill=name, error=f"{type(exc).__name__}: {exc}")
                    result = SkillResult(skill=name, status="error", message=f"{type(exc).__name__}: {exc}")
        except SkillError as exc:
            self.ctx.audit.record("skill_rejected", skill=name, args=args, reason=str(exc))
            result = SkillResult(skill=name, status="error", message=str(exc))
        self.ctx.record_run(result, validated)
        self.ctx.audit.record("skill_end", skill=name, status=result.status, findings=len(result.findings))
        return result
