"""Agent Skills support for the custom client (progressive disclosure).

A skill is a folder with a ``SKILL.md`` file: YAML front matter (``name``,
``description``) followed by Markdown instructions, optionally with extra
files such as ``references/*.md``. This is the same layout used by Claude
Code and fast-agent, so the skills in ``skills/`` work there too.

Only each skill's name and description go into the system prompt. The model
calls ``load_skill`` to read the full instructions when a task matches, and
``read_skill_file`` for a skill's extra files, which keeps the prompt
small and the instructions focused.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import yaml
from langchain_core.tools import StructuredTool


@dataclass
class Skill:
    """One discovered skill."""

    name: str
    description: str
    path: Path

    @property
    def body(self) -> str:
        """The instructions after the front matter."""
        text = self.path.read_text()
        return text.split("---", 2)[2].strip() if text.startswith("---") else text


class SkillRegistry:
    """Discovers skills under a directory and exposes them as tools.

    Args:
        root: Directory containing one sub-folder per skill.
    """

    def __init__(self, root: Path):
        self.root = root.resolve()
        self.skills: dict[str, Skill] = {}
        for md in sorted(self.root.glob("*/SKILL.md")):
            text = md.read_text()
            if not text.startswith("---"):
                continue
            meta = yaml.safe_load(text.split("---", 2)[1]) or {}
            name = meta.get("name") or md.parent.name
            self.skills[name] = Skill(name, " ".join(str(meta.get("description", "")).split()), md)

    def catalog(self) -> str:
        """Skill list for the system prompt."""
        return "\n".join(f"- {s.name}: {s.description}" for s in self.skills.values()) or "(none)"

    def load_skill(self, name: str) -> str:
        """Return a skill's full instructions and its extra files."""
        skill = self.skills.get(name)
        if not skill:
            return f"No skill named '{name}'. Available: {', '.join(self.skills)}"
        extras = [
            str(p.relative_to(skill.path.parent))
            for p in sorted(skill.path.parent.rglob("*"))
            if p.is_file() and p.name != "SKILL.md"
        ]
        files = f"\n\n[Extra files, read with read_skill_file: {', '.join(extras)}]" if extras else ""
        return f"# Skill: {name}\n\n{skill.body}{files}"

    def read_skill_file(self, name: str, path: str) -> str:
        """Return one extra file from inside a skill's folder."""
        skill = self.skills.get(name)
        if not skill:
            return f"No skill named '{name}'."
        base = skill.path.parent.resolve()
        target = (base / path).resolve()
        if not target.is_relative_to(base) or not target.is_file():
            return f"'{path}' is not a file in skill '{name}'."
        return target.read_text()[:20000]

    def tools(self) -> list[StructuredTool]:
        """LangChain tools that give the model access to the skills."""
        return [
            StructuredTool.from_function(
                func=self.load_skill,
                name="load_skill",
                description="Load the full instructions of a skill by name. Do this before starting a task "
                            "that matches a skill's description.",
            ),
            StructuredTool.from_function(
                func=self.read_skill_file,
                name="read_skill_file",
                description="Read an extra file (such as references/report-template.md) from inside a skill.",
            ),
        ]
