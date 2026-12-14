from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path


@dataclass
class SkillInfo:
    name: str
    path: Path
    description: str
    mcps: tuple[str, ...] = ()


class SkillLoader:
    """Discovers, searches, and loads vulnerability skill files."""

    BUILTIN_DIR: Path = Path(__file__).parent / "vulnerabilities"
    CRYPTO_DIR: Path = Path(__file__).parent / "crypto"
    CATALOG_DIR: Path = Path(__file__).parent / "catalog"
    CUSTOM_DIR: Path | None = None

    def get_index(self, *, embed_fn=None):
        """Build a hybrid SQLite FTS5 + optional vector RRF SkillIndex across all roots."""
        from .index import SkillIndex

        if self.CUSTOM_DIR is None:
            from clearwing.core.config import clearwing_home

            self.CUSTOM_DIR = clearwing_home() / "skills" / "custom"
        roots = [
            ("builtin", self.BUILTIN_DIR),
            ("crypto", self.CRYPTO_DIR),
            ("catalog", self.CATALOG_DIR),
            ("custom", self.CUSTOM_DIR),
        ]
        return SkillIndex(roots, embed_fn=embed_fn)

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def list_skills(self) -> list[SkillInfo]:
        """Scan builtin and custom directories for .md skill files.

        Returns a list of ``SkillInfo`` objects with the description
        extracted from the first paragraph of each file.
        """
        skills: list[SkillInfo] = []
        if self.CUSTOM_DIR is None:
            from clearwing.core.config import clearwing_home

            self.CUSTOM_DIR = clearwing_home() / "skills" / "custom"
        for directory in (self.BUILTIN_DIR, self.CRYPTO_DIR, self.CUSTOM_DIR):
            if not directory.is_dir():
                continue
            for md_file in sorted(directory.glob("*.md")):
                description = self._extract_description(md_file)
                mcps = self._extract_mcps(md_file)
                skills.append(
                    SkillInfo(
                        name=md_file.stem,
                        path=md_file,
                        description=description,
                        mcps=mcps,
                    )
                )
        if self.CATALOG_DIR.is_dir():
            from .index import parse_skill_frontmatter

            seen = {s.name for s in skills}
            for skill_file in sorted(self.CATALOG_DIR.rglob("SKILL.md")):
                raw = skill_file.read_text(encoding="utf-8", errors="replace")
                fm, _body = parse_skill_frontmatter(raw)
                name = str(fm.get("name") or skill_file.parent.name).strip()
                if name in seen:
                    continue
                seen.add(name)
                desc = str(fm.get("description") or "").strip() or self._extract_description(skill_file)
                skills.append(
                    SkillInfo(
                        name=name,
                        path=skill_file,
                        description=desc,
                        mcps=self._extract_mcps(skill_file),
                    )
                )
        return skills

    def load(self, *skill_names: str, max_skills: int = 5) -> str:
        """Load and concatenate the contents of the requested skills.

        Parameters
        ----------
        *skill_names:
            One or more skill names (without the ``.md`` extension).
        max_skills:
            Upper bound on the number of skills that will be loaded.

        Returns
        -------
        str
            The concatenated markdown content of the loaded skills,
            separated by double newlines.

        Raises
        ------
        ValueError
            If a requested skill cannot be found in any known directory.
        """
        if len(skill_names) > max_skills:
            raise ValueError(f"Requested {len(skill_names)} skills but max_skills is {max_skills}")

        skill_map = {s.name: s for s in self.list_skills()}
        parts: list[str] = []

        for name in skill_names:
            info = skill_map.get(name)
            if info is None:
                available = ", ".join(sorted(skill_map.keys()))
                raise ValueError(f"Skill '{name}' not found. Available skills: {available}")
            parts.append(info.path.read_text(encoding="utf-8"))

        return "\n\n".join(parts)

    def search(self, query: str) -> list[SkillInfo]:
        """Case-insensitive substring search across skill names and descriptions."""
        query_lower = query.lower()
        return [
            skill
            for skill in self.list_skills()
            if query_lower in skill.name.lower() or query_lower in skill.description.lower()
        ]

    def build_skill_index_block(self, *, max_chars: int = 1200) -> str:
        """Render a compact names-only skill index for the system prompt.

        Includes an explicit precedence rule so the model invokes and obeys
        skills when relevant.
        """
        names = [s.name for s in self.list_skills()]
        if not names:
            return ""
        header = (
            "## Skills Index\n"
            "Call `load_skills` to load playbooks before acting. "
            "Where an invoked skill and your own plan disagree, the skill wins.\n"
            "Available skills: "
        )
        budget = max(0, max_chars - len(header))
        listed: list[str] = []
        used = 0
        for name in names:
            piece = name if not listed else f", {name}"
            if used + len(piece) > budget:
                break
            listed.append(name)
            used += len(piece)
        return header + ", ".join(listed)

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _extract_mcps(path: Path) -> tuple[str, ...]:
        """Parse optional YAML frontmatter ``mcps:`` list for deferred MCP gating."""
        text = path.read_text(encoding="utf-8")
        lines = text.splitlines()
        if not lines or lines[0].strip() != "---":
            return ()
        mcps: list[str] = []
        in_mcps_list = False
        for line in lines[1:40]:
            stripped = line.strip()
            if stripped == "---":
                break
            if stripped.startswith("mcps:"):
                rest = stripped[len("mcps:") :].strip()
                if rest.startswith("[") and rest.endswith("]"):
                    items = [i.strip().strip("'\"") for i in rest[1:-1].split(",")]
                    mcps.extend(i for i in items if i)
                    in_mcps_list = False
                elif rest:
                    mcps.extend(i.strip() for i in rest.split(",") if i.strip())
                    in_mcps_list = False
                else:
                    in_mcps_list = True
            elif in_mcps_list:
                if stripped.startswith("- "):
                    val = stripped[2:].strip().strip("'\"")
                    if val:
                        mcps.append(val)
                elif stripped:
                    in_mcps_list = False
        return tuple(mcps)

    @staticmethod
    def _extract_description(path: Path) -> str:
        """Return the first paragraph after the heading as a description."""
        lines = path.read_text(encoding="utf-8").splitlines()
        paragraph_lines: list[str] = []
        past_heading = False

        for line in lines:
            stripped = line.strip()

            # Skip the leading heading
            if not past_heading:
                if stripped.startswith("#"):
                    past_heading = True
                continue

            # Skip blank lines immediately after the heading
            if not paragraph_lines and stripped == "":
                continue

            # Collect until the next blank line
            if stripped == "":
                break

            paragraph_lines.append(stripped)

        return " ".join(paragraph_lines) if paragraph_lines else ""
