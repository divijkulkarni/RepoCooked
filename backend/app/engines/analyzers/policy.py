"""Review reproducibility controls using local files only."""

import re
import time
from pathlib import Path
from typing import ClassVar

import yaml

from app.engines.normalizer import NormalizedFinding

from .base import AnalyzerAdapter, AnalyzerResult


def checks(path):
    text = path.read_text(encoding="utf8", errors="replace")
    if path.name.lower().startswith("dockerfile"):
        stages = set()
        for line_no, line in enumerate(text.splitlines(), 1):
            match = re.fullmatch(
                r"\s*FROM\s+(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+(\S+))?\s*",
                line,
                re.IGNORECASE,
            )
            if not match:
                continue
            image, alias = match.groups()
            if (
                image.lower() not in stages | {"scratch"}
                and "$" not in image
                and not re.search(r"@sha256:[a-f0-9]{64}$", image, re.IGNORECASE)
            ):
                yield (
                    line_no,
                    "base-image",
                    "Mutable container base image",
                    "Pin the approved base image by SHA-256 digest and schedule digest updates.",
                )
            if alias:
                stages.add(alias.lower())
        return
    # Compose a node graph without constructing objects or expanding aliases.
    root = yaml.compose(text, Loader=yaml.BaseLoader)
    seen = set()
    stack = [root]
    while stack:
        node = stack.pop()
        if node is None or id(node) in seen:
            continue
        seen.add(id(node))
        if isinstance(node, yaml.SequenceNode):
            stack.extend(node.value)
        if isinstance(node, yaml.MappingNode):
            for key, child in node.value:
                stack.append(child)
                if key.value != "uses" or not isinstance(child, yaml.ScalarNode):
                    continue
                action, _, ref = child.value.partition("@")
                if action.startswith(("./", "docker://")) or "/" not in action:
                    continue
                if not re.fullmatch("[a-fA-F0-9]{40}", ref):
                    yield (
                        child.start_mark.line + 1,
                        "action-ref",
                        "Mutable workflow reference",
                        "Verify the action publisher and pin the reviewed commit using its full SHA.",
                    )


class PolicyAdapter(AnalyzerAdapter):
    name = "build-policy"
    display_name = "Build policy"
    binary_name = ""
    target_languages: ClassVar[list[str]] = ["Dockerfile", "GitHub Actions"]

    def is_available(self):
        return True

    def get_version(self):
        return "1.0"

    def run(self, repo_path: Path, detected_languages, timeout=120):
        started = time.monotonic()
        files = [
            p
            for p in repo_path.rglob("*")
            if p.is_file()
            and (
                p.name.lower() == "dockerfile"
                or p.name.lower().startswith("dockerfile.")
                or (
                    p.parent == repo_path / ".github/workflows"
                    and p.suffix in {".yml", ".yaml"}
                )
            )
        ]
        result = AnalyzerResult(
            self.name,
            self.display_name,
            self.target_languages,
            "not_applicable",
            version=self.get_version(),
        )
        done = 0
        for path in files:
            if time.monotonic() - started >= timeout:
                break
            try:
                rows = list(checks(path))
            except (OSError, yaml.YAMLError, RecursionError, ValueError):
                continue
            done += 1
            for line, rule, title, fix in rows:
                result.findings.append(
                    NormalizedFinding(
                        rule_id="build." + rule,
                        title=title,
                        description="This external reference can change between builds. Confirm update and review controls.",
                        file_path=path.relative_to(repo_path).as_posix(),
                        start_line=line,
                        end_line=line,
                        severity="low",
                        confidence="high",
                        analyzer=self.name,
                        remediation=fix,
                        category="supply-chain",
                    ).finalize()
                )
        if files:
            result.status = (
                "completed" if done == len(files) else "partial" if done else "failed"
            )
        result.message = f"Reviewed {done} of {len(files)} build and workflow files for mutable references."
        result.duration_seconds = time.monotonic() - started
        return result
