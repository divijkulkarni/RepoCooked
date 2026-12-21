"""Syntax-aware multi-language repository parser using Tree-sitter.

Extracts functions, classes/structs, imports, basic call sites, and per-file code metrics.
Does NOT attempt full interprocedural static analysis in the MVP.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

# Lazily loaded Tree-sitter Language objects keyed by logical grammar name
_TS_LANGUAGES: dict[str, Any] = {}
_TS_AVAILABLE = False

try:
    from tree_sitter import Language, Parser

    def _safe_load(key: str, factory) -> None:
        try:
            _TS_LANGUAGES[key] = Language(factory())
        except Exception as exc:
            logger.debug("Tree-sitter grammar '%s' unavailable: %s", key, exc)

    import tree_sitter_c
    import tree_sitter_cpp
    import tree_sitter_go
    import tree_sitter_java
    import tree_sitter_javascript
    import tree_sitter_php
    import tree_sitter_python
    import tree_sitter_typescript

    _safe_load("python", tree_sitter_python.language)
    _safe_load("javascript", tree_sitter_javascript.language)
    _safe_load("typescript", tree_sitter_typescript.language_typescript)
    _safe_load("tsx", tree_sitter_typescript.language_tsx)
    _safe_load("go", tree_sitter_go.language)
    _safe_load("java", tree_sitter_java.language)
    _safe_load("php", tree_sitter_php.language_php)
    _safe_load("c", tree_sitter_c.language)
    _safe_load("cpp", tree_sitter_cpp.language)
    _TS_AVAILABLE = bool(_TS_LANGUAGES)
except Exception as exc:
    logger.warning("Tree-sitter unavailable: %s", exc)


_EXT_TO_GRAMMAR: dict[str, str] = {
    ".py": "python",
    ".pyw": "python",
    ".js": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".jsx": "javascript",
    ".ts": "typescript",
    ".mts": "typescript",
    ".cts": "typescript",
    ".tsx": "tsx",
    ".go": "go",
    ".java": "java",
    ".php": "php",
    ".phtml": "php",
    ".c": "c",
    ".h": "c",
    ".cc": "cpp",
    ".cpp": "cpp",
    ".cxx": "cpp",
    ".hpp": "cpp",
    ".hxx": "cpp",
}

_FUNCTION_TYPES = {
    "function_definition",
    "function_declaration",
    "method_definition",
    "method_declaration",
    "arrow_function",
    "function_expression",
    "constructor_declaration",
}

_CLASS_TYPES = {
    "class_definition",
    "class_declaration",
    "interface_declaration",
    "struct_specifier",
    "type_spec",
}

_IMPORT_TYPES = {
    "import_statement",
    "import_from_statement",
    "import_declaration",
    "preproc_include",
    "namespace_use_declaration",
}

_CALL_TYPES = {
    "call",
    "call_expression",
    "method_invocation",
    "function_call_expression",
    "member_call_expression",
}

_BRANCH_TYPES = {
    "if_statement",
    "elif_clause",
    "for_statement",
    "for_in_statement",
    "while_statement",
    "do_statement",
    "try_statement",
    "catch_clause",
    "except_clause",
    "conditional_expression",
    "switch_case",
    "case_clause",
}


@dataclass
class SymbolInfo:
    kind: str  # function | class
    name: str
    start_line: int
    end_line: int


@dataclass
class FileIntelligence:
    file_path: str
    language: str
    parser_used: str  # tree-sitter | line-fallback
    loc: int = 0
    non_empty_loc: int = 0
    comment_lines: int = 0
    complexity_proxy: int = 1
    functions: list[SymbolInfo] = field(default_factory=list)
    classes: list[SymbolInfo] = field(default_factory=list)
    imports: list[str] = field(default_factory=list)
    calls: list[dict[str, Any]] = field(default_factory=list)

    def to_metrics_dict(self) -> dict[str, Any]:
        return {
            "file_path": self.file_path,
            "language": self.language,
            "loc": self.loc,
            "non_empty_loc": self.non_empty_loc,
            "comment_lines": self.comment_lines,
            "function_count": len(self.functions),
            "class_count": len(self.classes),
            "import_count": len(self.imports),
            "call_count": len(self.calls),
            "complexity_proxy": self.complexity_proxy,
        }


def _node_text(node, source_bytes: bytes) -> str:
    return source_bytes[node.start_byte : node.end_byte].decode("utf-8", errors="ignore")


def _extract_symbol_name(node, source_bytes: bytes) -> str:
    name_node = node.child_by_field_name("name")
    if name_node is not None:
        return _node_text(name_node, source_bytes).strip()[:80]
    declarator = node.child_by_field_name("declarator")
    if declarator is not None:
        text = _node_text(declarator, source_bytes).split("(", 1)[0].strip()
        if text:
            return text[:80]
    return "<anonymous>"


def _extract_call_name(node, source_bytes: bytes) -> str:
    func_node = node.child_by_field_name("function") or node.child_by_field_name("name")
    if func_node is not None:
        return _node_text(func_node, source_bytes).strip()[:100]
    raw = _node_text(node, source_bytes).split("(", 1)[0].strip()
    return raw[:100]


def parse_file_intelligence(abs_path: Path, rel_path: str) -> FileIntelligence | None:
    """Parse a single source file using Tree-sitter (or minimal line metrics fallback)."""
    ext = abs_path.suffix.lower()
    grammar_key = _EXT_TO_GRAMMAR.get(ext)
    if not grammar_key:
        return None

    try:
        source_bytes = abs_path.read_bytes()
    except OSError:
        return None
    text = source_bytes.decode("utf-8", errors="ignore")
    lines = text.splitlines()
    non_empty = sum(1 for ln in lines if ln.strip())
    comment_lines = sum(1 for ln in lines if ln.strip().startswith(("#", "//", "/*", "*")))

    lang_label = "typescript" if grammar_key == "tsx" else grammar_key
    info = FileIntelligence(
        file_path=rel_path,
        language=lang_label,
        parser_used="line-fallback",
        loc=len(lines),
        non_empty_loc=non_empty,
        comment_lines=comment_lines,
    )

    if not _TS_AVAILABLE or grammar_key not in _TS_LANGUAGES:
        return info

    try:
        parser = Parser(_TS_LANGUAGES[grammar_key])
        tree = parser.parse(source_bytes)
        info.parser_used = f"tree-sitter:{grammar_key}"
    except Exception as exc:
        logger.debug("Tree-sitter parse failed for %s: %s", rel_path, exc)
        return info

    # Iterative DFS walk (avoids recursion limit issues on huge generated files)
    stack = [tree.root_node]
    visited = 0
    max_nodes = 15_000
    while stack and visited < max_nodes:
        node = stack.pop()
        visited += 1
        ntype = node.type

        if ntype in _BRANCH_TYPES:
            info.complexity_proxy += 1

        if ntype in _FUNCTION_TYPES:
            name = _extract_symbol_name(node, source_bytes)
            if name != "<anonymous>" or len(info.functions) < 30:
                info.functions.append(
                    SymbolInfo(
                        kind="function",
                        name=name,
                        start_line=node.start_point[0] + 1,
                        end_line=node.end_point[0] + 1,
                    )
                )
        elif ntype in _CLASS_TYPES:
            info.classes.append(
                SymbolInfo(
                    kind="class",
                    name=_extract_symbol_name(node, source_bytes),
                    start_line=node.start_point[0] + 1,
                    end_line=node.end_point[0] + 1,
                )
            )
        elif ntype in _IMPORT_TYPES:
            imp_text = " ".join(_node_text(node, source_bytes).split())[:140]
            if imp_text and len(info.imports) < 60:
                info.imports.append(imp_text)
        elif ntype in _CALL_TYPES and len(info.calls) < 120:
            callee = _extract_call_name(node, source_bytes)
            if callee:
                info.calls.append({"name": callee, "line": node.start_point[0] + 1})

        if node.children:
            stack.extend(reversed(node.children))

    return info


def analyze_repository_intelligence(
    repo_root: Path,
    rel_paths: list[str],
    max_parsed_files: int = 250,
) -> tuple[dict[str, FileIntelligence], dict[str, Any]]:
    """Parse repository source files and aggregate structural/call-relationship summary."""
    file_intel: dict[str, FileIntelligence] = {}
    parsed_count = 0
    ts_parsed = 0
    total_loc = 0
    total_functions = 0
    total_classes = 0
    total_imports = 0
    call_edges: list[dict[str, Any]] = []
    symbol_index: dict[str, str] = {}

    for rel in rel_paths:
        if parsed_count >= max_parsed_files:
            break
        abs_path = repo_root / rel
        if not abs_path.is_file():
            continue
        parsed = parse_file_intelligence(abs_path, rel)
        if parsed is None:
            continue
        file_intel[rel] = parsed
        parsed_count += 1
        if parsed.parser_used.startswith("tree-sitter"):
            ts_parsed += 1
        total_loc += parsed.non_empty_loc
        total_functions += len(parsed.functions)
        total_classes += len(parsed.classes)
        total_imports += len(parsed.imports)
        for fn in parsed.functions:
            if fn.name and fn.name != "<anonymous>":
                symbol_index.setdefault(fn.name, rel)

    # Lightweight basic call relationship mapping across parsed symbols
    for rel, intel in file_intel.items():
        for call in intel.calls:
            short = call["name"].rsplit(".", 1)[-1]
            if short in symbol_index and len(call_edges) < 100:
                call_edges.append(
                    {
                        "source_file": rel,
                        "line": call["line"],
                        "callee": call["name"],
                        "target_file": symbol_index[short],
                    }
                )

    summary = {
        "tree_sitter_available": _TS_AVAILABLE,
        "loaded_grammars": sorted(_TS_LANGUAGES.keys()),
        "files_parsed": parsed_count,
        "files_tree_sitter_parsed": ts_parsed,
        "total_non_empty_loc": total_loc,
        "total_functions": total_functions,
        "total_classes": total_classes,
        "total_imports": total_imports,
        "call_relationships_sample": call_edges[:40],
        "file_metrics": [fi.to_metrics_dict() for fi in sorted(file_intel.values(), key=lambda x: -x.complexity_proxy)[:50]],
    }
    return file_intel, summary
