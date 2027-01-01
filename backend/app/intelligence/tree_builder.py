"""Directory structure tree extraction bounded for UI rendering."""

from __future__ import annotations

from typing import Any


def build_directory_tree(rel_paths: list[str], max_nodes: int = 250) -> dict[str, Any]:
    """Convert POSIX relative file paths into a compact nested tree dictionary."""
    root: dict[str, Any] = {"name": "/", "path": "", "type": "dir", "children": []}
    node_count = 1
    truncated = False

    for rel in sorted(rel_paths):
        if node_count >= max_nodes:
            truncated = True
            break
        parts = [p for p in rel.split("/") if p]
        current = root
        prefix_parts: list[str] = []
        for idx, part in enumerate(parts):
            prefix_parts.append(part)
            is_last = idx == len(parts) - 1
            children: list[dict[str, Any]] = current.setdefault("children", [])
            existing = next(
                (
                    c
                    for c in children
                    if c["name"] == part and c["type"] == ("file" if is_last else "dir")
                ),
                None,
            )
            if existing is not None:
                current = existing
                continue
            if node_count >= max_nodes:
                truncated = True
                break
            node: dict[str, Any] = {
                "name": part,
                "path": "/".join(prefix_parts),
                "type": "file" if is_last else "dir",
            }
            if not is_last:
                node["children"] = []
            children.append(node)
            node_count += 1
            current = node

    return {"tree": root, "total_files": len(rel_paths), "truncated": truncated}
