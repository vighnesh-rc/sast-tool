"""Thin wrapper around tree-sitter for parsing JavaScript / TypeScript / JSX / TSX.

We use the `tree_sitter_languages` package, which ships prebuilt grammar
binaries, so there is no separate compilation step required on the user's
machine (`pip install -r requirements.txt` is enough).
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from tree_sitter import Node, Tree
from tree_sitter_languages import get_parser

_EXTENSION_TO_LANGUAGE = {
    ".js": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".jsx": "javascript",
    ".ts": "typescript",
    ".tsx": "tsx",
}

# Parsers are expensive-ish to build; cache one per language.
_PARSER_CACHE: dict[str, object] = {}


def language_for_path(path: Path) -> str | None:
    return _EXTENSION_TO_LANGUAGE.get(path.suffix.lower())


def _get_parser(language: str):
    if language not in _PARSER_CACHE:
        _PARSER_CACHE[language] = get_parser(language)
    return _PARSER_CACHE[language]


@dataclass
class ParsedFile:
    path: Path
    language: str
    source: bytes
    tree: Tree

    @property
    def root(self) -> Node:
        return self.tree.root_node

    def text(self, node: Node) -> str:
        return self.source[node.start_byte : node.end_byte].decode("utf8", errors="replace")

    def line_of(self, node: Node) -> int:
        # tree-sitter points are 0-indexed; report 1-indexed lines like editors do.
        return node.start_point[0] + 1

    def column_of(self, node: Node) -> int:
        return node.start_point[1] + 1

    def snippet_of(self, node: Node, max_len: int = 160) -> str:
        text = self.text(node).strip().replace("\n", " ")
        if len(text) > max_len:
            text = text[: max_len - 3] + "..."
        return text


def parse_file(path: Path) -> ParsedFile | None:
    language = language_for_path(path)
    if language is None:
        return None
    source = path.read_bytes()
    parser = _get_parser(language)
    tree = parser.parse(source)
    return ParsedFile(path=path, language=language, source=source, tree=tree)


def parse_source(source: str, language: str, virtual_path: str = "<memory>") -> ParsedFile:
    """Parse a raw string, mainly used by tests and the pattern-rule fallback."""
    parser = _get_parser(language)
    raw = source.encode("utf8")
    tree = parser.parse(raw)
    return ParsedFile(path=Path(virtual_path), language=language, source=raw, tree=tree)


def walk(node: Node):
    """Depth-first, document-order traversal of every node in the tree."""
    stack = [node]
    while stack:
        current = stack.pop()
        yield current
        # Push children in reverse so we pop them in original order (DFS, left-to-right).
        stack.extend(reversed(current.children))
