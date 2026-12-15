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


# Ancestors yielded through `.parent` before switching to a cursor (see
# `ancestors`). Most climbs stop within a few levels.
_PARENT_STEPS = 8


def ancestors(root: Node, node: Node):
    """Yield `node`'s ancestors, nearest first, up to and including `root`:
    exactly the nodes `node.parent`, `node.parent.parent`, ... return.

    In tree-sitter 0.21 a node has no parent pointer: each `.parent` call
    re-descends from the root (in C), so climbing k levels from depth d costs
    O(k * d) -- quadratic on deep member chains. A cursor started at the root
    keeps its path on a stack: moved once to a node (a descent stepped from
    Python, several times slower than one `.parent`), every `goto_parent()`
    after that is O(1).

    So the first _PARENT_STEPS ancestors come from `.parent` -- a caller that
    stops early (most do: one or two levels) pays exactly what it paid
    before -- and only a longer climb moves a cursor to the last of them and
    continues from there. Any climb therefore costs O(depth), however long.

    Zero-width nodes (inserted by error recovery) keep `.parent` throughout:
    there 0.21's `.parent` can name a neighbouring node instead of the real
    parent, and callers must see the same answer as before."""
    if node.start_byte == node.end_byte:
        yield from _parent_chain(node)
        return
    current = node
    for _ in range(_PARENT_STEPS):
        current = current.parent
        if current is None:
            return
        yield current
    yield from _cursor_ancestors(root, current)


def _cursor_ancestors(root: Node, node: Node):
    """`node`'s ancestors via a cursor moved from `root` to `node` (see
    `ancestors`; `node` is not zero-width). The descent only ever stops on
    `node` itself, and a cursor's parents are by construction the real
    ancestors of where it stands.

    The descent works around py-tree-sitter 0.21 quirks in
    `goto_first_child_for_byte`: its return value is the C child index cast to
    bool (False when it moved to child 0, True when it found no child); after
    returning False it leaves the cached `cursor.node` stale; it may stop on
    the sibling that *ends* at the byte rather than the one containing it; and
    inside template strings it can find no child at all. So movement is
    detected through `descendant_index()` (O(1); `cursor.depth` rescans the
    cursor's stack, O(depth) per read), the cache is refreshed by re-entering
    the first child, a failed jump enters the first child instead, and the
    cursor then steps forward to the child that contains the byte. If the
    descent ever fails to reach `node`, it falls back to `.parent`."""
    start = node.start_byte
    cursor = root.walk()
    while cursor.node != node:
        position = cursor.descendant_index()
        moved_to_first_child = cursor.goto_first_child_for_byte(start) is False
        if cursor.descendant_index() == position:  # the jump found no child
            if not cursor.goto_first_child():
                yield from _parent_chain(node)  # at a leaf: `node` is not below `root`
                return
        elif moved_to_first_child:
            cursor.goto_parent()
            cursor.goto_first_child()
        while cursor.node.end_byte <= start and cursor.goto_next_sibling():
            pass
        current = cursor.node
        if not current.start_byte <= start < current.end_byte:
            yield from _parent_chain(node)  # no child holds `start`: not reachable
            return
    while cursor.goto_parent():
        yield cursor.node


def _parent_chain(node: Node):
    parent = node.parent
    while parent is not None:
        yield parent
        parent = parent.parent


def walk(node: Node):
    """Depth-first, document-order traversal of every node in the tree."""
    stack = [node]
    while stack:
        current = stack.pop()
        yield current
        # Push children in reverse so we pop them in original order (DFS, left-to-right).
        stack.extend(reversed(current.children))
