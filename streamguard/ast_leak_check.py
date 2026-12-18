"""Tree-sitter C AST detector for early-return heap leaks."""

from __future__ import annotations

import argparse
import json
import re
from collections.abc import Iterable
from dataclasses import asdict, dataclass
from pathlib import Path

import tree_sitter_c
from tree_sitter import Language, Node, Parser

C_LANGUAGE = Language(tree_sitter_c.language())
BASE_ALLOC_FUNCTIONS = frozenset(
    {"malloc", "calloc", "realloc", "strdup", "strndup", "hi_calloc", "hi_malloc", "hi_strdup"}
)
CLEANUP_NAME_RE = re.compile(
    r"(^|_)(free|cleanup|destroy|release)([A-Z_]|$)|Free|Cleanup|Destroy|Release"
)


@dataclass(frozen=True)
class LeakFinding:
    """An early-return path where a live heap allocation is neither freed nor returned."""

    file: str
    function: str
    line: int
    variable: str
    allocator: str

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


def _node_text(node: Node, src: bytes) -> str:
    return src[node.start_byte : node.end_byte].decode("utf-8", errors="replace")


def _walk(node: Node) -> Iterable[Node]:
    yield node
    for child in node.children:
        yield from _walk(child)


def _function_name(fn_node: Node, src: bytes) -> str:
    decl = fn_node.child_by_field_name("declarator")
    if decl is None:
        return "<unknown>"
    for sub in _walk(decl):
        if sub.type == "identifier":
            return _node_text(sub, src)
    return "<unknown>"


def _call_allocator_name(expr: Node, src: bytes, alloc_fns: frozenset[str]) -> str | None:
    while expr.type in {"cast_expression", "parenthesized_expression"}:
        inner = expr.child_by_field_name("value") or (expr.children[-1] if expr.children else None)
        if inner is None:
            return None
        expr = inner
    if expr.type != "call_expression":
        return None
    fn = expr.child_by_field_name("function")
    if fn is None or fn.type != "identifier":
        return None
    name = _node_text(fn, src)
    return name if name in alloc_fns else None


def _extract_alloc_target(node: Node, src: bytes, alloc_fns: frozenset[str]) -> tuple[str, str] | None:
    """Return (var_name, alloc_fn) for `ptr = alloc(...)` or `T *ptr = alloc(...)`."""
    if node.type == "assignment_expression":
        left = node.child_by_field_name("left")
        right = node.child_by_field_name("right")
        if left is None or right is None or left.type != "identifier":
            return None
        alloc = _call_allocator_name(right, src, alloc_fns)
        if alloc:
            return _node_text(left, src), alloc
    elif node.type == "init_declarator":
        decl = node.child_by_field_name("declarator")
        val = node.child_by_field_name("value")
        if decl is None or val is None:
            return None
        ident = next((c for c in _walk(decl) if c.type == "identifier"), None)
        if ident is None:
            return None
        alloc = _call_allocator_name(val, src, alloc_fns)
        if alloc:
            return _node_text(ident, src), alloc
    return None


def _is_cleanup_call_for(node: Node, var: str, src: bytes) -> bool:
    if node.type != "call_expression":
        return False
    fn = node.child_by_field_name("function")
    args = node.child_by_field_name("arguments")
    if fn is None or args is None:
        return False
    if CLEANUP_NAME_RE.search(_node_text(fn, src)):
        return bool(re.search(rf"\b{re.escape(var)}\b", _node_text(args, src)))
    return False


def _var_escaped_to_out(stmt: Node, var: str, src: bytes) -> bool:
    if stmt.type != "assignment_expression":
        return False
    left = stmt.child_by_field_name("left")
    right = stmt.child_by_field_name("right")
    if left is None or right is None:
        return False
    if left.type in {"field_expression", "pointer_expression", "subscript_expression"}:
        return bool(re.search(rf"\b{re.escape(var)}\b", _node_text(right, src)))
    return False


def _condition_null_checks_var(cond_text: str, var: str) -> bool:
    v = re.escape(var)
    return bool(
        re.search(rf"\b{v}\s*==\s*(?:NULL|0)\b", cond_text)
        or re.search(rf"\b(?:NULL|0)\s*==\s*{v}\b", cond_text)
        or re.search(rf"!\s*{v}\b", cond_text)
    )


def _enclosing_null_checked_vars(node: Node, src: bytes) -> set[str]:
    checked: set[str] = set()
    cur = node.parent
    while cur is not None and cur.type != "function_definition":
        if cur.type == "if_statement":
            cond = cur.child_by_field_name("condition")
            cons = cur.child_by_field_name("consequence")
            if cond is not None and cons is not None and cons.start_byte <= node.start_byte <= cons.end_byte:
                cond_text = _node_text(cond, src)
                for ident in re.findall(r"\b[A-Za-z_][A-Za-z0-9_]*\b", cond_text):
                    if _condition_null_checks_var(cond_text, ident):
                        checked.add(ident)
        cur = cur.parent
    return checked


def _collect_wrapper_allocators(root: Node, src: bytes) -> frozenset[str]:
    """Identify helper functions in the same file that return a freshly allocated pointer."""
    wrappers: set[str] = set()
    for fn in _walk(root):
        if fn.type != "function_definition":
            continue
        body = fn.child_by_field_name("body")
        if body is None:
            continue
        allocated: set[str] = set()
        for sub in _walk(body):
            alloc = _extract_alloc_target(sub, src, BASE_ALLOC_FUNCTIONS)
            if alloc:
                allocated.add(alloc[0])
        if not allocated:
            continue
        for sub in _walk(body):
            if sub.type == "return_statement":
                txt = _node_text(sub, src)
                if any(re.search(rf"\breturn\s+(?:\([^)]*\)\s*)?{re.escape(v)}\s*;", txt) for v in allocated):
                    wrappers.add(_function_name(fn, src))
                    break
    return BASE_ALLOC_FUNCTIONS | frozenset(wrappers)


def _record_return_leaks(
    ret_node: Node,
    src: bytes,
    live: dict[str, str],
    fn_name: str,
    file_path: str,
    findings: list[LeakFinding],
) -> None:
    ret_text = _node_text(ret_node, src)
    null_checked = _enclosing_null_checked_vars(ret_node, src)
    for var, alloc_fn in live.items():
        if var in null_checked:
            continue
        if re.search(rf"\breturn\s+(?:\([^)]*\)\s*)?{re.escape(var)}\s*;", ret_text):
            continue
        findings.append(
            LeakFinding(
                file=file_path,
                function=fn_name,
                line=ret_node.start_point.row + 1,
                variable=var,
                allocator=alloc_fn,
            )
        )


def _apply_stmt_effects(
    stmt: Node, src: bytes, live: dict[str, str], alloc_fns: frozenset[str]
) -> None:
    for sub in _walk(stmt):
        alloc = _extract_alloc_target(sub, src, alloc_fns)
        if alloc:
            live[alloc[0]] = alloc[1]
        for var in list(live):
            if _is_cleanup_call_for(sub, var, src) or _var_escaped_to_out(sub, var, src):
                live.pop(var, None)


def _scan_block(
    block: Node,
    src: bytes,
    live: dict[str, str],
    alloc_fns: frozenset[str],
    fn_name: str,
    file_path: str,
    findings: list[LeakFinding],
) -> None:
    local_live = dict(live)
    for child in block.children:
        if child.type in {"{", "}", "comment"}:
            continue
        if child.type in {"declaration", "expression_statement"}:
            _apply_stmt_effects(child, src, local_live, alloc_fns)
            continue
        if child.type == "if_statement":
            cons = child.child_by_field_name("consequence")
            alt = child.child_by_field_name("alternative")
            if cons is not None:
                _scan_statement_or_block(cons, src, dict(local_live), alloc_fns, fn_name, file_path, findings)
            if alt is not None:
                _scan_statement_or_block(alt, src, dict(local_live), alloc_fns, fn_name, file_path, findings)
            continue
        if child.type in {"for_statement", "while_statement", "do_statement", "compound_statement", "switch_statement"}:
            body = child.child_by_field_name("body") or child
            if body.type == "compound_statement":
                _scan_block(body, src, dict(local_live), alloc_fns, fn_name, file_path, findings)
            continue
        if child.type == "labeled_statement":
            for sub in child.children:
                if sub.type not in {"statement_identifier", ":"}:
                    _scan_statement_or_block(sub, src, local_live, alloc_fns, fn_name, file_path, findings)
            continue
        if child.type == "return_statement":
            _record_return_leaks(child, src, local_live, fn_name, file_path, findings)


def _scan_statement_or_block(
    node: Node,
    src: bytes,
    live: dict[str, str],
    alloc_fns: frozenset[str],
    fn_name: str,
    file_path: str,
    findings: list[LeakFinding],
) -> None:
    if node.type == "compound_statement":
        _scan_block(node, src, live, alloc_fns, fn_name, file_path, findings)
        return
    if node.type == "else_clause":
        for child in node.children:
            if child.type != "else":
                _scan_statement_or_block(child, src, live, alloc_fns, fn_name, file_path, findings)
        return
    if node.type in {"declaration", "expression_statement"}:
        _apply_stmt_effects(node, src, live, alloc_fns)
        return
    if node.type == "return_statement":
        _record_return_leaks(node, src, live, fn_name, file_path, findings)
    elif node.type == "if_statement":
        cons = node.child_by_field_name("consequence")
        alt = node.child_by_field_name("alternative")
        if cons is not None:
            _scan_statement_or_block(cons, src, dict(live), alloc_fns, fn_name, file_path, findings)
        if alt is not None:
            _scan_statement_or_block(alt, src, dict(live), alloc_fns, fn_name, file_path, findings)


def scan_c_source(src_text: str, file_path: str = "<memory>") -> list[LeakFinding]:
    """Scan a C translation unit for early-return heap leaks."""
    src = src_text.encode("utf-8", errors="replace")
    parser = Parser(C_LANGUAGE)
    tree = parser.parse(src)
    alloc_fns = _collect_wrapper_allocators(tree.root_node, src)
    findings: list[LeakFinding] = []
    for node in _walk(tree.root_node):
        if node.type == "function_definition":
            body = node.child_by_field_name("body")
            if body is not None:
                _scan_block(body, src, {}, alloc_fns, _function_name(node, src), file_path, findings)
    return findings


def scan_path(target: Path) -> list[LeakFinding]:
    """Scan a C file or directory recursively."""
    files = [target] if target.is_file() else sorted(target.rglob("*.c"))
    all_findings: list[LeakFinding] = []
    for path in files:
        all_findings.extend(scan_c_source(path.read_text(encoding="utf-8", errors="replace"), str(path)))
    return all_findings


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Scan C code for early-return heap leaks using tree-sitter.")
    ap.add_argument("target", type=Path)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    findings = scan_path(args.target)
    if args.json:
        print(json.dumps([f.to_dict() for f in findings], indent=2))
    else:
        for f in findings:
            print(f"{f.file}:{f.line}: {f.function}: potential leak of '{f.variable}' ({f.allocator}) on return")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
