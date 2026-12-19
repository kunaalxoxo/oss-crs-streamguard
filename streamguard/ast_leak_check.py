"""Tree-sitter C AST detector for early-return heap leaks and cleanup regressions."""

from __future__ import annotations

import argparse
import difflib
import json
import re
from collections.abc import Iterable
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Literal

import tree_sitter_c
from tree_sitter import Language, Node, Parser

C_LANGUAGE = Language(tree_sitter_c.language())
BASE_ALLOC_FUNCTIONS = frozenset(
    {"malloc", "calloc", "realloc", "strdup", "strndup", "hi_calloc", "hi_malloc", "hi_strdup"}
)
CLEANUP_NAME_RE = re.compile(
    r"(^|_)(?:safe)?(free|cleanup|destroy|release|deinit|unref)([A-Z_]|$)"
    r"|^freecookie$|Free|Cleanup|Destroy|Release|Safefree|safefree"
)
CALLBACK_TRANSFER_RE = re.compile(r"(free|dtor|destroy|cleanup|release|close|unref)", re.IGNORECASE)
CONTAINER_TRANSFER_RE = re.compile(
    r"(?:append|insert|push|enqueue|register|set_sessionid|bufref_set|add2?|"
    r"cf_create|thread_create)$",
    re.IGNORECASE,
)

FindingStatus = Literal[
    "potential_leak",
    "newly_introduced_regression",
    "existing_issue",
    "uncertain_ownership",
    "confirmed_leak",
]


@dataclass(frozen=True)
class LeakFinding:
    """An early-return path where a heap allocation may outlive cleanup."""

    file: str
    function: str
    line: int
    variable: str
    allocator: str
    status: FindingStatus = "potential_leak"
    confirmed: bool = False
    reason: str = ""

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


@dataclass
class _FnContext:
    src: bytes
    alloc_fns: frozenset[str]
    cleanup_fns: frozenset[str]
    static_globals: frozenset[str]
    labels: dict[str, Node]
    fn_name: str
    file_path: str
    ret_var: str | None = None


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


def _unwrap_expr(expr: Node) -> Node | None:
    while expr.type in {"cast_expression", "parenthesized_expression"}:
        inner = expr.child_by_field_name("value") or (expr.children[-1] if expr.children else None)
        if inner is None:
            return None
        expr = inner
    return expr


def _call_allocator_name(expr: Node, src: bytes, alloc_fns: frozenset[str]) -> str | None:
    inner = _unwrap_expr(expr)
    if inner is None or inner.type != "call_expression":
        return None
    fn = inner.child_by_field_name("function")
    if fn is None or fn.type != "identifier":
        return None
    name = _node_text(fn, src)
    return name if name in alloc_fns else None


def _collect_static_and_global_vars(root: Node, src: bytes) -> frozenset[str]:
    """Identify file-scope variables (excluding function prototypes and struct fields)."""
    names: set[str] = set()

    def _var_ident_from_declarator(node: Node) -> Node | None:
        if node.type == "function_declarator":
            return None
        if node.type == "identifier":
            return node
        for c in node.children:
            if c.type in {"pointer_declarator", "array_declarator", "parenthesized_declarator", "identifier"}:
                found = _var_ident_from_declarator(c)
                if found is not None:
                    return found
        return None

    def _walk_non_fn(node: Node) -> None:
        if node.type in {"function_definition", "struct_specifier", "union_specifier", "enum_specifier"}:
            return
        if node.type == "declaration":
            # Skip typedefs or declarations containing function prototypes
            for sub in node.children:
                if sub.type == "init_declarator":
                    decl = sub.child_by_field_name("declarator")
                    ident = _var_ident_from_declarator(decl) if decl is not None else None
                    if ident is not None:
                        names.add(_node_text(ident, src))
                elif sub.type in {"pointer_declarator", "array_declarator", "identifier"}:
                    ident = _var_ident_from_declarator(sub)
                    if ident is not None:
                        names.add(_node_text(ident, src))
            return
        for child in node.children:
            _walk_non_fn(child)

    _walk_non_fn(root)
    return frozenset(names)


def _collect_wrapper_cleanups(root: Node, src: bytes) -> frozenset[str]:
    """Structurally identify same-file functions that free a pointer parameter."""
    cleanups: set[str] = set()
    for fn in _walk(root):
        if fn.type != "function_definition":
            continue
        decl = fn.child_by_field_name("declarator")
        body = fn.child_by_field_name("body")
        if decl is None or body is None:
            continue
        params = {
            _node_text(sub, src)
            for pdecl in _walk(decl)
            if pdecl.type == "parameter_declaration"
            for sub in _walk(pdecl)
            if sub.type == "identifier"
        }
        if not params:
            continue
        body_txt = _node_text(body, src)
        for call in _walk(body):
            if call.type != "call_expression":
                continue
            cfn = call.child_by_field_name("function")
            cargs = call.child_by_field_name("arguments")
            if cfn is None or cargs is None:
                continue
            cname = _node_text(cfn, src)
            if cname in {"free", "hi_free"} or CLEANUP_NAME_RE.search(cname):
                arg_txt = _node_text(cargs, src)
                if any(re.search(rf"\b{re.escape(p)}\b", arg_txt) for p in params):
                    cleanups.add(_function_name(fn, src))
                    break
        if "free(" in body_txt and _function_name(fn, src) not in cleanups:
            if any(re.search(rf"\bfree\s*\([^)]*\b{re.escape(p)}\b", body_txt) for p in params):
                cleanups.add(_function_name(fn, src))
    return frozenset(cleanups)


def _collect_wrapper_allocators(root: Node, src: bytes) -> frozenset[str]:
    """Identify same-file helper functions that return a freshly allocated pointer."""
    wrappers: set[str] = set()
    for fn in _walk(root):
        if fn.type != "function_definition":
            continue
        body = fn.child_by_field_name("body")
        if body is None:
            continue
        allocated: set[str] = set()
        direct_return = False
        for sub in _walk(body):
            alloc = _extract_alloc_info(sub, src, BASE_ALLOC_FUNCTIONS)
            for var, _ in alloc:
                allocated.add(var)
            if sub.type == "return_statement":
                val = next((c for c in sub.children if c.type not in {"return", ";"}), None)
                if val is not None and _call_allocator_name(val, src, BASE_ALLOC_FUNCTIONS):
                    direct_return = True
                    break
        if direct_return:
            wrappers.add(_function_name(fn, src))
            continue
        if not allocated:
            continue
        for sub in _walk(body):
            if sub.type == "return_statement":
                txt = _node_text(sub, src)
                if any(re.search(rf"\breturn\s+(?:\([^)]*\)\s*)?{re.escape(v)}\s*;", txt) for v in allocated):
                    wrappers.add(_function_name(fn, src))
                    break
    return BASE_ALLOC_FUNCTIONS | frozenset(wrappers)


def _extract_alloc_info(
    node: Node, src: bytes, alloc_fns: frozenset[str]
) -> list[tuple[str, str]]:
    """Extract (var_name, alloc_fn) pairs, handling chained assignments."""
    results: list[tuple[str, str]] = []
    if node.type == "assignment_expression":
        left = node.child_by_field_name("left")
        right = node.child_by_field_name("right")
        if left is None or right is None:
            return results
        inner = _unwrap_expr(right)
        if inner is not None and inner.type == "assignment_expression":
            return _extract_alloc_info(inner, src, alloc_fns)
        if left.type == "identifier":
            alloc = _call_allocator_name(right, src, alloc_fns)
            if alloc:
                results.append((_node_text(left, src), alloc))
    elif node.type == "init_declarator":
        decl = node.child_by_field_name("declarator")
        val = node.child_by_field_name("value")
        if decl is None or val is None:
            return results
        ident = next((c for c in _walk(decl) if c.type == "identifier"), None)
        if ident is None:
            return results
        alloc = _call_allocator_name(val, src, alloc_fns)
        if alloc:
            results.append((_node_text(ident, src), alloc))
    return results


def _is_cleanup_call_for(node: Node, var: str, src: bytes, cleanup_fns: frozenset[str]) -> bool:
    if node.type != "call_expression":
        return False
    fn = node.child_by_field_name("function")
    args = node.child_by_field_name("arguments")
    if fn is None or args is None:
        return False
    fn_name = _node_text(fn, src)
    if fn_name in cleanup_fns or CLEANUP_NAME_RE.search(fn_name):
        return bool(re.search(rf"\b{re.escape(var)}\b", _node_text(args, src)))
    return False


def _var_escaped_to_out(stmt: Node, var: str, src: bytes, static_globals: frozenset[str]) -> bool:
    """Detect ownership escape via out-params, struct fields, chained assigns, or registered dtors."""
    if stmt.type == "assignment_expression":
        left = stmt.child_by_field_name("left")
        right = stmt.child_by_field_name("right")
        if left is None or right is None:
            return False
        if left.type in {"field_expression", "pointer_expression", "subscript_expression"}:
            return bool(re.search(rf"\b{re.escape(var)}\b", _node_text(right, src)))
        if left.type == "identifier" and _node_text(left, src) in static_globals:
            return bool(re.search(rf"\b{re.escape(var)}\b", _node_text(right, src)))
    elif stmt.type == "call_expression":
        fn = stmt.child_by_field_name("function")
        args = stmt.child_by_field_name("arguments")
        if fn is None or args is None:
            return False
        fn_name = _node_text(fn, src)
        arg_txt = _node_text(args, src)
        if not re.search(rf"\b{re.escape(var)}\b", arg_txt):
            return False
        # Passing var as a payload arg (index >= 1) together with a destructor callback
        # (not as target object arg 0 like `redisSetPushCallback(c, free_cb)`) proves transfer.
        arg_items = [c for c in args.children if c.type not in {"(", ")", ","}]
        if len(arg_items) >= 2:
            var_in_later_arg = any(
                re.search(rf"\b{re.escape(var)}\b", _node_text(a, src))
                for a in arg_items[1:]
            )
            has_dtor_arg = any(
                CALLBACK_TRANSFER_RE.search(_node_text(a, src))
                and not re.search(rf"\b{re.escape(var)}\b", _node_text(a, src))
                for a in arg_items
            )
            if var_in_later_arg and has_dtor_arg:
                return True
        # Appending/inserting into a container or out-handle transfers ownership.
        if CONTAINER_TRANSFER_RE.search(fn_name):
            return True
    return False


def _condition_null_checks_var(cond_text: str, var: str, negated: bool = False) -> bool:
    v = re.escape(var)
    if negated:
        return bool(
            re.fullmatch(rf"\s*\(*\s*{v}\s*\)*\s*", cond_text)
            or re.search(rf"\b{v}\s*!=\s*(?:NULL|0)\b", cond_text)
            or re.search(rf"\b(?:NULL|0)\s*!=\s*{v}\b", cond_text)
        )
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
            alt = cur.child_by_field_name("alternative")
            if cond is not None:
                cond_text = _node_text(cond, src)
                idents = set(re.findall(r"\b[A-Za-z_][A-Za-z0-9_]*\b", cond_text))
                if cons is not None and cons.start_byte <= node.start_byte <= cons.end_byte:
                    for ident in idents:
                        if _condition_null_checks_var(cond_text, ident, negated=False):
                            checked.add(ident)
                elif alt is not None and alt.start_byte <= node.start_byte <= alt.end_byte:
                    # `if (p) { ... } else { /* p is NULL here */ }`
                    for ident in idents:
                        if _condition_null_checks_var(cond_text, ident, negated=True):
                            checked.add(ident)
        cur = cur.parent
    return checked


def _enclosing_cleanup_vars(node: Node, src: bytes, cleanup_fns: frozenset[str], live: dict[str, str]) -> set[str]:
    """Check if statements strictly preceding `node` inside an enclosing labeled block free `var`."""
    cleaned: set[str] = set()
    if node.parent is not None and node.parent.type == "compound_statement":
        for sib in node.parent.children:
            if sib.start_byte >= node.start_byte:
                break
            for sub in _walk(sib):
                for var in live:
                    if _is_cleanup_call_for(sub, var, src, cleanup_fns):
                        cleaned.add(var)
    return cleaned


def _label_cleanup_vars(label_stmt: Node, fctx: _FnContext, live: dict[str, str]) -> tuple[set[str], set[str]]:
    """Return (unconditional_cleaned, conditional_cleaned) vars after `label:` inside enclosing block."""
    uncond: set[str] = set()
    cond_cleaned: set[str] = set()
    parent = label_stmt.parent
    if parent is None:
        return uncond, cond_cleaned
    siblings = list(parent.children)
    try:
        idx = siblings.index(label_stmt)
    except ValueError:
        return uncond, cond_cleaned
    tail_nodes = siblings[idx:]
    for node in tail_nodes:
        for var in live:
            for sub in _walk(node):
                if _is_cleanup_call_for(sub, var, fctx.src, fctx.cleanup_fns):
                    # Check if guarded by `if (err)` inside the label tail
                    guarded = any(
                        p.type == "if_statement" and p.start_byte >= label_stmt.start_byte
                        for p in _ancestors(sub, fctx.fn_name)
                    )
                    if guarded:
                        cond_cleaned.add(var)
                    else:
                        uncond.add(var)
    return uncond, cond_cleaned


def _ancestors(node: Node, _stop: str) -> Iterable[Node]:
    cur = node.parent
    while cur is not None and cur.type != "function_definition":
        yield cur
        cur = cur.parent


def _statement_always_exits(node: Node) -> bool:
    """Return True if a branch always terminates (return or goto) without falling through."""
    if node.type in {"return_statement", "goto_statement"}:
        return True
    if node.type == "compound_statement":
        stmts = [c for c in node.children if c.type not in {"{", "}", "comment"}]
        if stmts and stmts[-1].type in {"return_statement", "goto_statement"}:
            return True
    if node.type == "else_clause":
        for c in node.children:
            if c.type != "else":
                return _statement_always_exits(c)
    return False


def _collect_labels(body: Node, src: bytes) -> dict[str, Node]:
    labels: dict[str, Node] = {}
    for sub in _walk(body):
        if sub.type == "labeled_statement":
            ident = next((c for c in sub.children if c.type == "statement_identifier"), None)
            if ident is not None:
                labels[_node_text(ident, src)] = sub
    return labels


def _collect_local_statics(body: Node, src: bytes) -> frozenset[str]:
    statics: set[str] = set()
    for sub in _walk(body):
        if sub.type == "declaration":
            txt = _node_text(sub, src)
            if re.match(r"^\s*static\b", txt):
                for d in sub.children:
                    if d.type in {"init_declarator", "pointer_declarator", "identifier"}:
                        ident = next((c for c in _walk(d) if c.type == "identifier"), None)
                        if ident is not None:
                            statics.add(_node_text(ident, src))
    return frozenset(statics)


def _record_return_leaks(
    ret_node: Node,
    fctx: _FnContext,
    live: dict[str, str],
    escaped: set[str],
    findings: list[LeakFinding],
) -> None:
    ret_text = _node_text(ret_node, fctx.src)
    null_checked = _enclosing_null_checked_vars(ret_node, fctx.src)
    preceding_cleaned = _enclosing_cleanup_vars(ret_node, fctx.src, fctx.cleanup_fns, live)
    for var, alloc_fn in live.items():
        if var in fctx.static_globals or var in null_checked or var in preceding_cleaned:
            continue
        if re.search(rf"\breturn\s+(?:\([^)]*\)\s*)?(?:[^{{;]*\?\s*)?{re.escape(var)}\b", ret_text):
            continue
        if var in escaped:
            # Transferred to container/sink earlier on success path; not a definite stack leak.
            continue
        findings.append(
            LeakFinding(
                file=fctx.file_path,
                function=fctx.fn_name,
                line=ret_node.start_point.row + 1,
                variable=var,
                allocator=alloc_fn,
                status="potential_leak",
                confirmed=False,
                reason=f"return in {fctx.fn_name}() before freeing or transferring '{var}'",
            )
        )


def _apply_stmt_effects(
    stmt: Node,
    fctx: _FnContext,
    live: dict[str, str],
    escaped: set[str],
) -> None:
    for sub in _walk(stmt):
        for var, alloc_fn in _extract_alloc_info(sub, fctx.src, fctx.alloc_fns):
            if var not in fctx.static_globals:
                live[var] = alloc_fn
        for var in list(live):
            if _is_cleanup_call_for(sub, var, fctx.src, fctx.cleanup_fns):
                live.pop(var, None)
                escaped.discard(var)
            elif _var_escaped_to_out(sub, var, fctx.src, fctx.static_globals):
                escaped.add(var)


def _scan_block(
    block: Node,
    fctx: _FnContext,
    live: dict[str, str],
    escaped: set[str],
    findings: list[LeakFinding],
) -> tuple[dict[str, str], set[str]]:
    local_live = dict(live)
    local_escaped = set(escaped)
    for child in block.children:
        if child.type in {"{", "}", "comment"}:
            continue
        if child.type in {"declaration", "expression_statement"}:
            _apply_stmt_effects(child, fctx, local_live, local_escaped)
            continue
        if child.type == "goto_statement":
            ident = next((c for c in child.children if c.type == "statement_identifier"), None)
            if ident is not None:
                lname = _node_text(ident, fctx.src)
                if lname in fctx.labels:
                    uncond, cond_cleaned = _label_cleanup_vars(fctx.labels[lname], fctx, local_live)
                    for v in uncond:
                        local_live.pop(v, None)
                    for v in cond_cleaned:
                        local_live.pop(v, None)
            continue
        if child.type == "if_statement":
            cons = child.child_by_field_name("consequence")
            alt = child.child_by_field_name("alternative")
            # Evaluate condition side-effects (e.g. `if (queue_register(q, item, free_fn) != 0)`)
            # before traversing consequence/alternative branches.
            cond = child.child_by_field_name("condition")
            if cond is not None:
                _apply_stmt_effects(cond, fctx, local_live, local_escaped)
            if cons is not None and not _statement_always_exits(cons) and alt is None:
                for sub in _walk(cons):
                    for var in list(local_live):
                        if var in local_escaped and _is_cleanup_call_for(sub, var, fctx.src, fctx.cleanup_fns):
                            local_live.pop(var, None)

            cons_live, cons_esc = (
                _scan_statement_or_block(cons, fctx, dict(local_live), set(local_escaped), findings)
                if cons is not None
                else (dict(local_live), set(local_escaped))
            )
            alt_live, alt_esc = (
                _scan_statement_or_block(alt, fctx, dict(local_live), set(local_escaped), findings)
                if alt is not None
                else (dict(local_live), set(local_escaped))
            )

            # Propagate post-if state for paths that did not exit:
            if cons is not None and alt is not None:
                cons_exits = _statement_always_exits(cons)
                alt_exits = _statement_always_exits(alt)
                if not cons_exits and not alt_exits:
                    cleared_both = {
                        v
                        for v in list(local_live)
                        if (v not in cons_live and v not in alt_live)
                    }
                    for v in cleared_both:
                        local_live.pop(v, None)
                    local_escaped |= cons_esc & alt_esc
                elif not cons_exits and alt_exits:
                    local_live = cons_live
                    local_escaped = cons_esc
                elif cons_exits and not alt_exits:
                    local_live = alt_live
                    local_escaped = alt_esc
            elif cons is not None and alt is None and _statement_always_exits(cons):
                pass
            elif cons is not None and alt is None and not _statement_always_exits(cons):
                # Conditional cleanup in unreturned if: keep escaped vars cleared only if
                # `cons` freed `v` AND `v` had already escaped; otherwise only intersect escapes.
                if cond is not None:
                    local_escaped |= cons_esc & set(local_live)
            continue
        if child.type in {
            "for_statement",
            "while_statement",
            "do_statement",
            "compound_statement",
            "switch_statement",
        }:
            body = child.child_by_field_name("body") or child
            if body.type == "compound_statement":
                _scan_block(body, fctx, dict(local_live), set(local_escaped), findings)
            continue
        if child.type == "labeled_statement":
            for sub in child.children:
                if sub.type not in {"statement_identifier", ":"}:
                    local_live, local_escaped = _scan_statement_or_block(
                        sub, fctx, local_live, local_escaped, findings
                    )
            continue
        if child.type == "return_statement":
            _record_return_leaks(child, fctx, local_live, local_escaped, findings)
    return local_live, local_escaped


def _scan_statement_or_block(
    node: Node,
    fctx: _FnContext,
    live: dict[str, str],
    escaped: set[str],
    findings: list[LeakFinding],
) -> tuple[dict[str, str], set[str]]:
    if node.type == "compound_statement":
        return _scan_block(node, fctx, live, escaped, findings)
    if node.type == "else_clause":
        for child in node.children:
            if child.type != "else":
                return _scan_statement_or_block(child, fctx, live, escaped, findings)
        return live, escaped
    if node.type in {"declaration", "expression_statement"}:
        _apply_stmt_effects(node, fctx, live, escaped)
        return live, escaped
    if node.type == "goto_statement":
        ident = next((c for c in node.children if c.type == "statement_identifier"), None)
        if ident is not None:
            lname = _node_text(ident, fctx.src)
            if lname in fctx.labels:
                label_node = fctx.labels[lname]
                uncond, cond_cleaned = _label_cleanup_vars(label_node, fctx, live)
                for v in uncond | cond_cleaned:
                    live.pop(v, None)
                # Check if label tail terminates via return and leaves remaining live vars unfreed
                tail_has_return = False
                parent = label_node.parent
                if parent is not None:
                    sibs = list(parent.children)
                    try:
                        idx = sibs.index(label_node)
                        for s in sibs[idx:]:
                            if any(sub.type == "return_statement" for sub in _walk(s)):
                                tail_has_return = True
                                break
                    except ValueError:
                        pass
                if tail_has_return and live:
                    _record_return_leaks(node, fctx, live, escaped, findings)
        return live, escaped
    if node.type == "return_statement":
        _record_return_leaks(node, fctx, live, escaped, findings)
        return live, escaped
    if node.type == "if_statement":
        cond = node.child_by_field_name("condition")
        if cond is not None:
            _apply_stmt_effects(cond, fctx, live, escaped)
        cons = node.child_by_field_name("consequence")
        alt = node.child_by_field_name("alternative")
        c_live, c_esc = (
            _scan_statement_or_block(cons, fctx, dict(live), set(escaped), findings)
            if cons is not None
            else (live, escaped)
        )
        a_live, a_esc = (
            _scan_statement_or_block(alt, fctx, dict(live), set(escaped), findings)
            if alt is not None
            else (live, escaped)
        )
        if cons is not None and alt is not None:
            return {k: v for k, v in c_live.items() if k in a_live}, c_esc & a_esc
    return live, escaped


def scan_c_source(src_text: str, file_path: str = "<memory>") -> list[LeakFinding]:
    """Scan a C translation unit for early-return heap leaks."""
    src = src_text.encode("utf-8", errors="replace")
    parser = Parser(C_LANGUAGE)
    tree = parser.parse(src)
    alloc_fns = _collect_wrapper_allocators(tree.root_node, src)
    cleanup_fns = _collect_wrapper_cleanups(tree.root_node, src)
    file_globals = _collect_static_and_global_vars(tree.root_node, src)
    findings: list[LeakFinding] = []
    for node in _walk(tree.root_node):
        if node.type == "function_definition":
            body = node.child_by_field_name("body")
            if body is None:
                continue
            fn_name = _function_name(node, src)
            fn_statics = file_globals | _collect_local_statics(body, src)
            fctx = _FnContext(
                src=src,
                alloc_fns=alloc_fns,
                cleanup_fns=cleanup_fns,
                static_globals=fn_statics,
                labels=_collect_labels(body, src),
                fn_name=fn_name,
                file_path=file_path,
            )
            _scan_block(body, fctx, {}, set(), findings)
    return findings


def _function_bodies_by_name(src_text: str) -> dict[str, str]:
    src = src_text.encode("utf-8", errors="replace")
    parser = Parser(C_LANGUAGE)
    tree = parser.parse(src)
    bodies: dict[str, str] = {}
    for node in _walk(tree.root_node):
        if node.type == "function_definition":
            bodies[_function_name(node, src)] = _node_text(node, src)
    return bodies


_GROWTH_ALLOC_FNS = frozenset({"malloc", "calloc", "realloc"})
_OFFSET_NAME_RE = re.compile(r"(?:^|_)(?:idx|index|off|offset|pos|cursor|start)(?:$|_)", re.IGNORECASE)


def _expr_idents_and_growth(node: Node, src: bytes, local_inits: dict[str, Node], seen_vars: set[str] | None = None) -> tuple[set[str], bool]:
    """Collect non-sizeof identifiers and whether an additive/scaling operator appears."""
    idents: set[str] = set()
    has_growth = False
    visited = seen_vars or set()
    stack = [node]
    while stack:
        cur = stack.pop()
        if cur.type == "sizeof_expression":
            continue
        if cur.type == "binary_expression":
            op = cur.child_by_field_name("operator")
            if op is not None and _node_text(op, src) in {"+", "*", "<<"}:
                has_growth = True
        if cur.type == "identifier":
            name = _node_text(cur, src)
            idents.add(name)
            if name in local_inits and name not in visited:
                visited.add(name)
                stack.append(local_inits[name])
            continue
        stack.extend(cur.children)
    return idents, has_growth


def _fn_alloc_profiles(src_text: str) -> dict[str, dict[str, object]]:
    src = src_text.encode("utf-8", errors="replace")
    parser = Parser(C_LANGUAGE)
    tree = parser.parse(src)
    profiles: dict[str, dict[str, object]] = {}
    for fn_node in _walk(tree.root_node):
        if fn_node.type != "function_definition":
            continue
        fn = _function_name(fn_node, src)
        subscript_idents: set[str] = set()
        local_inits: dict[str, Node] = {}
        calls: list[tuple[int, str, str, set[str], bool]] = []
        for sub in _walk(fn_node):
            if sub.type == "subscript_expression":
                idx_node = sub.child_by_field_name("index")
                if idx_node is not None:
                    for n in _walk(idx_node):
                        if n.type == "identifier":
                            subscript_idents.add(_node_text(n, src))
            elif sub.type == "init_declarator":
                decl = sub.child_by_field_name("declarator")
                val = sub.child_by_field_name("value")
                if decl is not None and val is not None:
                    for n in _walk(decl):
                        if n.type == "identifier":
                            local_inits[_node_text(n, src)] = val
                            break
        for call in _walk(fn_node):
            if call.type != "call_expression":
                continue
            callee_node = call.child_by_field_name("function")
            if callee_node is None or callee_node.type != "identifier":
                continue
            callee = _node_text(callee_node, src)
            if callee not in _GROWTH_ALLOC_FNS:
                continue
            arg_list = call.child_by_field_name("arguments")
            if arg_list is None:
                continue
            args = [c for c in arg_list.named_children]
            size_nodes = args[:2] if callee == "calloc" else ([args[1]] if callee == "realloc" and len(args) >= 2 else args[:1])
            if not size_nodes:
                continue
            all_idents: set[str] = set()
            has_growth = False
            for sn in size_nodes:
                ids, gr = _expr_idents_and_growth(sn, src, local_inits)
                all_idents |= ids
                has_growth = has_growth or gr
            calls.append((call.start_point[0] + 1, callee, ", ".join(_node_text(sn, src) for sn in size_nodes), all_idents, has_growth))
        profiles[fn] = {"subscript_idents": subscript_idents, "calls": calls, "body": _node_text(fn_node, src)}
    return profiles


def detect_allocation_growth_regression(
    base_c: str,
    patched_c: str,
    filename: str = "target.c",
) -> list[dict[str, object]]:
    """Flag modified functions where malloc/calloc/realloc size gains an index/offset term."""
    base_prof = _fn_alloc_profiles(base_c)
    pat_prof = _fn_alloc_profiles(patched_c)
    findings: list[dict[str, object]] = []
    for fn, pdata in pat_prof.items():
        bdata = base_prof.get(fn)
        if bdata is not None and bdata["body"] == pdata["body"]:
            continue
        base_idents: set[str] = set()
        if bdata is not None:
            for _, _, _, ids, _ in bdata["calls"]:  # type: ignore[attr-defined]
                base_idents |= ids
        sub_idents: set[str] = pdata["subscript_idents"]  # type: ignore[assignment]
        for line, callee, size_expr, pat_idents, has_growth in pdata["calls"]:  # type: ignore[attr-defined]
            if not has_growth:
                continue
            gained = pat_idents - base_idents
            offset_terms = sorted(ident for ident in gained if ident in sub_idents or _OFFSET_NAME_RE.search(ident))
            if offset_terms:
                findings.append(
                    {
                        "file": filename,
                        "function": fn,
                        "line": line,
                        "allocator": callee,
                        "gained_terms": offset_terms,
                        "size_expr": size_expr,
                        "message": (
                            f"{fn}(): {callee}({size_expr}) expands allocation size with "
                            f"index/offset term(s): {', '.join(offset_terms)}"
                        ),
                    }
                )
    return findings


def analyze_ast_regression(
    base_c: str,
    patched_c: str,
    filename: str = "target.c",
) -> dict[str, list[LeakFinding]]:
    """Analyze changed functions between base_c and patched_c and classify findings.

    Separates newly introduced regressions in modified functions from pre-existing findings.
    AST findings are static diagnostics until corroborated dynamically.
    """
    base_bodies = _function_bodies_by_name(base_c)
    patched_bodies = _function_bodies_by_name(patched_c)
    changed_fns = {
        fn
        for fn, body in patched_bodies.items()
        if base_bodies.get(fn) != body
    }

    base_keys = {(f.function, f.variable, f.allocator) for f in scan_c_source(base_c, filename)}
    patched_findings = scan_c_source(patched_c, filename)

    new_regressions: list[LeakFinding] = []
    preexisting: list[LeakFinding] = []
    for f in patched_findings:
        key = (f.function, f.variable, f.allocator)
        if key not in base_keys and (not changed_fns or f.function in changed_fns):
            new_regressions.append(
                LeakFinding(
                    file=f.file,
                    function=f.function,
                    line=f.line,
                    variable=f.variable,
                    allocator=f.allocator,
                    status="newly_introduced_regression",
                    confirmed=False,
                    reason=f.reason or f"new unfreed early return in modified {f.function}()",
                )
            )
        else:
            preexisting.append(
                LeakFinding(
                    file=f.file,
                    function=f.function,
                    line=f.line,
                    variable=f.variable,
                    allocator=f.allocator,
                    status="existing_issue",
                    confirmed=False,
                    reason=f.reason or f"pre-existing finding in {f.function}()",
                )
            )
    return {
        "changed_functions": sorted(changed_fns),  # type: ignore[dict-item]
        "new_regressions": new_regressions,
        "preexisting": preexisting,
    }


def changed_lines_from_texts(base_c: str, patched_c: str) -> list[int]:
    """Return 1-based line numbers in patched_c touched vs base_c."""
    sm = difflib.SequenceMatcher(None, base_c.splitlines(), patched_c.splitlines())
    lines: list[int] = []
    for tag, _i1, _i2, j1, j2 in sm.get_opcodes():
        if tag != "equal":
            lines.extend(range(j1 + 1, j2 + 1))
    return lines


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
    ap.add_argument("--diff-against", type=Path, default=None, help="Optional base C file for regression diff.")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    if args.diff_against is not None and args.target.is_file():
        res = analyze_ast_regression(
            args.diff_against.read_text(encoding="utf-8", errors="replace"),
            args.target.read_text(encoding="utf-8", errors="replace"),
            str(args.target),
        )
        findings = res["new_regressions"]
    else:
        findings = scan_path(args.target)
    if args.json:
        print(json.dumps([f.to_dict() for f in findings], indent=2))
    else:
        for f in findings:
            print(f"{f.file}:{f.line}: [{f.status}] {f.function}: potential leak of '{f.variable}' ({f.allocator})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
