# Copyright 2026 Insomniac-VibeLabs
# Author: Stephan Busch
# SPDX-License-Identifier: Apache-2.0
"""
Two-Key: Path A, the deterministic Policy VM
===================================================
A tiny stack machine that evaluates the principal's hard constraints.
The constitution's hard rules are compiled ahead of time into bytecode.
At decision time the VM only loads fields of a *normalized* action record
(see action.py). It never interprets natural language.

Changes from the original prototype (see CHANGES.md):
- Each rule compiles to a block that ends in ASSERT <rule label>. The first
  failing rule is reported as the deny reason.
- The compiler is strict. Unknown rule types, unknown deny_if keys, typos,
  wrong value types, and empty constitutions are rejected (fail closed).
- Any runtime fault (type error, stack underflow, bad opcode, step limit)
  becomes an explicit deny with a reason. It never becomes an allow.
- The step limit is configurable and checked at compile time.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from enum import IntEnum
from typing import Any, Iterable, Mapping

from .action import DATA_CLASSES, LOADABLE_FIELDS, Action, canon_str
from .agent_meta import exception_ledger_error
from .fields import FieldError, path_inside, validate_condition

DEFAULT_MAX_STEPS = 4096


class Op(IntEnum):
    PUSH = 1
    LOAD = 2          # load a field from the normalized action
    EQ = 3
    NEQ = 4
    LT = 5
    LTE = 6
    GT = 7
    GTE = 8
    AND = 9
    OR = 10
    NOT = 11
    IN = 12           # needle in haystack(list)
    CONTAINS = 13     # haystack(list/str) contains needle
    HALT = 14
    FAIL = 15
    PASS = 16
    ASSERT = 17       # pop bool; if False -> deny with label arg
    LOAD_FIELD = 18   # load a custom field derived from the argument bytes (never Action.raw)
    UNDER = 19        # cleaned path is the folder or inside it, whole segment by segment (fields.path_inside)


class ConstitutionError(ValueError):
    """Hard-rule set is invalid. Such a constitution must not be loaded."""


class VMFault(RuntimeError):
    pass


@dataclass(frozen=True)
class VMResult:
    allowed: bool
    reason: str
    steps: int
    denied_by: str | None = None   # label of the rule that denied, if any


def _num(a: Any) -> float:
    if isinstance(a, bool) or not isinstance(a, (int, float)) or math.isnan(float(a)):
        raise VMFault(f"non-numeric operand {a!r}")
    return float(a)


def _under(path: Any, folder: Any) -> bool:
    if not isinstance(path, str) or not isinstance(folder, str):
        raise VMFault("UNDER on a non-string")
    return path_inside(path, folder)


class PolicyVM:
    """Deterministic interpreter. Same bytecode + same action => same result."""

    def __init__(self, bytecode: list[tuple], max_steps: int = DEFAULT_MAX_STEPS):
        if max_steps < 1:
            raise ValueError("max_steps must be >= 1")
        self.bytecode = [tuple(i) for i in bytecode]
        self.max_steps = max_steps

    def eval(self, action: Action) -> VMResult:
        steps = 0
        try:
            stack: list[Any] = []
            for instr in self.bytecode:
                steps += 1
                if steps > self.max_steps:
                    return VMResult(False, "resource_limit", steps, "vm")
                op, *args = instr
                outcome = _execute(op, args, stack, action)
                if outcome is _HALT:
                    break
                if outcome is not None:
                    allowed, reason, label = outcome
                    return VMResult(allowed, reason, steps, label)
            # Fell off the end or HALT without PASS: fail closed.
            return VMResult(False, "no_pass", steps, "vm")
        except VMFault as e:
            return VMResult(False, f"vm_fault:{exception_ledger_error(e)}", steps, "vm")
        except Exception as e:  # defensive: any interpreter bug is a deny
            return VMResult(False, f"vm_fault:{exception_ledger_error(e)}", steps, "vm")


_HALT = object()


def _pop(stack: list) -> Any:
    if not stack:
        raise VMFault("stack underflow")
    return stack.pop()


def _execute(op: Any, args: list, stack: list, action: Action) -> Any:
    """Run one instruction. Returns None to go on, ``_HALT`` to stop, or ``(allowed, reason, label)`` to end."""
    if _load(op, args, stack, action) or _compare(op, stack) or _logic(op, stack) or _membership(op, stack):
        return None
    return _control(op, args, stack)


def _load(op: Any, args: list, stack: list, action: Action) -> bool:
    if op == Op.PUSH:
        stack.append(args[0])
    elif op == Op.LOAD:
        if args[0] not in LOADABLE_FIELDS:
            raise VMFault("LOAD of a name that is not a built-in field")
        stack.append(action.field_value(args[0]))
    elif op == Op.LOAD_FIELD:
        fields = getattr(action, "fields", None)
        if not isinstance(fields, Mapping) or args[0] not in fields:
            raise VMFault("LOAD_FIELD of a field with no derived value")
        stack.append(fields[args[0]])
    else:
        return False
    return True


def _compare(op: Any, stack: list) -> bool:
    if op in (Op.EQ, Op.NEQ):
        b, a = _pop(stack), _pop(stack)
        stack.append((a == b) if op == Op.EQ else (a != b))
    elif op in (Op.LT, Op.LTE, Op.GT, Op.GTE):
        b, a = _num(_pop(stack)), _num(_pop(stack))
        stack.append({Op.LT: a < b, Op.LTE: a <= b, Op.GT: a > b, Op.GTE: a >= b}[op])
    else:
        return False
    return True


def _logic(op: Any, stack: list) -> bool:
    if op in (Op.AND, Op.OR):
        b, a = _pop(stack), _pop(stack)
        if not isinstance(a, bool) or not isinstance(b, bool):
            raise VMFault("AND/OR on non-boolean")
        stack.append((a and b) if op == Op.AND else (a or b))
    elif op == Op.NOT:
        a = _pop(stack)
        if not isinstance(a, bool):
            raise VMFault("NOT on non-boolean")
        stack.append(not a)
    else:
        return False
    return True


def _membership(op: Any, stack: list) -> bool:
    if op == Op.IN:
        hay, needle = _pop(stack), _pop(stack)
        if not isinstance(hay, (list, tuple)):
            raise VMFault("IN haystack is not a list")
        # A tuple needle is only data_class's parts (Action.field_value): any part matches.
        stack.append(any(n in hay for n in needle) if isinstance(needle, tuple) else needle in hay)
    elif op == Op.UNDER:
        folder, path = _pop(stack), _pop(stack)
        stack.append(_under(path, folder))
    elif op == Op.CONTAINS:
        needle, hay = _pop(stack), _pop(stack)
        if not isinstance(hay, (list, tuple, str)):
            raise VMFault("CONTAINS haystack is not a list/str")
        stack.append(needle in hay)
    else:
        return False
    return True


def _control(op: Any, args: list, stack: list) -> Any:
    if op == Op.ASSERT:
        v = _pop(stack)
        if not isinstance(v, bool):
            raise VMFault("ASSERT on non-boolean")
        if v:
            return None
        label = str(args[0]) if args else "assert"
        return False, f"rule_denied:{label}", label
    if op == Op.FAIL:
        label = str(args[0]) if args else "fail"
        return False, f"rule_denied:{label}", label
    if op == Op.PASS:
        return True, "pass", None
    if op == Op.HALT:
        return _HALT
    raise VMFault(f"unknown opcode {op!r}")


# ---------------------------------------------------------------------------
# Compiler
# ---------------------------------------------------------------------------

RULE_TYPES = ("allow_only_tools", "deny_counterparties", "deny_if", "deny_if_irreversible_over", "deny_if_fields")
DENY_IF_KEYS = ("tool", "amount_usd_gt", "data_class_in", "irreversible")
RULE_META_KEYS = ("id",)


def _nonneg_number(v: Any, where: str) -> float:
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        raise ConstitutionError(f"{where}: expected a number")
    f = float(v)
    if math.isnan(f) or math.isinf(f) or f < 0:
        raise ConstitutionError(f"{where}: must be a finite number >= 0")
    return f


def _str_list(v: Any, where: str, *, allow_empty: bool = False) -> list[str]:
    if not isinstance(v, list) or any(not isinstance(x, str) for x in v):
        raise ConstitutionError(f"{where}: expected a list of strings")
    out = [x.strip().casefold() for x in v]
    if any(not x for x in out):
        raise ConstitutionError(f"{where}: empty string not allowed")
    if not out and not allow_empty:
        raise ConstitutionError(f"{where}: list must not be empty")
    return sorted(set(out))


def _rule_type_and_id(rule: Any, where: str) -> tuple[str, str]:
    """A rule's one type, and its id (given, or made from its place and type)."""
    if not isinstance(rule, Mapping):
        raise ConstitutionError(f"{where}: expected a mapping")
    keys = set(rule)
    types = keys & set(RULE_TYPES)
    extra = keys - set(RULE_TYPES) - set(RULE_META_KEYS)
    if extra:
        raise ConstitutionError(f"{where}: unknown key(s) {sorted(extra)}; allowed {list(RULE_TYPES)}")
    if len(types) != 1:
        raise ConstitutionError(f"{where}: exactly one rule type required, got {sorted(types)}")
    rtype = types.pop()
    rid = rule.get("id", f"{where}:{rtype}")
    if not isinstance(rid, str) or not rid.strip():
        raise ConstitutionError(f"{where}: id must be a non-empty string")
    return rtype, rid


def _rule_value(rtype: str, body: Any, where: str, fields: Mapping | None) -> Any:
    """The canonical body of one rule of type ``rtype``."""
    if rtype == "allow_only_tools":
        return _str_list(body, f"{where}.allow_only_tools")
    if rtype == "deny_counterparties":
        val = _str_list(body, f"{where}.deny_counterparties")
        if any(item.startswith("@") for item in val):
            # A block list is exact. A domain entry here would read as a party named "@x" and block nothing.
            raise ConstitutionError(f"{where}.deny_counterparties: @domain entries are only for a tool "
                                    "spec's allow list; list each blocked party")
        return val
    if rtype == "deny_if_irreversible_over":
        return _nonneg_number(body, f"{where}.deny_if_irreversible_over")
    if rtype == "deny_if_fields":
        try:
            return validate_condition(body, fields or {}, f"{where}.deny_if_fields")
        except FieldError as e:
            raise ConstitutionError(str(e)) from None
    return _deny_if_value(body, where)


def _deny_if_value(body: Any, where: str) -> dict:
    """The canonical body of a ``deny_if`` rule."""
    if not isinstance(body, Mapping) or not body:
        raise ConstitutionError(f"{where}.deny_if: expected a non-empty mapping")
    bad = set(body) - set(DENY_IF_KEYS)
    if bad:
        raise ConstitutionError(f"{where}.deny_if: unknown key(s) {sorted(bad)}; allowed {list(DENY_IF_KEYS)}")
    val: dict = {}
    if "tool" in body:
        if not isinstance(body["tool"], str) or not body["tool"].strip():
            raise ConstitutionError(f"{where}.deny_if.tool: expected non-empty string")
        val["tool"] = canon_str(body["tool"], "tool")
    if "amount_usd_gt" in body:
        val["amount_usd_gt"] = _nonneg_number(body["amount_usd_gt"], f"{where}.deny_if.amount_usd_gt")
    if "data_class_in" in body:
        dcs = _str_list(body["data_class_in"], f"{where}.deny_if.data_class_in")
        badc = [d for d in dcs if d not in DATA_CLASSES]
        if badc:
            raise ConstitutionError(f"{where}.deny_if.data_class_in: unknown class(es) {badc}")
        val["data_class_in"] = dcs
    if "irreversible" in body:
        if not isinstance(body["irreversible"], bool):
            raise ConstitutionError(f"{where}.deny_if.irreversible: expected boolean")
        val["irreversible"] = body["irreversible"]
    return val


def validate_rules(rules: Any, *, require_allow_list: bool = True, fields: Mapping | None = None) -> list[dict]:
    """Validate and canonicalize a hard-rule list. Raises ConstitutionError.

    ``fields`` is the canonical custom-field registry (fields.py). A ``deny_if_fields`` rule may name
    only fields declared there, with literals of the field's type.
    """
    if not isinstance(rules, list):
        raise ConstitutionError("hard rules must be a list")
    if not rules:
        raise ConstitutionError("empty constitution: at least one hard rule is required")
    out: list[dict] = []
    seen_ids: set[str] = set()
    for i, rule in enumerate(rules):
        where = f"rule[{i}]"
        rtype, rid = _rule_type_and_id(rule, where)
        if rid in seen_ids:
            raise ConstitutionError(f"{where}: duplicate id {rid!r}")
        seen_ids.add(rid)
        out.append({"id": rid, rtype: _rule_value(rtype, rule[rtype], where, fields)})
    if require_allow_list and not any("allow_only_tools" in r for r in out):
        raise ConstitutionError(
            "no allow_only_tools rule: an allow-list is required so unknown tools fail closed "
            "(pass require_allow_list=False to override)"
        )
    return out


_FIELD_OPS = {"eq": Op.EQ, "neq": Op.NEQ, "gt": Op.GT, "gte": Op.GTE, "lt": Op.LT, "lte": Op.LTE}


def _compile_field_condition(name: str, op_name: str, lit: Any) -> list[tuple]:
    """One condition: LOAD_FIELD, PUSH, compare. ``not_in`` is IN then NOT; ``not_under`` is UNDER then NOT."""
    part: list[tuple] = [(Op.LOAD_FIELD, name), (Op.PUSH, lit)]
    if op_name in ("in", "not_in", "under", "not_under"):
        part.append((Op.UNDER,) if op_name in ("under", "not_under") else (Op.IN,))
        if op_name.startswith("not_"):
            part.append((Op.NOT,))
    else:
        part.append((_FIELD_OPS[op_name],))
    return part


def _compile_field_rule(body: Mapping) -> list[tuple]:
    """A deny_if_fields block: allowed iff NOT(every condition holds). Custom fields load with LOAD_FIELD only."""
    out: list[tuple] = []
    conditions = [(name, op_name) for name in sorted(body) for op_name in sorted(body[name])]
    for j, (name, op_name) in enumerate(conditions):
        out += _compile_field_condition(name, op_name, body[name][op_name])
        if j:
            out.append((Op.AND,))
    out.append((Op.NOT,))
    return out


def _compile_rule(rule: Mapping) -> list[tuple]:
    """One canonical rule's bytecode, up to (not including) its ASSERT: true when the rule allows the call."""
    if "allow_only_tools" in rule:
        return [(Op.LOAD, "tool"), (Op.PUSH, rule["allow_only_tools"]), (Op.IN,)]
    if "deny_counterparties" in rule:
        return [(Op.LOAD, "counterparty"), (Op.PUSH, rule["deny_counterparties"]), (Op.IN,), (Op.NOT,)]
    if "deny_if_fields" in rule:
        return _compile_field_rule(rule["deny_if_fields"])
    if "deny_if_irreversible_over" in rule:
        # allowed iff (not irreversible) OR (amount <= limit)
        return [(Op.LOAD, "irreversible"), (Op.NOT,),
                (Op.LOAD, "amount_usd"), (Op.PUSH, rule["deny_if_irreversible_over"]), (Op.LTE,),
                (Op.OR,)]
    return _compile_deny_if(rule["deny_if"])


def _compile_deny_if(cond: Mapping) -> list[tuple]:
    """A deny_if block: allowed iff NOT(every condition holds)."""
    parts: list[list[tuple]] = []
    if "tool" in cond:
        parts.append([(Op.LOAD, "tool"), (Op.PUSH, cond["tool"]), (Op.EQ,)])
    if "amount_usd_gt" in cond:
        parts.append([(Op.LOAD, "amount_usd"), (Op.PUSH, cond["amount_usd_gt"]), (Op.GT,)])
    if "data_class_in" in cond:
        parts.append([(Op.LOAD, "data_class"), (Op.PUSH, cond["data_class_in"]), (Op.IN,)])
    if "irreversible" in cond:
        parts.append([(Op.LOAD, "irreversible"), (Op.PUSH, cond["irreversible"]), (Op.EQ,)])
    out: list[tuple] = []
    for j, p in enumerate(parts):
        out += p
        if j:
            out.append((Op.AND,))
    out.append((Op.NOT,))  # rule passes iff NOT(all conditions)
    return out


def compile_constitution(
    rules: Iterable[Mapping] | list,
    *,
    max_steps: int = DEFAULT_MAX_STEPS,
    require_allow_list: bool = True,
    fields: Mapping | None = None,
) -> list[tuple]:
    """Compile validated hard rules to bytecode. Raises ConstitutionError."""
    canon = validate_rules(list(rules) if not isinstance(rules, list) else rules,
                           require_allow_list=require_allow_list, fields=fields)
    bc: list[tuple] = []
    for rule in canon:
        bc += _compile_rule(rule)
        bc.append((Op.ASSERT, rule["id"]))
    bc.append((Op.PASS,))
    if len(bc) > max_steps:
        raise ConstitutionError(
            f"compiled program has {len(bc)} instructions, exceeding max_steps={max_steps}"
        )
    return bc
