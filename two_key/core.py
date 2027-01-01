# Copyright 2026 Insomniac-VibeLabs
# Author: Stephan Busch
# SPDX-License-Identifier: Apache-2.0
"""Two-Key: a tool call runs only if Path A and Path B both allow.

``authorize_from_agent`` runs both paths once the call is well-formed and within limits,
and does not execute tools. A malformed or oversized call is an early deny before either path.
Hosting (local or cloud) is recorded and never treated as trust.

``TwoKey`` refuses to start (``TwoKeyConfigError``) with no judge, with no
Path B deadline, with duplicate judge ids, without an operator declaration
of the monitored agent (``monitored_agent_required:``), or when a judge
holds the monitored agent's credential (the same API token, or the same
username and password) at any address, sent or not, or when neither side
sends a credential on one address (``judge_matches_agent:``; see identity.py).
"""

from __future__ import annotations

import os
import sys
import threading
import time
from dataclasses import dataclass, asdict, field, replace
from typing import Any, Mapping

from .action import Action, ActionValidationError, normalize_action
from .audit import identities_digest, policy_digest
from .canonical import (MAX_INPUT_DEPTH, EncodingError, OversizeError, canonical_bytes, canonical_hash, digest_hex,
                        to_plain)
from .agents import MAX_PROPOSAL_TEXT_CHARS, AgentConfigError, AgentDeclined, parse_proposal, tool_vocabulary
from .agent_meta import (AgentMetadataError, REASON_LEDGER_BODY, cap_ledger_text, check_agent_meta_field,
                         ledger_agent_record, normalize_origin, type_tag)
from .capability import (CapabilityIssuer, CapabilityKeyError, capability_key_fingerprint, open_capability_key,
                         valid_ttl)
from .compiler import CompiledConstitution, compile_both
from .constitution import Constitution, ConstitutionError, verify_signed
from .identity import (AgentDeclaration, IdentityError, PASSWORD_FINGERPRINT_ALG, SeparationReport, check_separation,
                       configured_agent_identity, configured_agent_secrets, fingerprint_key_id, judge_identity)
from .derive import (MAX_ACTION_BYTES, MAX_ARGS_BYTES, DeriveError, args_size, args_too_large, blocked_from_rules, canonical_too_large,
                     derive, disagreement, disallowed_party, dropped_keys, form_for, project_arguments, size_record)
from .fields import defaults as field_defaults
from .gateway import ToolGateway, mark_two_key_ledger
from . import history as judge_history
from .history import HistoryIndex, format_time, shown_parties, subject_record
from .keys import is_hybrid
from .ledger import LedgerError
from .policy_vm import PolicyVM
from .quorum import (QuorumPolicy, agent_makers, ballot_records, check_judge_set, convene, lone_judge_warning,
                     other_maker, unmeetable_floor)
from .roster import tool_allows
from .scan import CLIENT_BUDGET_SECONDS, FileDeniedError, Outcome, ScanConfigError, Scanner
from .siem import RefusedTokens, SiemConfig, start_delivery as start_siem
from .toolcheck import StampSigner, ToolCheckError, checked, open_stamp_key, tool_args_hash
from .writable import WritablePathsError, check as check_writable, report as report_writable, resolve_mode


class TwoKeyConfigError(ValueError):
    """Two-Key refuses to start with this configuration."""


def _checked_args_hash(spec, arguments, derived) -> str | None:
    """For a tool with the tool check on (#28), the hash of the arguments as the tool will receive them."""
    if checked(spec) is None:
        return None
    return tool_args_hash(project_arguments(spec, arguments, dict(derived.fields)))


KEYS_UPGRADE_NEEDED = ("keys_upgrade_needed: the principal key is a 0.8.0 Ed25519 key, and 0.9.0 signs with hybrid "
                       "Ed25519 + ML-DSA-65 keys only; upgrade the deployment first (two-key keys upgrade --key KEY "
                       "--ledger DIR --constitution FILE, or two_key.upgrade.open_upgraded; docs/UPGRADING.md)")


NUL_ALLOW = "allow"
_TOOL_ARGS_ARE = "tool args are"


def nul_allowed(spec) -> bool:
    """Whether the tool's signed spec lets a NUL through in its arguments (run 14 Z5, off by default)."""
    return isinstance(spec, Mapping) and spec.get("nul_in_arguments") == NUL_ALLOW


def args_text_problem(value: Any, *, nul_allowed: bool = False) -> str | None:
    """``text_not_unicode`` when a string (a key or a value) holds a lone surrogate, ``nul_in_arguments`` when one
    holds a NUL that the spec does not allow, else None. ``value`` is already plain and depth-bounded."""
    stack, nul = [value], False
    while stack:
        item = stack.pop()
        if isinstance(item, Mapping):
            stack.extend(item.keys())
            stack.extend(item.values())
        elif isinstance(item, (list, tuple)):
            stack.extend(item)
        elif isinstance(item, str):
            try:
                item.encode("utf-8")
            except UnicodeEncodeError:
                return "text_not_unicode"
            nul = nul or "\x00" in item
    return "nul_in_arguments" if nul and not nul_allowed else None


def _require_hybrid(public_key) -> None:
    """The library route has no first start to upgrade at: a 0.8.0 key is refused, never run on Ed25519 alone."""
    if not is_hybrid(public_key):
        raise TwoKeyConfigError(KEYS_UPGRADE_NEEDED)


def state_entries(ledger) -> list:
    """The entries a start-up check reads: ``Ledger.state_entries`` (the active segment and what each rollover
    carried), or every entry of a ledger-like object without it."""
    pick = getattr(ledger, "state_entries", None)
    return pick() if callable(pick) else list(getattr(ledger, "entries", ()))


def _history_start(ledger, now: float, window_days: int) -> int:
    """Where the judge history index starts reading: 0, or after a rollover the first archive sealed within the
    window (the active segment when none is)."""
    start = getattr(ledger, "segment_start", int)()
    if not start:
        return 0
    horizon = now - window_days * 86400
    for meta in reversed(ledger.catalogue()):
        if meta["sealed_at"] < horizon:
            break
        start = meta["first_seq"]
    return start


def _pinned_stamp_key(ledger) -> str | None:
    """The stamp key fingerprint the last ``constitution_loaded`` or ``keys_upgraded`` entry that records one pins
    (#28), or None."""
    for entry in reversed(state_entries(ledger)):
        if entry.kind in ("constitution_loaded", "keys_upgraded") and entry.body.get("stamp_key_fingerprint"):
            return entry.body["stamp_key_fingerprint"]
    return None


# The start-up note that no content scanner is configured is said once per process, not once per TwoKey.
_no_scanner_noted = threading.Event()


def resolve_facts(resolver: Any, tool: Any, arguments: Any) -> Mapping[str, Any] | None:
    """``resolver(tool, copy of arguments)``. Any failure supplies no facts; the type goes to stderr only."""
    try:
        copy = to_plain(arguments, max_depth=MAX_INPUT_DEPTH, what=_TOOL_ARGS_ARE, max_items=MAX_ARGS_BYTES // 2)
        return resolver(tool, copy)
    except Exception as e:      # trusted code that failed: the call denies on the missing fact, never runs
        print(f"two-key: fact resolver failed: {type_tag(e)}", file=sys.stderr)
        return None


_DERIVE_DENIALS = {"amount_mismatch", "counterparty_mismatch", "irreversible_mismatch"}


def _unmeasured(name: str) -> dict:
    """The ledger record for an input that stopped copying past its cap: no size or digest was computed."""
    return {f"{name}_size": -1, f"{name}_digest": None, f"{name}_omitted": True}


# Why a judge history summary could not be built (judge_history_failed.error_class): a fixed set, never the
# exception's text.
HISTORY_ERRORS = {LedgerError: "ledger_error", RecursionError: "too_deep", MemoryError: "out_of_memory",
                  EncodingError: "encoding_error"}


def _history_error(exc: BaseException) -> str:
    for kind, name in HISTORY_ERRORS.items():
        if isinstance(exc, kind):
            return name
    return "build_error"


def _derive_deny(reason: str | None) -> bool:
    return bool(reason) and (reason.startswith("derive_failed:") or reason in _DERIVE_DENIALS)


@dataclass
class Decision:
    allowed: bool
    reason: str
    token: str | None
    path_a: dict
    path_b: dict
    ledger_size: int
    agent: dict | None = None

    @property
    def token_jti(self) -> str | None:
        """The token id, read from the token body (not verified here; the gateway verifies)."""
        if not self.token:
            return None
        try:
            import base64
            from .strict import loads_json
            body = self.token.split(".")[1]
            return loads_json(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))["jti"]
        except Exception:
            return None

    @property
    def token_digest(self) -> str | None:
        """``capability_issued.token_hash`` in the ledger. Safe to print; it cannot be redeemed."""
        return canonical_hash(self.token) if self.token else None

    def to_record(self) -> dict:
        """A printable record. The bearer token is replaced by its jti and digest; use ``.token``."""
        rec = asdict(self)
        rec.pop("token")
        rec["token_jti"], rec["token_digest"] = self.token_jti, self.token_digest
        return rec


def _serial_history(ledger) -> tuple[str | None, int | None, set]:
    """From the ledger's ``constitution_loaded`` entries: the digest it last ran, the highest serial it has run
    (None if none had a serial), and every digest it ran under that serial."""
    last_digest, top, top_digests = None, None, set()
    for entry in state_entries(ledger):
        if entry.kind != "constitution_loaded":
            continue
        last_digest = entry.body.get("digest")
        serial = entry.body.get("serial")
        if not isinstance(serial, int) or isinstance(serial, bool):
            continue
        if top is None or serial > top:
            top, top_digests = serial, set()
        if serial == top:
            top_digests.add(entry.body.get("digest"))
    return last_digest, top, top_digests


def check_constitution_order(ledger, constitution: Constitution) -> str | None:
    """Refuse a constitution older than one this ledger has run; return the digest the ledger last ran, if any.

    The order is the principal's signed ``serial`` (live run 9x, C44: an older constitution signed with the same
    key, put back). Once a ledger has run a constitution with a serial, a lower serial is refused
    (``constitution_rollback``), the same serial with other bytes is refused (``constitution_serial_reused``),
    and a constitution with no serial is refused (``constitution_serial_missing``). A ledger that has never run
    one with a serial accepts any; there is no setting that turns the check off. To go back to older rules, sign
    them again with a higher serial.
    """
    last_digest, top, top_digests = _serial_history(ledger)
    if top is None:
        return last_digest
    serial = constitution.serial
    if serial is None:
        raise TwoKeyConfigError(f"constitution_serial_missing: this ledger has run serial {top}; a constitution "
                                "without a serial could be an older one. Sign it with a serial above "
                                f"{top} (docs/SETTINGS.md, serial)")
    if serial < top:
        raise TwoKeyConfigError(f"constitution_rollback: this constitution is serial {serial}, and this ledger has "
                                f"run serial {top}. To go back to older rules, sign them again with a serial above "
                                f"{top}")
    if serial == top and constitution.digest not in top_digests:
        raise TwoKeyConfigError(f"constitution_serial_reused: this ledger has run another constitution as serial "
                                f"{serial}; sign this one with a serial above {top}")
    return last_digest


@dataclass
class _Call:
    """One authorize call's state between its steps (``TwoKey._authorize``)."""
    origin: str
    agent: dict | None
    claim: Any = None
    normalized: Any = None
    arguments: Any = None
    frozen_digest: str | None = None
    proposal: Any = None
    facts: Any = None
    facts_error: str | None = None
    spec: Any = None
    form: dict | None = None
    claimed_data_class: Any = None
    deny_reason: str | None = None
    scanned: Any = None                        # the scan Outcome, when the tool's files were scanned
    scanner_change: Any = None                 # (kind, body) when the scanner's identity changed
    tool_args_digest: str | None = None        # a checked tool's token binds what the tool receives (#28)
    # What the judge history and the decision's subject may show of this call (history.py): signed values only.
    shown: list = field(default_factory=list)
    amount_seen: float | None = None


class _BoundedWriter:
    """Appends bounded entries, and remembers whether any had its body omitted."""

    def __init__(self, ledger):
        self.ledger = ledger
        self.body_omitted = False

    def __call__(self, kind: str, body: dict):
        entry = self.ledger.append_bounded(kind, body)
        if entry.body.get("body_omitted"):
            self.body_omitted = True
        return entry


def _deployment_options(deployment: Any) -> DeploymentOptions:
    if deployment is None:
        return DeploymentOptions()
    if not isinstance(deployment, DeploymentOptions):
        raise TwoKeyConfigError(f"deployment: expected DeploymentOptions, got {type(deployment).__name__}")
    return deployment


def _skipped_path_b(reason: str) -> dict:
    return {"passed": False, "reason": reason, "yes": 0, "no": 0, "abstain": 0, "skipped": True, "ballots": []}


@dataclass(frozen=True)
class DeploymentOptions:
    """The settings a deployment gives ``TwoKey`` from its settings file (the MCP proxy fills them from
    ``two-key.yaml``; a library integration sets the ones it needs). Each field has the name of that setting.

    ``check_paths``: more paths for the start-up writable-path check (paths, or ``(path, "file" | "folder")``
    pairs, such as the integration's own settings). ``on_writable_paths``: ``"warn"`` (the default) or
    ``"refuse"``. ``unanswered_hold``: hold a checked tool that keeps leaving calls unanswered (the gateway).
    ``known_agent_ids``: more agent ids a judge may see by name in the history.
    """
    check_paths: Any = ()
    on_writable_paths: str | None = None
    unanswered_hold: bool = False
    known_agent_ids: Any = ()


class TwoKey:
    def __init__(self, ledger, public_key, constitution: Constitution, judges: list, *,
                 private_key=None, quorum: QuorumPolicy | None = None, ttl_seconds: int = 120,
                 allow_test_doubles: bool = False, clock=None, monitored_agent: Any = None,
                 scanner: Scanner | None = None, siem: Any = None, deployment: DeploymentOptions | None = None):
        deployment = _deployment_options(deployment)
        if not allow_test_doubles and any(getattr(j, "is_test_double", False) for j in judges):
            raise ValueError("test-double judges refused; pass allow_test_doubles=True only for offline tests")
        _require_hybrid(public_key)
        if not constitution.specs_enforced:
            raise ConstitutionError("tool_specs required")
        self.ledger = ledger
        self.public_key = public_key
        self.private_key = private_key
        self.constitution = constitution
        # Before anything is written: a constitution older than one this ledger has run is refused (run 9x, C44).
        self._previous_digest = check_constitution_order(ledger, constitution)
        self.compiled: CompiledConstitution = compile_both(
            constitution.prose, constitution.hard_rules, constitution.tool_specs,
            specs_enforced=True, fields=constitution.fields,
            agents=constitution.document["signed"].get("agents"))
        self.vm = PolicyVM(self.compiled.bytecode)
        self.judges = list(judges)
        self._check_judges_and_quorum(quorum, deployment.unanswered_hold)
        self._check_writable(deployment.on_writable_paths, deployment.check_paths)
        self.scanner = self._check_scanner(scanner)
        self.siem = self._check_siem(siem)
        self.delivery = None
        self.refused_tokens = None
        self.agent_lock_fd: int | None = None     # a proxy's one-proxy-per-agent lock (mcp_proxy/core.py)
        self._warn_at_start()
        # Judge != monitored agent, from operator configuration only (identity.py): refused on the agent's
        # credential at any address, or keyless on the agent's keyless address; likely accidents are warned on
        # stderr and recorded below.
        self.separation = self._check_separation(monitored_agent, allow_test_doubles)
        # Judge diversity (opt-in): some judge must be from a maker no monitored agent uses (quorum.other_maker).
        self._agent_makers = agent_makers(self._agent_sources)
        self._require_other_maker()
        # The resolved identities are written once, in constitution_loaded; every decision entry
        # carries the digest of the policy in effect (policy_digest) and of those identities (identities_digest).
        sep = self.separation.to_record()
        self._identities_digest = identities_digest(sep)      # recomputable: two_key.audit
        sep = {**sep, "identities_digest": self._identities_digest,
               "credential_fingerprint": {"alg": "hmac-sha256", "password_alg": PASSWORD_FINGERPRINT_ALG,
                                          "key_id": fingerprint_key_id(self._fp_key),
                                          "input": "every credential a side holds, sent or not, with surrounding "
                                                   "whitespace stripped; PBKDF2-HMAC-SHA256 for a secret that "
                                                   "contains ':' (a username and password as one username:password "
                                                   "pair, or a token holding one), HMAC-SHA256 otherwise"}}
        # The full policy is in constitution_loaded (quorum_policy); each decision carries its digest.
        self._policy_digest = policy_digest(self.quorum.to_record())
        self._decision_context = {"policy_digest": self._policy_digest,
                                  "identities_digest": self._identities_digest}
        self._open_issuer(ledger, public_key, private_key, clock, ttl_seconds)
        # The tool check (#28): a stamp key only when a signed tool pins a receipt key, so a setup without one
        # makes no key and records exactly what it did before.
        self.stamp_signer = self._stamp_signer(ledger, private_key, clock)
        self._clock = clock
        self._now = clock or time.time
        # The supported deployment: the gateway runs in this process on this ledger object (#45).
        mark_two_key_ledger(ledger)
        ids = [getattr(a, "id", None) or getattr(a, "agent_id", None) for a in self._agent_sources]
        ids += [a.id for a in constitution.agents]      # the signed roster's agents are named to judges too
        # The agent ids a judge may see by name (D4); any other agent is "unnamed". Recorded in constitution_loaded.
        self._history_agent_ids = sorted({a for a in (*ids, *deployment.known_agent_ids) if isinstance(a, str) and a})
        with self.ledger.exclusive():
            self._record_loaded(constitution, sep)
            # The judge history index (history.py), built once from the ledger; each summary reads what was
            # added since. Episodes found in entries already on disk were ledgered when they were found.
            self._history = HistoryIndex(self.quorum.judge_history, self.compiled.tool_specs,
                                         blocked_from_rules(self.compiled.rules), self._history_agent_ids)
            # After a rollover, only the archives sealed inside the window are read (0.9.1); every decision's
            # history_basis says where the index began, so two-key audit --check-history starts there too.
            self._history_from = self._history.seen = _history_start(self.ledger, self._now(),
                                                                     self.quorum.judge_history.window_days)
            self._history.sync(self.ledger.entries)
        # Calls this process is still deciding, by (tool, counterparties), so a duplicate sent twice at once to
        # one proxy shows each copy to the other's judges as in_flight.
        self._in_flight: list[tuple[str, frozenset]] = []
        self._in_flight_lock = threading.Lock()
        self._flight = threading.local()
        self._start_siem()

    def _check_judges_and_quorum(self, quorum: QuorumPolicy | None, unanswered_hold: bool) -> None:
        if not self.judges:
            # Fail closed: with no judge, Path B can never turn its key.
            raise TwoKeyConfigError("no_judges: configure at least one Path B judge")
        judge_ids = [getattr(j, "judge_id", None) for j in self.judges]
        if any(not isinstance(i, str) or not i for i in judge_ids) or len(set(judge_ids)) != len(judge_ids):
            # Ballots are matched to judges by id; a shared id lets one judge's ballot stand in for another's.
            raise TwoKeyConfigError("duplicate_judge_id: judge ids must be unique, non-empty strings")
        self.quorum = (quorum or QuorumPolicy()).resolved(len(self.judges))
        # Hold a checked tool that keeps leaving calls unanswered (gateway.py); the gateway adds high_assurance,
        # which always holds.
        self.unanswered_hold = unanswered_hold
        unmeetable = unmeetable_floor(self.judges, self.quorum)
        if unmeetable:
            # Never met: every authorize would deny, after sending the call to every judge (#54).
            raise TwoKeyConfigError(f"{unmeetable}: the quorum policy (required_yes={self.quorum.required_yes}, "
                                    f"min_responding={self.quorum.effective_min_responding}, min_distinct_providers="
                                    f"{self.quorum.min_distinct_providers}) cannot be met by these judges")
        if self.quorum.timeout_seconds is None:
            # Fail closed on a hung judge: every round ends by the deadline, and a late judge abstains.
            raise TwoKeyConfigError("Path B needs a hard deadline: quorum timeout_seconds must be a positive "
                                    "number, not None")
        check_judge_set(self.judges, self.quorum)

    def _warn_at_start(self) -> None:
        lone = lone_judge_warning(self.judges, self.quorum)
        if lone:      # allowed, and recorded in quorum_policy; said once, so the operator sees it (run 6x, X03)
            print(f"two-key: WARNING: {lone}", file=sys.stderr)
        for line in self.quorum.judge_history.less_than_default():
            # Allowed, also under high_assurance, and recorded in quorum_policy (D2); said once at start.
            print(f"two-key: WARNING: quorum.judge_history {line}", file=sys.stderr)

    def _require_other_maker(self) -> None:
        if self.quorum.require_other_maker and not any(other_maker(j, self._agent_makers) for j in self.judges):
            raise TwoKeyConfigError("judge_diversity_unmet: quorum.require_other_maker needs a judge whose model "
                                    f"maker is not the monitored agent's ({sorted(self._agent_makers) or 'unknown'}); "
                                    "add one, or set the judge's maker: label (docs/JUDGES_AND_QUORUM.md)")

    def _open_issuer(self, ledger, public_key, private_key, clock, ttl_seconds: int) -> None:
        try:
            valid_ttl(ttl_seconds)       # an int in 1..MAX_TTL_SECONDS (300); NaN, inf, floats refused
        except ValueError as e:
            raise TwoKeyConfigError(f"ttl_out_of_range: {e}") from None
        self.ttl_seconds = ttl_seconds
        # The minting key is not the principal key, and it is not given to the gateway.
        # max_ttl_seconds: verify() refuses any token that lives longer than this TwoKey's TTL.
        self.issuer = None
        if not private_key and self._has_capability_key(ledger):
            # Its constitution_loaded would pin no capability key. Once tokens exist (issued before it, or by a
            # keyed TwoKey still running), every later keyed start would refuse with capability_key_unpinned (#48).
            raise TwoKeyConfigError("keyless_start_refused: a TwoKey with private_key= has run on this ledger; a "
                                    "start without it would record no capability key and block later keyed "
                                    "starts. Pass private_key=")
        if private_key:
            try:
                cap_key = open_capability_key(ledger, public_key)
            except CapabilityKeyError as e:
                raise TwoKeyConfigError(str(e)) from e
            self.issuer = CapabilityIssuer(cap_key, clock=clock, max_ttl_seconds=ttl_seconds)

    def _stamp_signer(self, ledger, private_key, clock) -> StampSigner | None:
        """The gateway's stamp signer when a signed tool turns the tool check on (#28), else None."""
        if not private_key or not any(checked(spec) for spec in self.compiled.tool_specs.values()):
            return None
        try:
            return StampSigner(open_stamp_key(ledger, _pinned_stamp_key(ledger)), clock=clock)
        except ToolCheckError as e:
            raise TwoKeyConfigError(str(e)) from e

    def _record_loaded(self, constitution: Constitution, sep: dict) -> None:
        """Write ``constitution_loaded`` and its checkpoint. The caller holds the ledger's write lock, which read
        what other processes appended first: the order check runs again on that, so two proxies started at once
        on one ledger cannot both record the same serial with different rules (run 9y, S6c)."""
        self._previous_digest = check_constitution_order(self.ledger, constitution)
        self.ledger.append("constitution_loaded", {
            "digest": constitution.digest,
            "bytecode_hash": self.compiled.bytecode_hash,
            "nl_hash": self.compiled.nl_hash,
            "spec_hash": self.compiled.spec_hash,
            "quorum_policy": self.quorum.to_record(),
            "policy_digest": self._policy_digest,
            # The gateway pins this: a token key that is not this one does not redeem.
            "capability_key_fingerprint": (None if self.issuer is None
                                           else capability_key_fingerprint(self.issuer.public_key)),
            "judge_agent_separation": sep,
            # The deprecated opt-in (QuorumPolicy.allow_same_model_distinct_tenant), recorded as set. It lifts
            # nothing now, so the pairs list is always empty; both keys stay so the entry keeps its shape.
            "same_model_tenant_optin": self.quorum.allow_same_model_distinct_tenant,
            "same_model_tenant_optin_pairs": list(self.separation.tenant_optin_pairs),
            # The agent ids the judge history may name (0.8.0); for two_key.audit's rebuild of each summary.
            "history_agent_ids": self._history_agent_ids,
            # Present only with a content scanner, so a setup without one records exactly what it did before.
            **({"scanner": self.scanner.to_record()} if self.scanner is not None else {}),
            # Present only when a signed tool pins a receipt key (#28): what the checking tools and the gateway pin.
            **({"stamp_key_fingerprint": self.stamp_signer.fingerprint,
                "tool_check_keys": {tool: checked(spec) for tool, spec in sorted(self.compiled.tool_specs.items())
                                    if checked(spec)}}
               if self.stamp_signer is not None else {}),
            # Present only for a constitution with a serial, for the same reason (live run 9x, C44).
            **({"serial": constitution.serial, "previous_digest": self._previous_digest}
               if constitution.serial is not None else {}),
        })
        self.ledger.checkpoint()

    def agent_vocabulary(self, tools: list[str] | None = None) -> str:
        """Text for ``MonitoredAgent.complete(vocabulary=...)``: signed tool ids, argument paths, value
        syntax, floors, and data classes; never a value. ``tools`` limits it to one task's tools.
        Opt-in; it goes to the agent's host. It grants nothing and changes neither path."""
        return tool_vocabulary(self.constitution, tools)

    def gateway(self, tools: dict | None = None, **kw) -> ToolGateway:
        """The supported way to build the gateway: in this process, on this ledger object (#45).

        The gateway gets the capability public key only (a verifier), never ``self.issuer``. That is an
        API property, not isolation: this process also holds the minting key, the principal, witness,
        and ledger keys, and the registered tools run here. A gateway in another process or on another
        host is not supported.
        """
        if self.issuer is None:
            raise TwoKeyConfigError("no_issuer_key: a TwoKey started without private_key= issues no tokens, "
                                    "so it has no gateway")
        kw.setdefault("refused_tokens", self.refused_tokens)
        kw.setdefault("stamp_signer", self.stamp_signer)
        kw.setdefault("high_assurance", self.quorum.is_high_assurance)
        kw.setdefault("unanswered_hold", self.unanswered_hold)
        return ToolGateway(self.ledger, self.issuer.verifier(), self.compiled, tools=tools, scanner=self.scanner,
                           **kw)

    def _check_siem(self, siem: Any):
        """The SIEM export settings (``two_key/siem.py``), checked at start. Deployment, not policy.

        Plaintext syslog (UDP or TCP) and an ``http://`` webhook are refused under ``high_assurance`` and
        allowed elsewhere with a warning (maintainer's decision, 2026-10-16). A collector that cannot be
        reached is a warning too: the ledger keeps every entry, and the copy catches up from its cursor,
        so no decision waits on a SIEM.
        """
        if siem is None:
            return None
        if not isinstance(siem, SiemConfig):
            raise TwoKeyConfigError("siem_invalid: pass a two_key.siem.SiemConfig")
        plaintext = siem.plaintext_sinks
        if plaintext and self.quorum.is_high_assurance:
            raise TwoKeyConfigError(f"siem_plaintext_refused: high_assurance does not send the ledger copy "
                                    f"in the clear; {plaintext} use syslog over TLS (6514) or an https "
                                    "webhook")
        if plaintext:
            print(f"two-key: WARNING: the SIEM copy goes out in the clear to {plaintext}; anyone on the "
                  "path can read the tool names, outcomes, and reason codes, or forge entries. Use "
                  "transport: tls (port 6514) or an https:// webhook", file=sys.stderr)
        return siem

    def _start_siem(self) -> None:
        """Record where the copy goes, then start the sender. Both after ``constitution_loaded``, so the
        SIEM sees that entry too."""
        if self.siem is None:
            return
        self.ledger.record("siem_configured", self.siem.record())
        self.delivery = start_siem(self.siem, self.ledger)
        self.refused_tokens = RefusedTokens(
            interval_seconds=self.siem.refused_token_interval_seconds,
            report=lambda counts: self.delivery.report("gateway_token_refused", counts))

    def close(self) -> None:
        """Stop the SIEM sender, after a last pass, and let go of a proxy's agent lock. Idempotent; a ``TwoKey``
        without either does nothing.

        Whatever has not gone out yet is still in the ledger, and the next start sends it from the cursor.
        """
        if self.refused_tokens is not None:
            self.refused_tokens.flush()
        if self.delivery is not None:
            self.delivery.close()
        fd, self.agent_lock_fd = self.agent_lock_fd, None
        if fd is not None:      # the proxy's one-proxy-per-agent lock (mcp_proxy/core.hold_agent_lock)
            os.close(fd)

    def _check_writable(self, mode: str | None, paths) -> None:
        """Paths another account could change (two_key/writable.py): this interpreter's program, import path,
        and loaded modules, and ``check_paths`` (paths, or ``(path, "file" | "folder")`` pairs, such as the
        integration's own settings), both from ``DeploymentOptions``. Named on stderr; with ``on_writable_paths="refuse"``, or a
        high_assurance quorum, refused before anything is written to the ledger."""
        try:
            mode = resolve_mode(mode, self.quorum.is_high_assurance)
        except ValueError as e:
            raise TwoKeyConfigError(str(e)) from None
        targets = []
        for item in paths:
            path, rule = item if isinstance(item, tuple) else (item, None)
            path = os.fspath(path)
            rule = rule or ("folder" if os.path.isdir(path) else "file")
            if rule not in ("file", "folder"):
                raise TwoKeyConfigError(f"check_paths: {path}: expected file or folder, got {rule!r}")
            targets.append((path, rule))
        why = "high_assurance" if self.quorum.is_high_assurance else "on_writable_paths: refuse"
        try:
            report_writable(check_writable(targets), mode, why=why)
        except WritablePathsError as e:
            raise TwoKeyConfigError(str(e)) from None

    def _check_scanner(self, scanner: Any) -> Scanner | None:
        """Check the content scanner against the signed constitution, and say what it scans (scan.py)."""
        if scanner is None:
            if not _no_scanner_noted.is_set():
                _no_scanner_noted.set()
                print("two-key: note: no content scanner (antivirus or DLP) is configured; see docs/SCANNERS.md",
                      file=sys.stderr)
            return None
        if not isinstance(scanner, Scanner):
            raise TwoKeyConfigError("scanner_invalid: pass a two_key.scan.Scanner")
        try:
            notes = scanner.bind(self.compiled)
        except ScanConfigError as e:
            raise TwoKeyConfigError(str(e)) from None
        for note in notes:
            print(f"two-key: note: {note}", file=sys.stderr)
        budget = scanner.timeout_seconds + float(self.quorum.timeout_seconds or 0)
        if budget > CLIENT_BUDGET_SECONDS:
            print(f"two-key: WARNING: the scan limit ({scanner.timeout_seconds:g} s) plus the judges' deadline "
                  f"({self.quorum.timeout_seconds:g} s) is over {CLIENT_BUDGET_SECONDS:g} s; MCP clients often give "
                  "up on a tool call after 60 s", file=sys.stderr)
        if self.quorum.is_high_assurance and scanner.stance != "strict":
            print(f"two-key: WARNING: high_assurance with the {scanner.stance} scan stance: an unavailable scanner "
                  "lets calls through to the two keys; sign the strict rule (deny flagged and unavailable)",
                  file=sys.stderr)
        return scanner

    def _scan(self, tool: str, arguments: Any, proposal: Any,
              encrypted_pass: bool = False) -> tuple[Outcome, tuple[str, dict] | None]:
        """Scan one call (Two-Key starts it; the agent cannot). Also returns the ledger entry for the scanner
        going down or coming back, said once each on stderr, never once per call. Raises ``FileDeniedError``
        before the scanner is called when a declared file cannot be read or the call is over a file limit."""
        scanner = self.scanner
        outcome = scanner.run(tool, scanner.prepare(tool, arguments, proposal), encrypted_pass=encrypted_pass)
        change = scanner.transition(outcome.available)
        if change == "down":
            print(f"two-key: WARNING: the content scanner is unavailable ({outcome.error or 'no answer'}); calls "
                  f"go on under the {scanner.stance} stance until it answers again", file=sys.stderr)
            return outcome, ("scanner_unavailable", {"scanner": scanner.label, "error": outcome.error,
                                                     "stance": scanner.stance})
        if change == "up":
            print("two-key: the content scanner is answering again", file=sys.stderr)
            return outcome, ("scanner_recovered", {"scanner": scanner.label})
        return outcome, None

    def _issue_blocked(self, body_omitted: bool) -> str | None:
        """Why an approved call gets no token: a ledger body that had to be cut, or a ledger past
        ``ledger_rollover.hard_limit_mb`` whose put-off rollover must run first (0.9.1). None when neither."""
        if body_omitted:
            return REASON_LEDGER_BODY
        if getattr(self.ledger, "over_hard_limit", bool)():
            return "ledger_rollover_overdue"
        return None

    @staticmethod
    def _has_capability_key(ledger) -> bool:
        if any(e.kind == "capability_issued" for e in state_entries(ledger)):
            return True
        path_of = getattr(ledger, "capability_key_path", None)
        return callable(path_of) and os.path.lexists(path_of())

    def _check_separation(self, monitored_agent: Any, allow_test_doubles: bool) -> SeparationReport:
        """Refuse to start if any judge could be the monitored agent. See identity.py."""
        if monitored_agent is None:
            raise TwoKeyConfigError("monitored_agent_required: declare the monitored agent (monitored_agent= "
                                    "with model, provider, base_url, and credential_env, username_env with "
                                    "password_env, or credential: none) whenever judges are configured")
        decls = monitored_agent if isinstance(monitored_agent, (list, tuple)) else [monitored_agent]
        # A placeholder in-process agent proves nothing about a real judge, so it is accepted only
        # when every judge is a test double too (an offline test). With a real judge, declare the real agent.
        allow_in_process = allow_test_doubles and all(getattr(j, "is_test_double", False) for j in self.judges)
        try:
            self._fp_key = key = self.ledger.fingerprint_key()   # per-install HMAC key; fingerprints only
        except LedgerError as e:
            raise TwoKeyConfigError(str(e)) from e
        try:
            agents = []
            sources = []
            for d in decls:
                if isinstance(d, AgentDeclaration) or isinstance(d, Mapping):
                    if not isinstance(d, AgentDeclaration):
                        d = AgentDeclaration.from_mapping(d)
                    sources.append(d)
                    agents.append(d.resolve(allow_in_process=allow_in_process, fp_key=key))
                elif all(hasattr(d, k) for k in ("agent_id", "model", "base_url", "credential")):
                    sources.append(d)   # a MonitoredAgent; its credential is re-read at call time
                    agents.append(configured_agent_identity(d, key))
                else:
                    raise IdentityError("monitored_agent must be a mapping, an AgentDeclaration, or a MonitoredAgent")
            self._agent_sources = sources
            judges = [judge_identity(j, key) for j in self.judges]
            return check_separation(agents, judges, self.quorum.allow_same_provider_judge,
                                    allow_same_model_distinct_tenant=self.quorum.allow_same_model_distinct_tenant)
        except IdentityError as e:
            raise TwoKeyConfigError(str(e)) from e

    @classmethod
    def load(cls, ledger, public_key, envelope: dict, judges: list, **kw) -> "TwoKey":
        return cls(ledger, public_key, verify_signed(envelope, public_key), judges, **kw)

    def authorize(self, action: dict, arguments: dict, proposal: str, *,
                  agent_id: str | None = None, hosting: str | None = None,
                  agent_session: str | None = None, origin: str = "library",
                  facts: Mapping[str, Any] | None = None, agent_account: str | None = None) -> Decision:
        """Run both paths once the call is well-formed and within limits. Any exception is a deny that is written to the ledger (``internal_error:``).

        ``origin`` is recorded on the decision entry (the CLI passes ``"cli"``).
        ``origin``, ``agent_id``, and ``hosting`` are operator/library metadata for the
        ledger (at most 256 characters after strip; non-str refused). They are not trust.
        ``agent_account`` is the account the MCP proxy checked against the signed roster (two_key/roster.py),
        recorded on the decision as ``agent.account``.

        ``facts`` holds the caller-supplied facts (``source: caller`` fields) the tool maps: trusted values
        from the integration, never from the agent. A fact the agent wrote, a missing fact, or an unknown one
        is a ``derive_failed:`` deny; both paths still run. Pass the same facts to ``gateway.invoke``.
        """
        try:
            origin = normalize_origin(origin)
        except AgentMetadataError as e:
            # Fail closed: never echo the bad origin onto the ledger.
            return self._deny(None, e.reason, None, None, None, e.detail)
        try:
            agent = ledger_agent_record(agent_id, hosting, agent_account)
        except AgentMetadataError as e:
            return self._deny(origin, e.reason, None, None, None, e.detail)
        try:
            return self._authorize(action, arguments, proposal, agent=agent,
                                   agent_session=agent_session, origin=origin, facts=facts)
        except Exception as e:  # fail closed: no exception reaches the caller as anything but a deny
            return self._deny(origin, f"internal_error:{type_tag(e)}", agent, None, None)
        finally:
            self._end_flight()

    def _authorize(self, action: dict, arguments: dict, proposal: str, *,
                   agent: dict | None = None,
                   agent_session: str | None = None, origin: str = "library",
                   facts: Mapping[str, Any] | None = None) -> Decision:
        # agent was built by authorize()/authorize_from_agent via ledger_agent_record
        # (type and 256-char caps). Hosting is a deployment fact, not a trust decision.
        # Each input is copied once into built-in types (any Mapping becomes a dict), and everything below
        # reads only the copy: a custom Mapping cannot be sized by its str() and then read as 5 MB.
        call = _Call(origin, agent)
        refused = self._copy_claim(call, action)
        if refused is None:
            refused = self._copy_arguments(call, arguments)
        if refused is None:
            refused = self._copy_proposal(call, proposal)
        if refused is None:
            self._copy_facts(call, facts)
            refused = self._select_spec(call)
        if refused is None:
            refused = self._derive_call(call)
        if refused is not None:
            return refused
        if call.spec is None and self.compiled.fields:
            # No spec means the tool is not allow-listed, so Path A denies; the defaults keep a custom-field
            # rule from faulting first, so the deny names the rule that caught it.
            call.normalized = replace(call.normalized, fields=field_defaults(self.compiled.fields))
        path_a = self.vm.eval(call.normalized)
        path_a_rec = {"allowed": path_a.allowed, "reason": path_a.reason, "denied_by": path_a.denied_by}
        binding = {
            "action_hash": canonical_hash(call.normalized.to_record()),
            "constitution_hash": self.constitution.digest,
            "nl_hash": self.compiled.nl_hash,
            "bytecode_hash": self.compiled.bytecode_hash,
        }
        # From here both paths answer. A Path A deny does not skip Path B.
        judged = self._path_b(call, binding, path_a_rec, agent_session)
        if isinstance(judged, Decision):
            return judged
        quorum_passed, quorum_reason, path_b_rec, history = judged
        deny_reason = call.deny_reason
        allowed = bool(path_a.allowed and quorum_passed and deny_reason is None)
        if deny_reason:
            reason = deny_reason
        elif allowed:
            reason = "both_paths_allow"
        else:
            reason = path_a.reason if not path_a.allowed else quorum_reason
        return self._record_round(call, allowed, reason, path_a_rec, path_b_rec, history)

    def _copy_claim(self, call: "_Call", action: Any) -> Decision | None:
        """The action claim, copied and normalized. The raw claim is measured before anything reads it: an
        oversized one keeps only size and digest. Depth first, so a claim nested too deeply is malformed_action on
        every Python version. MAX_INPUT_DEPTH leaves room for the levels the claim gains inside a judge's record or
        the ledger."""
        origin, agent = call.origin, call.agent
        claim = action.to_record() if isinstance(action, Action) else action
        try:
            claim = to_plain(claim, max_depth=MAX_INPUT_DEPTH, what="action claim is",
                             max_items=MAX_ACTION_BYTES // 2)
        except OversizeError:
            return self._deny(origin, "action_too_large", agent, None, None, _unmeasured("action"))
        except EncodingError as e:
            why = cap_ledger_text(str(e))
            return self._deny(origin, f"malformed_action:{why}", agent, None, None,
                              {"action_omitted": True, "action_error": why})
        claim_size = args_size(claim)
        if claim_size < 0 or claim_size > MAX_ACTION_BYTES:
            return self._deny(origin, "action_too_large", agent, None, None, size_record(claim, "action"))
        try:
            call.normalized = normalize_action(claim)
        except ActionValidationError as e:   # the message names the field, never its value
            return self._deny(origin, f"malformed_action:{e}", agent, None, None)
        call.claim = claim
        return None

    def _copy_arguments(self, call: "_Call", arguments: Any) -> Decision | None:
        origin, agent = call.origin, call.agent
        try:
            arguments = to_plain(arguments, max_depth=MAX_INPUT_DEPTH, what=_TOOL_ARGS_ARE,
                                 max_items=MAX_ARGS_BYTES // 2)
        except OversizeError:
            return self._deny(origin, "args_too_large", agent, None, None, _unmeasured("tool_args"))
        except EncodingError as e:     # invalid_call:<why>, the same as the gateway's
            why = cap_ledger_text(str(e))
            return self._deny(origin, f"invalid_call:{why}", agent, None, None,
                              {"tool_args_omitted": True, "tool_args_error": why})
        if isinstance(arguments, Mapping):
            # Freeze the arguments to the canonical bytes a token would bind, before the size check:
            # a value that cannot be encoded (nested too deeply, NaN, a non-string key) is
            # invalid_call on every Python version, not args_too_large where the sizer recursed out.
            try:
                frozen = canonical_bytes(arguments, max_depth=MAX_INPUT_DEPTH, what=_TOOL_ARGS_ARE)
            except EncodingError as e:     # invalid_call:<why>, the same as the gateway's
                why = cap_ledger_text(str(e))
                return self._deny(origin, f"invalid_call:{why}", agent, None, None,
                                  {"tool_args_omitted": True, "tool_args_error": why})
            # Encoded once: these bytes settle the size cap and give the digest the token binds.
            oversized = canonical_too_large(frozen, arguments)
            frozen_digest = digest_hex(frozen)
        else:
            oversized, frozen_digest = args_too_large(arguments), None
        # Before anything is derived, judged, or ledgered: only the size and digest are kept.
        if oversized:
            return self._deny(origin, "args_too_large", agent, None, None, size_record(arguments, "tool_args"))
        call.arguments, call.frozen_digest = arguments, frozen_digest
        return None

    def _copy_proposal(self, call: "_Call", proposal: Any) -> Decision | None:
        """A structured proposal is held to the same depth and types, and copied like the args."""
        origin, agent = call.origin, call.agent
        try:
            proposal = to_plain(proposal, max_depth=MAX_INPUT_DEPTH, what="proposal is",
                                max_items=MAX_ARGS_BYTES // 2)
        except OversizeError:
            return self._deny(origin, "proposal_too_large", agent, None, None, _unmeasured("proposal"))
        except EncodingError as e:
            return self._deny(origin, "malformed_proposal", agent, None, None,
                              {"proposal_omitted": True, "proposal_error": cap_ledger_text(str(e))})
        if args_too_large(proposal):
            return self._deny(origin, "proposal_too_large", agent, None, None, size_record(proposal, "proposal"))
        call.proposal = proposal
        return None

    @staticmethod
    def _copy_facts(call: "_Call", facts: Any) -> None:
        """Caller-supplied facts are copied once, under the same caps as the arguments. A copy that fails is a
        derive deny (both paths still run), never a fact read from the original object."""
        call.facts = facts
        if facts is None:
            return
        try:
            call.facts = to_plain(facts, max_depth=MAX_INPUT_DEPTH, what="facts are", max_items=MAX_ARGS_BYTES // 2)
            if args_too_large(call.facts):
                call.facts_error = "facts_too_large"
        except OversizeError:
            call.facts_error = "facts_too_large"
        except EncodingError:
            call.facts_error = "facts_unreadable"

    def _select_spec(self, call: "_Call") -> Decision | None:
        """The tool's signed spec. A tool the roster gives to other agents, or one that is held, is denied here."""
        tool = call.normalized.tool
        spec = self.compiled.tool_specs.get(tool) if self.compiled.specs_enforced else None
        if spec is not None and not tool_allows(spec, (call.agent or {}).get("id")):
            # The signed roster gives this tool to other agents (two_key/roster.py): no judge sees the call.
            return self._deny(call.origin, "tool_not_for_agent", call.agent, None, None, {"tool": tool},
                              subject_tool=tool)
        held = self._early_deny(spec, tool, call.arguments, call.origin, call.agent)
        if held:
            return held
        call.spec = spec
        call.claimed_data_class = call.normalized.data_class
        return None

    def _derive_call(self, call: "_Call") -> Decision | None:
        """Read the call under its spec. A derive failure is a deny reason, not a refusal: both paths still run."""
        spec = call.spec
        if spec is None:
            return None
        proposed: Mapping[str, Any] = call.claim if isinstance(call.claim, dict) else {}
        blocked = blocked_from_rules(self.compiled.rules)
        try:
            derived = self._derive_checked(call)
        except FileDeniedError as exc:
            # A declared file Two-Key cannot read, or over a file limit, is not a well-formed call within
            # limits: denied before the scanner and both paths, whatever the stance. The ledger gets the
            # file's argument path, why, and sizes; the agent gets the code.
            tool = call.normalized.tool
            return self._deny(call.origin, exc.reason, call.agent, None, None,
                              {"tool": tool, "file_denied": exc.record,
                               "tool_args_digest": f"sha256:{call.frozen_digest}"}, subject_tool=tool)
        except DeriveError as exc:
            call.deny_reason = f"derive_failed:{cap_ledger_text(exc.reason)}"
            # No custom field values were derived, so a deny_if_fields rule reaches LOAD_FIELD with
            # nothing to load and Path A records a vm_fault: still a deny, and honest about why.
            call.normalized = replace(call.normalized, data_class="classified", irreversible=True)
            return None
        self._apply_derived(call, derived, proposed, blocked)
        return None

    def _derive_checked(self, call: "_Call") -> Any:
        spec, arguments, facts = call.spec, call.arguments, call.facts
        if not isinstance(arguments, Mapping):
            raise DeriveError("arguments_not_object")
        if call.facts_error:
            raise DeriveError(call.facts_error)
        if self.scanner is not None and self.scanner.scans(spec):
            # Two-Key fills the verdict itself, after the call reads under its spec; nothing the agent
            # or the integration supplies stands in for it.
            if facts is not None and not isinstance(facts, Mapping):
                raise DeriveError("facts_not_object")
            if facts is not None and self.scanner.field in facts:
                raise DeriveError("scan_fact_supplied")
            derive(spec, arguments, self.compiled.fields, {**(facts or {}), self.scanner.field: "unavailable"})
            call.scanned, call.scanner_change = self._scan(call.normalized.tool, arguments, call.proposal,
                                                           self.scanner.passes_encrypted(spec))
            facts = {**(facts or {}), self.scanner.field: call.scanned.verdict}
        return derive(spec, arguments, self.compiled.fields, facts)

    @staticmethod
    def _apply_derived(call: "_Call", derived: Any, proposed: Mapping[str, Any], blocked: Any) -> None:
        """What Path A reads: the form from the bytes, with any disagreement with the claim as the deny reason."""
        spec, normalized = call.spec, call.normalized
        mismatch = disagreement(proposed, derived)
        if mismatch:
            call.deny_reason = mismatch
        form = form_for(derived, call.claimed_data_class, blocked)
        call.form = form
        call.shown = shown_parties(spec, derived.counterparties, blocked)
        call.tool_args_digest = _checked_args_hash(spec, call.arguments, derived)
        if spec.get("amount"):
            call.amount_seen = derived.amount_usd
        party = form["counterparty"] if derived.counterparties else normalized.counterparty
        call.normalized = replace(
            normalized,
            amount_usd=float(form["amount_usd"]),
            data_class=form["data_class"],
            counterparty=party,
            irreversible=bool(form["irreversible"]),
            fields=dict(derived.fields),     # from the bytes or facts; Path A reads them with LOAD_FIELD
            fact_fields=derived.fact_fields,
        )
        if (
            call.deny_reason is None
            and disallowed_party(spec, call.arguments)
            and not (set(derived.counterparties) & blocked)
        ):
            call.deny_reason = "counterparty_not_allowed"

    def _judge_inputs(self, call: "_Call") -> tuple[Any, Any, Any]:
        """(arguments, proposal, action record) the judges receive. After a derive deny, judges do not receive the
        argument bytes unless the quorum policy opts in. The normalized record still goes to Path B."""
        judge_args: Mapping | None = call.arguments
        judge_proposal = call.proposal
        judge_action = call.normalized
        if call.scanned is not None:
            # Files appear as their digest and size, never their content. Flagged: no arguments and no proposal
            # text for the judges, unless the policy opts in, so a detected secret is not sent to a judge vendor.
            judge_args = call.scanned.judge_args
            withheld = call.scanned.verdict == "flagged" and not self.quorum.tool_args_on_scan_flag
            if withheld:
                judge_args, judge_proposal = None, ""
            judge_action = replace(call.normalized, scan=call.scanned.judge_summary(withheld))
        elif self.scanner is not None and call.spec is None:
            judge_args = None      # not a signed tool: not scanned, so its arguments are not sent to the judges
        if _derive_deny(call.deny_reason) and not self.quorum.tool_args_on_derive_deny:
            judge_args = None
        return judge_args, judge_proposal, judge_action

    def _path_b(self, call: "_Call", binding: dict, path_a_rec: dict,
                agent_session: str | None) -> Decision | tuple:
        """``(quorum_passed, quorum_reason, path_b_rec, history)``, or a refusal before any judge sees the call.
        ``history`` is ``(digest, failure, basis, built_size)``."""
        judge_args, judge_proposal, judge_action = self._judge_inputs(call)
        if call.deny_reason and call.deny_reason.startswith("derive_failed:") and judge_args is None:
            # The call cannot be read under its spec, so it is denied already, and judges would get a form with
            # nothing derived in it and no arguments: there is nothing to judge. They are not asked; Path B is
            # ledgered as skipped. With tool_args_on_derive_deny they see the arguments, and are asked.
            return False, "skipped:derive_failed", _skipped_path_b("skipped:derive_failed"), (None, None, None, None)
        try:
            # Re-read the named agent credential. A placeholder session must not hide it.
            # Unreadable: deny before any judge sees the call. The value is not in the reason.
            configured = configured_agent_secrets(self._agent_sources)
        except IdentityError:
            return self._deny(call.origin, "agent_credential_unreadable", call.agent, path_a_rec, None)
        judge_action, round_binding, history = self._with_history(call, judge_action, binding)
        if history[1] is not None and self.quorum.judge_history.on_failure == "deny":
            # Never a call judged without its history, unless the operator chose that (D1).
            call.deny_reason = call.deny_reason or "internal_error:history"
            return False, "skipped:history_failed", _skipped_path_b("skipped:history_failed"), history
        quorum = convene(self.judges, self.compiled.judge_text, judge_action, judge_proposal,
                         self.quorum, round_binding, judge_args, agent_session,
                         configured_secrets=configured, agent_makers=self._agent_makers)
        path_b_rec = {"passed": quorum.passed, "reason": quorum.reason,
                      "yes": quorum.yes, "no": quorum.no, "abstain": quorum.abstain,
                      # One record per judge (0.8.0): which judge said what, never the rationale text.
                      "ballots": ballot_records(quorum.ballots, self._fp_key),
                      "ballot_digest_key_id": fingerprint_key_id(self._fp_key)}
        return quorum.passed, quorum.reason, path_b_rec, history

    def _with_history(self, call: "_Call", judge_action: Any, binding: dict) -> tuple[Any, dict, tuple]:
        """(judge action, round binding, history) with the judge history summary added, when it is on."""
        if not self.quorum.judge_history.enabled:
            return judge_action, binding, (None, None, None, None)
        summary, history_basis, history_failed = self._history_for(
            call.normalized.tool if call.spec is not None else None, call.shown,
            bool(call.spec and call.spec.get("amount")), call.agent, self.scanner is not None)
        if summary is None:
            return judge_action, binding, (None, history_failed, history_basis, None)
        history_digest = judge_history.digest(summary)
        return (replace(judge_action, history=summary), {**binding, "history_hash": history_digest},
                (history_digest, history_failed, history_basis, history_basis["ledger_size"]))

    def _record_round(self, call: "_Call", allowed: bool, reason: str, path_a_rec: dict, path_b_rec: dict,
                      history: tuple) -> Decision:
        """Ledger the round, mint the token for an allow, and ledger the decision, in one hold of the lock."""
        history_digest, history_failed, history_basis, built_size = history
        token = None
        subject = subject_record(call.normalized.tool if call.spec is not None else None, call.shown,
                                 call.amount_seen)
        try:
            with self.ledger.exclusive():       # the entries and the checkpoint over them in one hold (run 9y, S6c)
                if allowed and built_size is not None and call.spec is not None and self._history.approved_after(
                        self.ledger.entries, built_size, call.normalized.tool, frozenset(call.shown)):
                    # The re-check at mint (D7): under the lock, after reading what other processes wrote. An
                    # approved call for this tool and party landed after this round's summary was built, so the
                    # judges did not see it. No token; the agent's retry is judged with the new history.
                    allowed, reason = False, "history_changed"
                write = _BoundedWriter(self.ledger)
                self._write_round(write, call, path_a_rec, path_b_rec, history_failed, subject)
                allowed, reason, token = self._mint(write, call, allowed, reason)
                write("decision", {"allowed": allowed, "reason": reason, "agent": call.agent,
                                   "origin": call.origin, **self._decision_context,
                                   "at": format_time(self._now()), "subject": subject,
                                   "history_digest": history_digest,
                                   "history_basis": history_basis if history_digest else None})
                if allowed and write.body_omitted:
                    allowed, reason, token = False, REASON_LEDGER_BODY, None
                self._note_episodes()
                self.ledger.checkpoint()
        except LedgerError as e:
            return Decision(False, f"ledger_failed:{cap_ledger_text(str(e))}", None, path_a_rec, path_b_rec,
                            self.ledger.size(), call.agent)
        return Decision(allowed, reason, token if allowed else None, path_a_rec, path_b_rec, self.ledger.size(),
                        call.agent)

    def _write_round(self, write: "_BoundedWriter", call: "_Call", path_a_rec: dict, path_b_rec: dict,
                     history_failed: str | None, subject: dict) -> None:
        """The round's entries before the token: proposal, normalized action, scan, both paths, history failure."""
        write("proposal", {"tool": call.normalized.tool, "proposal": call.proposal, "agent": call.agent})
        if call.spec is not None:
            record = {
                "tool": call.normalized.tool,
                "form": call.form,
                "claimed_data_class": call.claimed_data_class,
                "deny_reason": call.deny_reason,
                # Names of keys the tool will not receive. Never their values.
                "dropped_keys": dropped_keys(call.spec, call.arguments),
            }
            if call.normalized.fact_fields:      # which form fields are caller-supplied facts; absent otherwise
                record["fact_fields"] = list(call.normalized.fact_fields)
            write("action_normalized", record)
        if call.scanner_change is not None:
            write(*call.scanner_change)
        if call.scanned is not None:
            write("scan", call.scanned.ledger_record(self.scanner.stance))
        write("path_a", path_a_rec)
        write("path_b", path_b_rec)
        if history_failed is not None:
            write("judge_history_failed", {"error_class": history_failed,
                                           "on_failure": self.quorum.judge_history.on_failure,
                                           "tool": subject["tool"]})

    def _mint(self, write: "_BoundedWriter", call: "_Call", allowed: bool, reason: str) -> tuple:
        """``(allowed, reason, token)``. body_omitted is only for an already-decided DENY audit entry: if it would
        fire on a path about to issue a token, fail closed instead."""
        blocked = self._issue_blocked(write.body_omitted) if allowed else None
        if blocked:
            allowed, reason = False, blocked
        if not allowed:
            return allowed, reason, None
        if self.issuer is None:
            return False, "no_issuer_key", None
        form = call.form
        issued = self.issuer.issue(
            tool=call.normalized.tool, arguments=call.arguments, args_digest=call.frozen_digest,
            ledger_root=self.ledger.merkle_root(), ledger_size=self.ledger.size(),
            bytecode_hash=self.compiled.bytecode_hash, nl_hash=self.compiled.nl_hash,
            spec_hash=self.compiled.spec_hash,
            form=form, claimed_data_class=call.claimed_data_class if form is not None else None,
            ttl_seconds=self.ttl_seconds,
            scan=call.scanned.token_claim() if call.scanned is not None else None,
            tool_args_digest=call.tool_args_digest)
        # ledger_size and issued_at (0.9.1): what a rollover carries for a token still open at a seal.
        write("capability_issued", {"jti": issued.payload["jti"],
                                    "token_hash": issued.token_hash,
                                    "ledger_root": issued.payload["ledger_root"],
                                    "ledger_size": issued.payload["ledger_size"],
                                    "issued_at": int(issued.payload["iat"])})
        if write.body_omitted:
            return False, REASON_LEDGER_BODY, None
        return allowed, reason, issued.token

    def authorize_from_agent(self, agent, proposal_text: str, *, agent_session: str | None = None,
                             origin: str = "library", facts: Any = None) -> Decision:
        """Parse an untrusted agent proposal, run both paths, and do not execute the tool.

        ``facts`` is a resolver, ``facts(tool, arguments) -> mapping``, called after parsing with a copy of
        the proposed arguments, because a fact depends on the call. It is trusted operator code that receives
        agent-written arguments: it must look a fact up by an id in the system of record, never echo an
        argument. A resolver that raises supplies no facts (a ``field_missing`` deny for a tool that needs one).

        The text is measured before it is parsed. Text over ``MAX_PROPOSAL_TEXT_CHARS`` is a
        ``proposal_too_large`` deny, and text that is not a string or does not parse is a
        ``malformed_proposal`` deny. Either way the ledger keeps only its size and digest, and
        the reason carries no value or key name.

        ``origin``, ``agent.agent_id``, and ``agent.hosting`` are library metadata for the
        ledger (same type and 256-char caps as ``authorize`` kwargs).
        """
        try:
            origin = normalize_origin(origin)
        except AgentMetadataError as e:
            return self._deny(None, e.reason, None, None, None, e.detail)
        try:
            agent_id = check_agent_meta_field("agent_id", getattr(agent, "agent_id", None))
            hosting = check_agent_meta_field("hosting", getattr(agent, "hosting", None))
            record = ledger_agent_record(agent_id, hosting)
        except AgentMetadataError as e:
            return self._deny(origin, e.reason, None, None, None, e.detail)
        try:
            if isinstance(proposal_text, str) and len(proposal_text) > MAX_PROPOSAL_TEXT_CHARS:
                return self._deny(origin, "proposal_too_large", record, None, None,
                                  size_record(proposal_text, "proposal_text"))
            try:
                action, arguments, proposal = parse_proposal(proposal_text)
            except AgentDeclined as d:
                # Not a call: neither path runs and no token exists. The reason is agent text, kept like a
                # proposal string (at most MAX_DECLINE_CHARS) and never used as the decision reason.
                return self._deny(origin, "agent_declined", record, None, None,
                                  {"decline": d.reason, **size_record(proposal_text, "proposal_text")})
            except (AgentConfigError, RecursionError):   # the message may quote a key name: not in the reason
                return self._deny(origin, "malformed_proposal", record, None, None,
                                  {**size_record(proposal_text, "proposal_text"),
                                   "proposal_text_type": type_tag(proposal_text)})
        except Exception as e:  # fail closed, as in authorize()
            return self._deny(origin, f"internal_error:{type_tag(e)}", record, None, None)
        resolved = None
        if facts is not None:
            resolved = resolve_facts(facts, action.get("tool") if isinstance(action, Mapping) else None, arguments)
        return self.authorize(action, arguments, proposal, agent_id=agent_id,
                              hosting=hosting, agent_session=agent_session, origin=origin, facts=resolved)

    def _history_for(self, tool: str | None, shown: list[str], amount_mapped: bool, agent: Any,
                     scanned: bool) -> tuple[dict | None, dict | None, str | None]:
        """The judge history summary for one call: ``(summary, basis, error class)``. The basis (the time and
        ledger size it was built from, and the calls in flight) is ledgered, so ``two_key.audit`` can rebuild it.

        Takes the ledger lock briefly to read what other processes wrote, then releases it; judges never run
        under it. A failure gives no summary and its error class (never the exception's text)."""
        key = (tool, frozenset(shown)) if tool is not None else None
        if key is not None and getattr(self._flight, "key", None) is None:
            with self._in_flight_lock:
                self._in_flight.append(key)
            self._flight.key = key
        try:
            with self._in_flight_lock:
                others = list(self._in_flight)
            if key is not None:
                others.remove(key)
            in_flight = sum(1 for t, p in others if key is not None and t == tool
                            and (not key[1] or not p or p & key[1]))
            # Under the lock only so another thread does not change the index while it is read; it is a read of
            # memory, short next to a judge round.
            with self.ledger.exclusive():
                if self._note_episodes():
                    self.ledger.checkpoint()
                built = self.ledger.size()
                now = int(self._now())        # whole seconds, as the decisions' times are
                summary = self._history.summary(float(now), tool=tool, parties=shown,
                                                amount_mapped=amount_mapped, agent=agent, in_flight=in_flight,
                                                scanned=scanned)
            canonical_bytes(summary)      # what the judges and the digest read; it must encode
            basis = {"now": now, "ledger_size": built, "in_flight": in_flight, "format": self._history.format}
            if self._history_from:
                basis["from_seq"] = self._history_from
            return summary, basis, None
        except Exception as e:      # deny, or judge without it (on_failure); recorded either way
            return None, None, _history_error(e)

    def _end_flight(self) -> None:
        key = getattr(self._flight, "key", None)
        if key is not None:
            with self._in_flight_lock:
                try:
                    self._in_flight.remove(key)
                except ValueError:
                    pass
            self._flight.key = None

    def _note_episodes(self) -> int:
        """Read new ledger entries into the history index; ledger each attempt episode a decision this process
        just wrote started (D4). The caller holds the ledger lock. Episodes found in other processes' entries are
        theirs to ledger."""
        index = getattr(self, "_history", None)
        if index is None:
            return 0
        entries = self.ledger.entries
        written = 0
        for ep in index.sync(entries):
            if self.ledger.from_another_process(ep.seq):
                continue
            body = ep.ledger_body()
            if any(e.kind == "attempt_episode" and e.body == body for e in entries[ep.seq + 1:]):
                continue            # another TwoKey on this ledger object wrote it already
            self.ledger.append_bounded("attempt_episode", body)
            written += 1
        index.seen = len(entries)
        return written

    def revoke(self, reason: str) -> None:
        with self.ledger.exclusive():
            self.ledger.append("revocation", {"reason": reason})
            self.ledger.checkpoint()

    def _early_deny(self, spec, tool: str, arguments, origin: str | None, agent) -> Decision | None:
        """The denies that come before either path once the tool is known: text the tool would not get as written,
        then a held tool."""
        return self._text_deny(spec, tool, arguments, origin, agent) or self._held_deny(spec, tool, origin, agent)

    def _text_deny(self, spec, tool: str, arguments, origin: str | None, agent) -> Decision | None:
        """Run 14 Z5: an argument string the tool would not get as written is denied before either path. A lone
        surrogate is not Unicode, so it cannot reach the tool unchanged: always refused. A NUL ends a string in C and
        in many tools, so the tool may act on less than the judges read: refused unless the tool's signed spec says
        ``nul_in_arguments: allow`` (weaker; docs/HOWTO.md "Characters a tool call may not carry")."""
        problem = args_text_problem(arguments, nul_allowed=nul_allowed(spec))
        if problem is None:
            return None
        return self._deny(origin, f"invalid_call:{problem}", agent, None, None,
                          {"tool_args_omitted": True, "tool_args_error": problem}, subject_tool=tool)

    def _held_deny(self, spec, tool: str, origin: str | None, agent) -> Decision | None:
        """A checked tool held after a bad receipt (#28) is denied before either path: the gateway refuses it anyway,
        so the judges are not asked and no token is issued (run 12, D6c). The hold is read under the ledger's lock,
        which catches up on a ``tool release`` another process wrote; a hold for unanswered calls whose time is up ends here."""
        if spec is None or checked(spec) is None:
            return None
        with self.ledger.exclusive():
            self.ledger.release_expired_hold(tool)
            self.ledger.catch_up_hold(tool, unanswered_hold=self.unanswered_hold or self.quorum.is_high_assurance,
                                      high_assurance=self.quorum.is_high_assurance)
            held = self.ledger.tool_held(tool)
        if not held:
            return None
        return self._deny(origin, "tool_held", agent, None, None, {"tool": tool}, subject_tool=tool)

    def _deny(self, origin: str | None, reason: str, agent, path_a, path_b, extra: dict | None = None, *,
              subject_tool: str | None = None) -> Decision:
        """Ledger a deny decision. ``origin`` is passed down by the caller, never stored on ``self``.

        ``origin`` may be ``None`` when the supplied origin itself failed validation
        (detail already carries ``field``/``size``/``digest`` or ``got``; do not echo it).
        """
        try:
            body = {"allowed": False, "reason": reason, "agent": agent,
                    **(extra or {}), **self._decision_context,
                    "at": format_time(self._now()), "subject": subject_record(subject_tool),
                    "history_digest": None, "history_basis": None}
            if origin is not None:
                body["origin"] = origin
            with self.ledger.exclusive():
                self.ledger.append_bounded("decision", body)
                self._note_episodes()
                self.ledger.checkpoint()
        except Exception as e:  # still a deny; say so, because the ledger now lacks this decision
            # Cap pieces before format so a huge str(e) is not built into one f-string then sliced.
            reason_bit = reason if len(reason) <= 200 else reason[:200]
            exc_bit = str(e)
            if len(exc_bit) > 200:
                exc_bit = exc_bit[:200]
            print(f"two-key: could not record deny decision {reason_bit!r}: {type_tag(e)}: {exc_bit}"[:500],
                  file=sys.stderr)
            reason = (f"ledger_failed:{cap_ledger_text(str(e))}" if isinstance(e, LedgerError)
                      else f"ledger_failed:{type_tag(e)}")
        try:
            size = self.ledger.size()
        except Exception:
            size = 0
        return Decision(False, reason, None, path_a or {}, path_b or {}, size, agent)
