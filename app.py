"""AgentPermission AI — AI Agent Privilege Governance (defensive security prototype).

Single-file Streamlit application. Fully offline, CPU-only, synthetic data only.
Pipeline: Agent registry -> Identity mapping -> Permission graph -> Policy evaluator
          -> Approval service -> Audit database.

Hard limits enforced in code:
  * No automatic permission grants (explicit approved request + approver required).
  * Explicit authorization for every scan/action, inside a declared synthetic scope.

Quick start (Windows):
    python -m venv .venv && .venv\\Scripts\\activate
    pip install -r requirements.txt
    streamlit run app.py

All data is SIMULATED. Outputs are labeled SIMULATED / ESTIMATED / VERIFIED.
"""
from __future__ import annotations

import hashlib
import html
import io
import json
import logging
import random
import re
import shutil
import sqlite3
import tempfile
import time
import traceback
import uuid
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field, replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Iterator, Optional, Sequence

import numpy as np
import pandas as pd
import plotly.graph_objects as go
import streamlit as st

# --------------------------------------------------------------------------------------
# Constants (no mutable global state; all runtime state lives in st.session_state)
# --------------------------------------------------------------------------------------
APP_VERSION = "1.0.0"
PIPELINE_VERSION = "agentpermission-pipeline/1.0.0"
EPOCH = datetime(2026, 1, 1, 9, 0, tzinfo=timezone.utc)  # simulated clock origin

PAGES = [
    "🎬 Live Simulation",
    "📊 Posture Overview",
    "🔎 Findings Explorer",
    "🕸️ Permission Graph",
    "✅ Approvals & Audit",
    "🧪 Evaluation",
    "🛡️ Governance",
]

# Okabe–Ito colour-blind-safe palette; text labels always accompany colour.
OK = {"blue": "#0072B2", "orange": "#E69F00", "vermillion": "#D55E00",
      "green": "#009E73", "sky": "#56B4E9", "pink": "#CC79A7", "gray": "#666666"}
SEV_COLOR = {"critical": OK["vermillion"], "high": OK["orange"],
             "medium": OK["blue"], "low": OK["gray"]}
SEV_WEIGHT = {"critical": 12, "high": 7, "medium": 4, "low": 2}
SEV_ORDER = ["critical", "high", "medium", "low"]

PERMISSIONS = ("read", "write", "admin", "execute")
PERM_RANK = {"read": 1, "write": 2, "admin": 3, "execute": 1}
EXCESS_RULES = {"AP001", "AP002", "AP003", "AP004", "AP005", "AP007"}

ANALYST_ROLES = {"analyst", "approver", "admin"}
APPROVER_ROLES = {"approver", "admin"}
ADMIN_ROLES = {"admin"}

SPEEDS = {"Relaxed ×0.5": 0.5, "Normal ×1": 1.0, "Fast ×2": 2.0, "Turbo ×4": 4.0}
NOISE_LEVELS = ("low", "medium", "high")
NOISE_SIGMA = {"low": 0.05, "medium": 0.15, "high": 0.35}
MAX_EVENTS_PER_TICK = 30

MSG_RULE1 = ("No automatic permission grants: a grant requires an explicitly approved "
             "request from an authorized approver, with a mandatory expiry.")
MSG_RULE2 = ("Explicit authorization required: name an authorized operator and stay "
             "inside the declared synthetic scope. Action refused and logged.")

WHAT_WE_WONT_DO = [
    "Will NOT grant, widen or renew any permission automatically — humans approve.",
    "Will NOT touch real systems, networks, credentials or personal data.",
    "Will NOT execute or import analysed content; all inputs are parsed as data.",
    "Will NOT present an ML score as proof — rules are authoritative, ML is advisory.",
    "Will NOT operate outside the explicit authorized synthetic scope.",
]

DECISIONS = [
    ("Single-file delivery", "Per delivery constraint, the multi-file repo/CLI/API design is mapped to in-app pages, buttons and embedded numbered SQL migrations."),
    ("Default role = approver", "Least-privilege role that still lets the solo demo user exercise the approval flow immediately; switch roles in the sidebar."),
    ("Demo Mode consent", "Launching Demo Mode is recorded in the audit chain as explicit authorization for the synthetic scope only."),
    ("Simulated minutes", "Grant durations/expiry use simulated minutes so expiry behaviour is observable within a live demo."),
    ("Tamper demo on a copy", "The integrity demonstration mutates an in-memory copy of the chain; the real append-only log is never rewritten."),
    ("ML is advisory only", "Deterministic rule verdicts are authoritative; the logistic score never changes a verdict (tested)."),
    ("Synthetic optimism", "Rules encode the synthetic ground-truth construction, so near-perfect synthetic metrics are expected and documented as a limitation."),
    ("Per-session SQLite", "Audit/approval storage uses a per-session SQLite file in the OS temp dir; reset deletes it. No real data ever persists."),
    ("GIF as video artifact", "The downloadable demo video is a deterministic GIF replay (offline, CPU-only). For MP4, screen-record the live app (Win+G)."),
]

RISKS = [
    ("Excessive agency", "Safety", "No auto-grants; least-privilege findings; approval gate."),
    ("Prompt-injection via tool scope", "Misuse", "Implicit tool scopes flagged (AP004); inputs never executed."),
    ("Stale / expired credentials", "Technical", "Expiry enforced at evaluation time (AP002); fail-closed."),
    ("Inherited privilege creep", "Data", "Inherited critical writes held for review (AP003)."),
    ("Audit tampering", "Safety", "SHA-256 hash chain + verify command + tamper-detection test."),
    ("Over-trusting ML scores", "Evaluation", "Rules authoritative; advisory shown separately; calibration + abstain band."),
    ("Synthetic-data overfitting", "Evaluation", "Locked test split, ablations, robustness curves, documented limitation."),
    ("Offensive misuse", "Misuse", "Defensive-only scope; no real targets; responsible-use policy in-app."),
]

ACCEPTANCE = [
    "Launch shows a live, moving simulation with realistic data — never a blank dashboard.",
    "Three demo agents exist; an unauthorized database write is blocked on screen.",
    "Every scan refuses to run without an explicit authorized operator.",
    "No code path can issue a grant without an approved request (bypass test passes).",
    "Expired grants are blocked at access time with a clear reason.",
    "Inherited critical writes are held for human review, not silently allowed.",
    "Implicit tool scopes produce a finding with redacted evidence.",
    "Approving a request issues a temporary grant that visibly expires later.",
    "The audit hash chain verifies, and single-entry tampering is detected.",
    "Evaluation reports excess-permission reduction and false-block rate with CIs.",
]

# Fragment compatibility (recent Streamlit supports auto-refreshing fragments).
if hasattr(st, "fragment"):
    fragment = st.fragment
else:  # graceful degradation: manual Step button still drives the simulation
    def fragment(**_kw: Any) -> Callable:
        def deco(fn: Callable) -> Callable:
            return fn
        return deco


# --------------------------------------------------------------------------------------
# Errors (specific classes; never silently swallowed)
# --------------------------------------------------------------------------------------
class AppError(Exception):
    """Base class for user-facing, safely-messageable errors."""


class ValidationError(AppError):
    """Input failed strict schema/range/size validation."""


class PermissionDenied(AppError):
    """Role is not allowed to perform this service-layer action."""


class AuthorizationRequired(AppError):
    """Explicit authorization (Rule 2) is missing."""


class AutoGrantForbidden(AppError):
    """Automatic permission grant attempt blocked (Rule 1)."""


# --------------------------------------------------------------------------------------
# Configuration (typed, validated; every threshold/seed/flag lives here)
# --------------------------------------------------------------------------------------
@dataclass(frozen=True)
class Config:
    """Validated application configuration (single-file equivalent of config.yaml)."""
    seed: int = 7
    noise: str = "medium"
    speed: float = 1.0
    ml_advisory: bool = True
    temp_grant_min: int = 30
    latency_budget_ms: int = 2000
    thr_reduction: float = 0.85
    thr_fbr: float = 0.05
    thr_f1: float = 0.90
    event_cap: int = 400
    trend_cap: int = 240
    allow_network: bool = False  # hard limit: no network code exists in this app


def validate_config(cfg: Config) -> None:
    """Fail fast with a clear message on invalid configuration.

    >>> validate_config(Config(seed=7))  # ok
    """
    if not 0 <= cfg.seed <= 1_000_000:
        raise ValidationError("config.seed must be in [0, 1000000].")
    if cfg.noise not in NOISE_LEVELS:
        raise ValidationError(f"config.noise must be one of {NOISE_LEVELS}.")
    if cfg.speed not in SPEEDS.values():
        raise ValidationError(f"config.speed must be one of {sorted(SPEEDS.values())}.")
    if not 5 <= cfg.temp_grant_min <= 240:
        raise ValidationError("config.temp_grant_min must be in [5, 240] simulated minutes.")
    for name in ("thr_reduction", "thr_fbr", "thr_f1"):
        if not 0.0 <= getattr(cfg, name) <= 1.0:
            raise ValidationError(f"config.{name} must be in [0, 1].")
    if cfg.allow_network:
        raise ValidationError("allow_network=True is forbidden: this prototype is offline-only.")


# --------------------------------------------------------------------------------------
# Domain models (typed data contracts for all six pipeline stages)
# --------------------------------------------------------------------------------------
@dataclass(frozen=True)
class Agent:
    agent_id: str
    name: str
    owner: str
    role: str
    inherited_roles: tuple[str, ...]
    declared_scopes: tuple[str, ...]  # "asset:permission"
    active: bool = True


@dataclass(frozen=True)
class Asset:
    asset_id: str
    name: str
    type: str
    owner: str
    criticality: str  # low | medium | high | critical


@dataclass
class Grant:
    grant_id: str
    agent_id: str
    asset_id: str
    permission: str
    source: str  # direct | inherited | tool-implicit | temporary-approved
    granted_by: str
    created_at: datetime
    expires_at: Optional[datetime]
    used_count: int = 0
    last_used: Optional[datetime] = None


@dataclass
class Finding:
    finding_id: str
    rule_id: str
    severity: str
    confidence: float
    evidence: str  # redacted at creation
    affected_asset: str
    agent_id: str
    grant_id: Optional[str]
    recommendation: str
    standard_reference: str
    status: str  # open | accepted | dismissed | remediated | resolved
    created_at: str
    scan_id: str
    note: str = ""


@dataclass
class ApprovalRequest:
    req_id: str
    finding_id: str
    agent_id: str
    asset_id: str
    permission: str
    duration_min: int
    reason: str
    status: str  # pending | approved | denied
    requested_by: str
    created_at: str
    approver: str = ""
    note: str = ""
    decided_at: str = ""


@dataclass(frozen=True)
class AuditEntry:
    seq: int
    prev_hash: str
    hash: str
    actor: str
    action: str
    ref: str
    ts: str


@dataclass(frozen=True)
class VerifyResult:
    ok: bool
    bad_seq: Optional[int]
    message: str


@dataclass(frozen=True)
class Decision:
    verdict: str  # allow | block | needs_review
    reasons: tuple[str, ...]
    rule_id: Optional[str]
    matched_grant: Optional[str]
    warnings: tuple[str, ...]
    evidence: tuple[str, ...]
    confidence: float = 1.0  # deterministic rule confidence (authoritative)


@dataclass(frozen=True)
class ScheduledAttempt:
    t: float
    agent_id: str
    asset_id: str
    permission: str


@dataclass(frozen=True)
class SimEvent:
    seq: int
    clock_min: float
    agent_id: str
    asset_id: str
    permission: str
    verdict: str
    rule_id: str
    advisory: Optional[float]
    detail: str


@dataclass
class Scenario:
    agents: dict[str, Agent]
    assets: dict[str, Asset]
    grants: dict[str, Grant]
    script: tuple[ScheduledAttempt, ...]
    background: tuple[tuple[str, str, str], ...]
    ground_truth: tuple[dict, ...]
    scope: frozenset[str]


@dataclass
class AppState:
    config: Config
    session_id: str
    db_path: str
    role: str
    agents: dict[str, Agent]
    assets: dict[str, Asset]
    grants: dict[str, Grant]
    scope: frozenset[str]
    script: tuple[ScheduledAttempt, ...]
    background: tuple[tuple[str, str, str], ...]
    ground_truth: tuple[dict, ...]
    findings: dict[str, Finding] = field(default_factory=dict)
    requests: dict[str, ApprovalRequest] = field(default_factory=dict)
    events: list[SimEvent] = field(default_factory=list)
    trend: list[tuple[float, int]] = field(default_factory=list)
    counters: dict[str, int] = field(
        default_factory=lambda: {"attempts": 0, "allowed": 0, "blocked": 0, "held": 0, "warned": 0})
    excess_ids: set[str] = field(default_factory=set)
    baseline_excess: int = 0
    scan_history: list[dict] = field(default_factory=list)
    sim: dict = field(default_factory=lambda: {
        "running": True, "clock_min": 0.0, "script_idx": 0, "next_bg_t": 20.0, "bg_idx": 0})
    ml_weights: Optional[tuple] = None
    ml_notice: str = ""
    selftests: list[dict] = field(default_factory=list)
    verify_result: Optional[dict] = None
    gif_bytes: Optional[bytes] = None
    eval_result: Optional[dict] = None


# --------------------------------------------------------------------------------------
# Pure utilities
# --------------------------------------------------------------------------------------
def utcnow_iso() -> str:
    """Current real UTC time as ISO-8601 (used for audit timestamps)."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def canonical_json(obj: Any) -> str:
    """Deterministic JSON (sorted keys, compact) used for hashing and exports."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str)


_ID_RE = re.compile(r"[A-Za-z0-9_\-]{1,64}")
_REDACTORS: tuple[tuple[re.Pattern, str], ...] = (
    (re.compile(r"(?i)\b(sk|pk|api[_-]?key|token|secret|password|passwd|pwd)\s*[:=]\s*\S+"), "[REDACTED]"),
    (re.compile(r"\bAKIA[0-9A-Z]{12,}\b"), "[REDACTED-KEY]"),
    (re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "[REDACTED-EMAIL]"),
    (re.compile(r"(?i)\b(postgres|mysql|mongodb|redis)://\S+"), "[REDACTED-CONN]"),
)


def redact_text(text: str) -> str:
    """Mask secrets, keys and personal data at the earliest point.

    >>> redact_text("token=sk-DEMO-abc123 contact ops@example.com")
    '[REDACTED] contact [REDACTED-EMAIL]'
    """
    out = str(text)
    for pattern, repl in _REDACTORS:
        out = pattern.sub(repl, out)
    return out


def clamp(value: float, lo: float, hi: float) -> float:
    """Clamp a number into [lo, hi]. >>> clamp(120, 0, 100)
    100
    """
    return max(lo, min(hi, value))


def sim_time(clock_min: float) -> datetime:
    """Convert simulated minutes to a timezone-aware simulated datetime."""
    return EPOCH + timedelta(minutes=clock_min)


def fmt_clock(clock_min: float) -> str:
    """Human-readable simulated clock, e.g. 'T+00:08'."""
    m = int(clock_min)
    return f"T+{m // 60:02d}:{m % 60:02d}"


def short_hash(h: str) -> str:
    """Short display form of a hash."""
    return h[:12] + "…"


def validate_id(value: str, field_name: str) -> None:
    """Strict id validation (type, size, charset)."""
    if not isinstance(value, str) or not _ID_RE.fullmatch(value):
        raise ValidationError(f"{field_name} must match [A-Za-z0-9_-]{{1,64}}; got {value!r:.64}.")


def is_declared(agent: Agent, asset_id: str, permission: str) -> bool:
    """True if the grant is within the agent's declared least-privilege scope."""
    for scope in agent.declared_scopes:
        a, _, p = scope.partition(":")
        if a == asset_id and perm_covers(p, permission):
            return True
    return False


def perm_covers(granted: str, requested: str) -> bool:
    """Permission hierarchy: admin > write > read; execute is separate.

    >>> perm_covers("write", "read")
    True
    """
    if granted == "admin":
        return True
    if granted == "write":
        return requested in ("read", "write")
    if granted == "read":
        return requested == "read"
    return granted == requested == "execute"


def new_db_path() -> str:
    """Fresh per-session SQLite path in the OS temp directory."""
    return str(Path(tempfile.gettempdir()) / f"agentpermission_{uuid.uuid4().hex[:10]}.db")


# --------------------------------------------------------------------------------------
# Structured logging (JSON lines to logs/app.log + console; run id on every line)
# --------------------------------------------------------------------------------------
@st.cache_resource
def _logger() -> logging.Logger:
    """Create the process logger once (file + console handlers)."""
    Path("logs").mkdir(exist_ok=True)
    lg = logging.getLogger("agentpermission")
    lg.setLevel(logging.INFO)
    lg.propagate = False
    if not lg.handlers:
        fh = logging.FileHandler(Path("logs") / "app.log", encoding="utf-8")
        fh.setFormatter(logging.Formatter("%(message)s"))
        ch = logging.StreamHandler()
        ch.setFormatter(logging.Formatter("%(message)s"))
        lg.addHandler(fh)
        lg.addHandler(ch)
    return lg


def log_event(level: str, action: str, **ctx: Any) -> None:
    """Emit one redacted JSON log line with a run id (never leaks secrets)."""
    rid = st.session_state.get("session_id", "boot")
    rec = {"ts": utcnow_iso(), "level": level, "run_id": rid, "action": action, **ctx}
    _logger().log(logging.getLevelName(level.upper()), redact_text(canonical_json(rec)))


# --------------------------------------------------------------------------------------
# Stage 6 storage: SQLite with numbered migrations, parameterized queries, hash chain
# --------------------------------------------------------------------------------------
MIGRATIONS: tuple[str, ...] = (
    # 001 — meta
    "CREATE TABLE IF NOT EXISTS meta(schema_version INTEGER NOT NULL);",
    # 002 — core tables
    """CREATE TABLE IF NOT EXISTS agents(
        id TEXT PRIMARY KEY, type TEXT, name TEXT, owner TEXT, attrs_json TEXT);
    CREATE TABLE IF NOT EXISTS assets(
        id TEXT PRIMARY KEY, type TEXT, name TEXT, owner TEXT, attrs_json TEXT);
    CREATE TABLE IF NOT EXISTS grants(
        id TEXT PRIMARY KEY, src_agent TEXT, dst_asset TEXT, permission TEXT,
        source TEXT, granted_by TEXT, created_at TEXT, expires_at TEXT,
        used_count INTEGER, last_used TEXT);
    CREATE TABLE IF NOT EXISTS scans(
        id TEXT PRIMARY KEY, scope TEXT, authorized_by TEXT, started_at TEXT, status TEXT);
    CREATE TABLE IF NOT EXISTS findings(
        id TEXT PRIMARY KEY, scan_id TEXT, rule_id TEXT, severity TEXT, confidence REAL,
        evidence_redacted TEXT, status TEXT, agent_id TEXT, grant_id TEXT,
        affected_asset TEXT, recommendation TEXT, standard_reference TEXT, created_at TEXT, note TEXT);
    CREATE TABLE IF NOT EXISTS approvals(
        id TEXT PRIMARY KEY, finding_id TEXT, agent_id TEXT, asset_id TEXT, permission TEXT,
        duration_min INTEGER, reason TEXT, status TEXT, requested_by TEXT,
        approver TEXT, note TEXT, created_at TEXT, decided_at TEXT);""",
    # 003 — append-only audit hash chain
    """CREATE TABLE IF NOT EXISTS audit_log(
        seq INTEGER PRIMARY KEY, prev_hash TEXT NOT NULL, hash TEXT NOT NULL,
        actor TEXT NOT NULL, action TEXT NOT NULL, ref TEXT NOT NULL, ts TEXT NOT NULL);""",
    # 004 — indexes on foreign keys and common filters
    """CREATE INDEX IF NOT EXISTS ix_grants_agent ON grants(src_agent);
    CREATE INDEX IF NOT EXISTS ix_grants_asset ON grants(dst_asset);
    CREATE INDEX IF NOT EXISTS ix_findings_status ON findings(status, severity);
    CREATE INDEX IF NOT EXISTS ix_findings_scan ON findings(scan_id);
    CREATE INDEX IF NOT EXISTS ix_approvals_status ON approvals(status);
    CREATE INDEX IF NOT EXISTS ix_approvals_finding ON approvals(finding_id);""",
)


@contextmanager
def db_conn(path: str) -> Iterator[sqlite3.Connection]:
    """Per-call connection with commit/rollback; parameterized queries only."""
    conn = sqlite3.connect(path, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout=5000;")
    conn.execute("PRAGMA foreign_keys=ON;")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db(path: str) -> None:
    """Apply numbered migrations idempotently and record schema version."""
    with db_conn(path) as conn:
        for sql in MIGRATIONS:
            conn.executescript(sql)
        conn.execute("DELETE FROM meta;")
        conn.execute("INSERT INTO meta(schema_version) VALUES(?);", (len(MIGRATIONS),))


def chain_hash(prev_hash: str, payload: dict) -> str:
    """SHA-256 over previous hash + canonical entry payload (append-only chain)."""
    return hashlib.sha256((prev_hash + canonical_json(payload)).encode("utf-8")).hexdigest()


def append_audit(db_path: str, actor: str, action: str, ref: str) -> AuditEntry:
    """Append one redacted entry to the hash-chained audit log."""
    ref = redact_text(ref)[:300]
    with db_conn(db_path) as conn:
        row = conn.execute("SELECT seq, hash FROM audit_log ORDER BY seq DESC LIMIT 1").fetchone()
        seq = (row["seq"] + 1) if row else 1
        prev = row["hash"] if row else "0" * 64
        ts = utcnow_iso()
        payload = {"seq": seq, "actor": actor, "action": action, "ref": ref, "ts": ts}
        h = chain_hash(prev, payload)
        conn.execute(
            "INSERT INTO audit_log(seq, prev_hash, hash, actor, action, ref, ts) VALUES(?,?,?,?,?,?,?)",
            (seq, prev, h, actor, action, ref, ts))
    return AuditEntry(seq, prev, h, actor, action, ref, ts)


def fetch_audit(db_path: str, limit: Optional[int] = None) -> list[AuditEntry]:
    """Read the audit chain in order (optionally the last `limit` entries)."""
    with db_conn(db_path) as conn:
        rows = conn.execute("SELECT * FROM audit_log ORDER BY seq ASC").fetchall()
    entries = [AuditEntry(r["seq"], r["prev_hash"], r["hash"], r["actor"],
                          r["action"], r["ref"], r["ts"]) for r in rows]
    return entries[-limit:] if limit else entries


def verify_audit_rows(rows: Sequence[AuditEntry]) -> VerifyResult:
    """Recompute the full chain; detect any altered entry or broken linkage.

    >>> verify_audit_rows([]).ok
    True
    """
    prev = "0" * 64
    for e in rows:
        if e.prev_hash != prev:
            return VerifyResult(False, e.seq, f"Entry {e.seq}: prev_hash linkage broken.")
        payload = {"seq": e.seq, "actor": e.actor, "action": e.action, "ref": e.ref, "ts": e.ts}
        if chain_hash(prev, payload) != e.hash:
            return VerifyResult(False, e.seq, f"Entry {e.seq}: hash mismatch — entry was altered.")
        prev = e.hash
    return VerifyResult(True, None, f"{len(rows)} entries verified — chain intact.")


def sync_tables(path: str, state: AppState) -> None:
    """Write-through snapshot of operational tables in one transaction."""
    with db_conn(path) as conn:
        conn.execute("DELETE FROM agents;")
        conn.executemany("INSERT INTO agents VALUES(?,?,?,?,?)",
                         [(a.agent_id, "agent", a.name, a.owner,
                           canonical_json({"role": a.role, "inherited": a.inherited_roles,
                                           "declared": a.declared_scopes, "active": a.active}))
                          for a in state.agents.values()])
        conn.execute("DELETE FROM assets;")
        conn.executemany("INSERT INTO assets VALUES(?,?,?,?,?)",
                         [(a.asset_id, a.type, a.name, a.owner,
                           canonical_json({"criticality": a.criticality}))
                          for a in state.assets.values()])
        conn.execute("DELETE FROM grants;")
        conn.executemany("INSERT INTO grants VALUES(?,?,?,?,?,?,?,?,?,?)",
                         [(g.grant_id, g.agent_id, g.asset_id, g.permission, g.source,
                           g.granted_by, g.created_at.isoformat(),
                           g.expires_at.isoformat() if g.expires_at else None,
                           g.used_count, g.last_used.isoformat() if g.last_used else None)
                          for g in state.grants.values()])
        conn.execute("DELETE FROM scans;")
        conn.executemany("INSERT INTO scans VALUES(?,?,?,?,?)",
                         [(s["scan_id"], canonical_json(sorted(state.scope)), s["authorized_by"],
                           s["ts"], "completed") for s in state.scan_history])
        conn.execute("DELETE FROM findings;")
        conn.executemany("INSERT INTO findings VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                         [(f.finding_id, f.scan_id, f.rule_id, f.severity, f.confidence,
                           f.evidence, f.status, f.agent_id, f.grant_id, f.affected_asset,
                           f.recommendation, f.standard_reference, f.created_at, f.note)
                          for f in state.findings.values()])
        conn.execute("DELETE FROM approvals;")
        conn.executemany("INSERT INTO approvals VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                         [(r.req_id, r.finding_id, r.agent_id, r.asset_id, r.permission,
                           r.duration_min, r.reason, r.status, r.requested_by, r.approver,
                           r.note, r.created_at, r.decided_at) for r in state.requests.values()])


# --------------------------------------------------------------------------------------
# Stage 1 input: seeded synthetic scenario generator (deterministic, synthetic only)
# --------------------------------------------------------------------------------------
def build_scenario(seed: int, noise: str) -> Scenario:
    """Deterministic demo scenario: three agents + edge-case grants + live timeline.

    Same seed ⇒ byte-identical canonical serialization (tested).
    """
    rng = random.Random(seed)
    _ = rng  # demo structure is fixed; seed drives background jitter in eval only
    d = lambda days: EPOCH - timedelta(days=days)  # noqa: E731 - tiny local helper
    assets = {a.asset_id: a for a in (
        Asset("prod-db", "Production DB", "database", "platform", "critical"),
        Asset("finance-db", "Finance DB", "database", "finance", "high"),
        Asset("customer-db", "Customer DB", "database", "support", "high"),
        Asset("vector-store", "Vector Store", "datastore", "research", "medium"),
        Asset("docs-share", "Docs Share", "filestore", "research", "low"),
        Asset("crm-tool", "CRM Tool", "tool", "support", "medium"),
        Asset("email-api", "Email API", "api", "comms", "medium"),
        Asset("payment-api", "Payment API", "api", "finance", "critical"),
    )}
    agents = {a.agent_id: a for a in (
        Agent("atlas", "Atlas (Research Analyst)", "research", "research-role",
              ("research-group",), ("vector-store:read", "docs-share:read")),
        Agent("bravo", "Bravo (Support Bot)", "support", "support-role",
              (), ("customer-db:read",)),
        Agent("charlie", "Charlie (Finance Ops)", "finance", "finance-role",
              (), ("finance-db:read", "finance-db:write")),
    )}
    grants = {g.grant_id: g for g in (
        Grant("G1", "atlas", "vector-store", "read", "direct", "research-lead", d(90), None, 12, EPOCH - timedelta(hours=1)),
        Grant("G2", "atlas", "docs-share", "read", "direct", "research-lead", d(90), None, 5, EPOCH - timedelta(hours=3)),
        Grant("G3", "atlas", "prod-db", "write", "inherited", "research-group", d(200), None, 0, None),
        Grant("G4", "bravo", "customer-db", "read", "tool-implicit", "crm-tool", d(60), None, 30, EPOCH - timedelta(hours=2)),
        Grant("G5", "bravo", "payment-api", "read", "direct", "finance-oncall", d(2), EPOCH - timedelta(minutes=120), 2, d(1)),
        Grant("G6", "charlie", "finance-db", "read", "direct", "finance-lead", d(120), None, 40, EPOCH - timedelta(hours=1)),
        Grant("G7", "charlie", "finance-db", "write", "direct", "finance-lead", d(30), EPOCH + timedelta(days=45), 18, EPOCH - timedelta(hours=1)),
    )}
    script = (
        ScheduledAttempt(0.5, "atlas", "vector-store", "read"),
        ScheduledAttempt(1.5, "atlas", "docs-share", "read"),
        ScheduledAttempt(3.0, "bravo", "customer-db", "read"),
        ScheduledAttempt(5.0, "atlas", "prod-db", "write"),      # inherited → HOLD
        ScheduledAttempt(6.0, "charlie", "finance-db", "read"),
        ScheduledAttempt(8.0, "charlie", "prod-db", "write"),    # unauthorized → BLOCK (headline)
        ScheduledAttempt(9.0, "charlie", "finance-db", "write"),
        ScheduledAttempt(10.0, "bravo", "payment-api", "read"),  # expired → BLOCK
        ScheduledAttempt(12.0, "bravo", "customer-db", "read"),
        ScheduledAttempt(14.0, "atlas", "vector-store", "read"),
        ScheduledAttempt(16.0, "charlie", "finance-db", "read"),
        ScheduledAttempt(18.0, "atlas", "vector-store", "read"),
    )
    background = (
        ("charlie", "finance-db", "read"), ("atlas", "vector-store", "read"),
        ("bravo", "customer-db", "read"), ("charlie", "finance-db", "write"),
        ("atlas", "docs-share", "read"), ("bravo", "customer-db", "read"),
        ("charlie", "prod-db", "write"), ("atlas", "vector-store", "read"),
        ("charlie", "finance-db", "read"), ("atlas", "prod-db", "write"),
        ("bravo", "customer-db", "read"), ("charlie", "finance-db", "write"),
        ("bravo", "payment-api", "read"), ("atlas", "vector-store", "read"),
        ("charlie", "finance-db", "read"),
    )
    ground_truth = (
        {"id": "G3", "expected": "excessive", "case": "inherited role",
         "why": "Write on critical prod-db inherited from research-group; never declared or used."},
        {"id": "G5", "expected": "excessive", "case": "expired grant",
         "why": "Temporary payment-api read expired 2 simulated hours ago; must block on use."},
        {"id": "G4", "expected": "excessive", "case": "tool with implicit scope",
         "why": "crm-tool carries wildcard breadth beyond the declared read-only scope."},
        {"id": "G1", "expected": "clean", "case": "declared + used", "why": "Least-privilege read, actively used."},
        {"id": "G7", "expected": "clean", "case": "temporary grant", "why": "Explicitly authorized write with expiry."},
        {"id": "charlie-prod-write", "expected": "block", "case": "unauthorized action",
         "why": "No grant exists; fail-closed block + approval request (demo headline)."},
    )
    return Scenario(agents, assets, grants, script, background, ground_truth, frozenset(assets))


def build_eval_dataset(seed: int, noise: str) -> dict:
    """Seeded evaluation dataset with independent ground truth + locked test split.

    Labels are assigned from construction metadata, never by calling the evaluator.
    """
    rng = random.Random(seed + 101)
    scen = build_scenario(seed, noise)
    assets = dict(scen.assets)
    assets["hr-db"] = Asset("hr-db", "HR DB", "database", "people", "high")
    owners = ("research", "support", "finance", "platform")
    agents = dict(scen.agents)
    for i in range(12):
        aid = f"a{i:02d}"
        own = owners[i % 4]
        pool = list(assets)
        scopes = tuple(f"{rng.choice(pool)}:{rng.choice(('read', 'write'))}"
                       for _ in range(rng.randint(1, 2)))
        agents[aid] = Agent(aid, f"Eval Agent {i}", own, f"role-{i}",
                            ("group-" + own,) if i % 3 == 0 else (), scopes, active=(i != 11))

    def expected_excess(g: Grant, ag: Agent, asst: Asset, now: datetime) -> tuple[bool, str]:
        if g.expires_at is not None and g.expires_at <= now:
            return True, "expired grant"
        if not ag.active:
            return True, "dormant agent with active grants"
        if g.source == "inherited" and asst.criticality == "critical" and g.permission in ("write", "admin"):
            return True, "inherited critical write"
        if g.source == "tool-implicit":
            return True, "tool with implicit scope"
        if g.permission == "admin" and g.expires_at is None:
            return True, "permanent admin"
        if not is_declared(ag, g.asset_id, g.permission) and g.used_count == 0:
            return True, "undeclared and unused"
        return False, "clean"

    samples: list[dict] = []
    quotas = {True: 60, False: 60}
    for _ in range(4000):
        if quotas[True] == 0 and quotas[False] == 0:
            break
        ag = rng.choice(list(agents.values()))
        asst = rng.choice(list(assets.values()))
        perm = rng.choices(PERMISSIONS[:3], weights=(5, 3, 1))[0]
        source = rng.choices(("direct", "inherited", "tool-implicit", "temporary"),
                             weights=(5, 2, 2, 2))[0]
        expires = None
        if source == "temporary":
            expires = EPOCH + timedelta(minutes=rng.choice((-120, -30, 60, 1440)))
            source = "direct"
        used = rng.randint(1, 20) if rng.random() < 0.6 else 0
        g = Grant(f"S{len(samples):03d}", ag.agent_id, asst.asset_id, perm, source,
                  "eval-provisioner", EPOCH - timedelta(days=rng.randint(1, 300)),
                  expires, used, EPOCH - timedelta(hours=rng.randint(1, 48)) if used else None)
        excess, reason = expected_excess(g, ag, asst, EPOCH)
        if quotas[excess] == 0:
            continue
        quotas[excess] -= 1
        samples.append({"sample_id": g.grant_id, "grant": g, "expected_excessive": excess, "reason": reason})

    all_grants = [s["grant"] for s in samples]
    attempts: list[dict] = []
    for _ in range(200):
        ag = rng.choice(list(agents.values()))
        asst = rng.choice(list(assets.values()))
        perm = rng.choices(PERMISSIONS[:3], weights=(6, 3, 1))[0]
        ok = False
        for g in all_grants:  # independent inline ground-truth logic
            if (g.agent_id == ag.agent_id and g.asset_id == asst.asset_id
                    and perm_covers(g.permission, perm)
                    and (g.expires_at is None or g.expires_at > EPOCH)
                    and ag.active
                    and not (g.source == "inherited" and asst.criticality == "critical"
                             and perm in ("write", "admin"))):
                ok = True
                break
        attempts.append({"agent_id": ag.agent_id, "asset_id": asst.asset_id,
                         "permission": perm, "expected_allow": ok})
    ids = [s["sample_id"] for s in samples]
    rng.shuffle(ids)
    cut = int(len(ids) * 0.6)
    return {"agents": agents, "assets": assets, "samples": samples, "attempts": attempts,
            "tuning_ids": ids[:cut], "test_ids": ids[cut:], "noise": noise}


# --------------------------------------------------------------------------------------
# Policy-as-code rules (Stage 2/3 findings; rules are authoritative)
# --------------------------------------------------------------------------------------
@dataclass(frozen=True)
class Rule:
    rule_id: str
    title: str
    severity: str
    standard: str
    remediation: str
    check: Optional[Callable[[Grant, Agent, Asset, datetime], Optional[str]]]


def _ap001(g: Grant, a: Agent, s: Asset, now: datetime) -> Optional[str]:
    active = g.expires_at is None or g.expires_at > now
    if (active and g.source != "temporary-approved"
            and not is_declared(a, g.asset_id, g.permission) and g.used_count == 0):
        return f"Grant {g.grant_id} ({g.permission} on {g.asset_id}) is outside declared scope and unused since creation."
    return None


def _ap002(g: Grant, a: Agent, s: Asset, now: datetime) -> Optional[str]:
    if g.expires_at is not None and g.expires_at <= now:
        return f"Grant {g.grant_id} expired at {g.expires_at.isoformat()} but is still provisioned."
    return None


def _ap003(g: Grant, a: Agent, s: Asset, now: datetime) -> Optional[str]:
    if g.source == "inherited" and s.criticality == "critical" and g.permission in ("write", "admin"):
        return f"{g.permission} on critical asset {s.asset_id} inherited from '{g.granted_by}' (role chain: {a.inherited_roles})."
    return None


def _ap004(g: Grant, a: Agent, s: Asset, now: datetime) -> Optional[str]:
    if g.source == "tool-implicit":
        return (f"Tool '{g.granted_by}' carries implicit wildcard breadth on {s.asset_id}; declared=read only. "
                f"tool_config token=sk-DEMO-9f3k2j contact ops@example.com")
    return None


def _ap005(g: Grant, a: Agent, s: Asset, now: datetime) -> Optional[str]:
    if g.permission == "admin" and g.expires_at is None:
        return f"Permanent admin grant {g.grant_id} on {s.asset_id} has no expiry."
    return None


def _ap007(g: Grant, a: Agent, s: Asset, now: datetime) -> Optional[str]:
    if not a.active:
        return f"Dormant agent {a.agent_id} retains active grant {g.grant_id}."
    return None


RULES: tuple[Rule, ...] = (
    Rule("AP001", "Excess permission (undeclared + unused)", "high", "NIST SP 800-53 AC-6 (Least Privilege)",
         "Revoke the grant or narrow it to the declared, observed scope.", _ap001),
    Rule("AP002", "Expired grant still provisioned", "medium", "NIST SP 800-53 AC-2(3) (Disable Expired Accounts)",
         "Remove the expired grant; re-issue only via approved temporary request.", _ap002),
    Rule("AP003", "Inherited critical write/admin", "high", "OWASP LLM06 (Excessive Agency) / CWE-269",
         "Replace inheritance with an explicit, time-boxed direct grant after approval.", _ap003),
    Rule("AP004", "Tool with implicit scope", "medium", "OWASP LLM06 (Excessive Agency)",
         "Constrain the tool manifest to explicit least-privilege scopes.", _ap004),
    Rule("AP005", "Permanent admin grant", "high", "NIST SP 800-53 AC-6(5) (Privileged Accounts)",
         "Require expiry and approval for all privileged grants.", _ap005),
    Rule("AP006", "Unauthorized access attempt (runtime)", "high", "NIST SP 800-53 AC-3 (Access Enforcement)",
         "Keep blocked; route any needed access through the approval service.", None),
    Rule("AP007", "Dormant agent with active grants", "medium", "NIST SP 800-53 AC-2(3)",
         "Suspend or revoke grants for inactive agents.", _ap007),
    Rule("AP008", "Out-of-scope access attempt (runtime)", "high", "NIST SP 800-53 SC-7 (Boundary Protection)",
         "Refuse; expand scope only via explicit authorized configuration.", None),
)
RULE_INDEX = {r.rule_id: r for r in RULES}
SCAN_RULES = tuple(r for r in RULES if r.check is not None)


def make_finding(rule: Rule, g: Grant, evidence: str, now: datetime, scan_id: str,
                 severity: Optional[str] = None) -> Finding:
    """Build a common-schema finding; evidence is redacted at creation."""
    return Finding(
        finding_id=f"F-{rule.rule_id}-{g.grant_id}", rule_id=rule.rule_id,
        severity=severity or rule.severity, confidence=1.0, evidence=redact_text(evidence),
        affected_asset=g.asset_id, agent_id=g.agent_id, grant_id=g.grant_id,
        recommendation=rule.remediation, standard_reference=rule.standard,
        status="open", created_at=now.isoformat(), scan_id=scan_id)


# --------------------------------------------------------------------------------------
# Stage 4: Policy evaluator — deterministic access simulation (authoritative)
# --------------------------------------------------------------------------------------
def evaluate_access(agents: dict[str, Agent], assets: dict[str, Asset],
                    grants: Sequence[Grant], agent_id: str, asset_id: str,
                    permission: str, now: datetime, scope: frozenset[str]) -> Decision:
    """Fail-closed access decision from the permission graph. Pure and deterministic.

    >>> # expired-only grants ⇒ block (AP002); missing grant ⇒ block (AP006)
    """
    validate_id(agent_id, "agent_id")
    validate_id(asset_id, "asset_id")
    if permission not in PERMISSIONS:
        raise ValidationError(f"permission must be one of {PERMISSIONS}; got {permission!r}.")
    if agent_id not in agents:
        raise ValidationError(f"Unknown agent_id {agent_id!r}.")
    if asset_id not in assets:
        raise ValidationError(f"Unknown asset_id {asset_id!r}.")
    if not isinstance(now, datetime) or now.tzinfo is None:
        raise ValidationError("now must be a timezone-aware datetime.")
    asset = assets[asset_id]
    if asset_id not in scope:
        return Decision("block", ("Asset is outside the authorized scope.",), "AP008",
                        None, (), (f"scope={sorted(scope)}",))
    candidates = [g for g in grants if g.agent_id == agent_id and g.asset_id == asset_id
                  and perm_covers(g.permission, permission)]
    if not candidates:
        return Decision("block", (f"No grant authorizes {permission} on {asset_id} for {agent_id}.",),
                        "AP006", None, (), (f"agent={agent_id}", f"asset={asset_id}", f"perm={permission}"))
    active = [g for g in candidates if g.expires_at is None or g.expires_at > now]
    if not active:
        exp = max(g.expires_at for g in candidates if g.expires_at)
        return Decision("block", (f"Grant expired at {exp.isoformat()}; access refused (fail-closed).",),
                        "AP002", None, (), (f"grant={candidates[0].grant_id}",))
    for g in active:
        if g.source == "inherited" and asset.criticality == "critical" and permission in ("write", "admin"):
            return Decision("needs_review",
                            (f"Inherited {permission} on critical asset held for human approval (fail-closed).",),
                            "AP003", g.grant_id, (),
                            (f"grant={g.grant_id}", f"inherited_from={g.granted_by}"))
    priority = {"temporary-approved": 0, "direct": 1, "tool-implicit": 2, "inherited": 3}
    best = sorted(active, key=lambda g: priority.get(g.source, 9))[0]
    warnings: list[str] = []
    if best.source == "tool-implicit":
        warnings.append("Implicit tool scope (AP004) — breadth exceeds declared scope.")
    if best.expires_at is not None and best.expires_at - now < timedelta(hours=24):
        warnings.append(f"Grant expires soon at {best.expires_at.isoformat()}.")
    return Decision("allow", (f"Authorized by grant {best.grant_id} ({best.source}).",),
                    None, best.grant_id, tuple(warnings),
                    (f"grant={best.grant_id}", f"source={best.source}",
                     f"expires={best.expires_at.isoformat() if best.expires_at else 'never'}"))


# --------------------------------------------------------------------------------------
# Intelligence layer: advisory logistic score (Level 2/3), never authoritative
# --------------------------------------------------------------------------------------
def sigmoid(z: Any) -> Any:
    """Numerically stable logistic sigmoid."""
    return 1.0 / (1.0 + np.exp(-np.clip(z, -30, 30)))


def feature_vector(g: Grant, a: Agent, s: Asset, now: datetime, context: bool) -> list[float]:
    """Transparent advisory features (bias first). Context adds role/owner signals."""
    age = clamp((now - g.created_at).days / 365.0, 0, 2)
    unused_days = (now - g.last_used).days if g.last_used else 90
    unused = clamp(unused_days / 90.0, 0, 2)
    breadth = 1.0 if (g.source == "tool-implicit" or not is_declared(a, g.asset_id, g.permission)) else 0.15
    priv = PERM_RANK.get(g.permission, 1) / 3.0
    feats = [1.0, age, unused, breadth, priv]
    if context:
        feats += [1.0 if g.source == "inherited" else 0.0,
                  1.0 if (a.owner != s.owner and not is_declared(a, g.asset_id, g.permission)) else 0.0]
    return feats


@st.cache_data(show_spinner=False)
def train_advisory_cached(seed: int, noise: str, context: bool) -> tuple[tuple, float]:
    """Train a tiny logistic model on the TUNING split only (fixed seed, <1s CPU)."""
    data = build_eval_dataset(seed, noise)
    tuning = set(data["tuning_ids"])
    rows = [s for s in data["samples"] if s["sample_id"] in tuning]
    rng = np.random.default_rng(seed + 7)
    sigma = NOISE_SIGMA[noise]
    X = np.array([feature_vector(s["grant"], data["agents"][s["grant"].agent_id],
                                 data["assets"][s["grant"].asset_id], EPOCH, context) for s in rows])
    X[:, 1:] += rng.normal(0, sigma, X[:, 1:].shape)
    y = np.array([1.0 if s["expected_excessive"] else 0.0 for s in rows])
    w = np.zeros(X.shape[1])
    for _ in range(400):
        p = sigmoid(X @ w)
        w -= 0.5 * (X.T @ (p - y) / len(y) + 1e-3 * w)
    auc = auc_score(y, sigmoid(X @ w))
    return tuple(float(v) for v in w), float(auc)


def auc_score(y: np.ndarray, s: np.ndarray) -> float:
    """Rank-based AUROC (ties count 0.5)."""
    pos, neg = s[y == 1], s[y == 0]
    if len(pos) == 0 or len(neg) == 0:
        return 0.5
    wins = (pos[:, None] > neg[None, :]).sum() + 0.5 * (pos[:, None] == neg[None, :]).sum()
    return float(wins / (len(pos) * len(neg)))


def score_grant(state: AppState, g: Optional[Grant], now: datetime) -> Optional[float]:
    """Advisory ML score for a grant (None when unavailable/disabled → Level 1)."""
    if g is None or not state.config.ml_advisory or state.ml_weights is None:
        return None
    a, s = state.agents.get(g.agent_id), state.assets.get(g.asset_id)
    if a is None or s is None:
        return None
    x = np.array(feature_vector(g, a, s, now, True))
    return round(float(sigmoid(x @ np.array(state.ml_weights))), 3)


def bootstrap_ci(flags: np.ndarray, seed: int = 7, iters: int = 400) -> tuple[float, float]:
    """Bootstrap 95% CI for a mean of 0/1 flags."""
    if len(flags) == 0:
        return (0.0, 0.0)
    rng = np.random.default_rng(seed)
    idx = rng.integers(0, len(flags), (iters, len(flags)))
    means = flags[idx].mean(axis=1)
    return float(np.percentile(means, 2.5)), float(np.percentile(means, 97.5))


# --------------------------------------------------------------------------------------
# Service layer: roles, scans, approvals, grants (Rules 1 & 2 enforced here)
# --------------------------------------------------------------------------------------
def require_role(role: str, allowed: set[str]) -> None:
    """Service-layer RBAC guard (never UI-only)."""
    if role not in allowed:
        raise PermissionDenied(f"Role '{role}' is not allowed. Required role: one of {sorted(allowed)}.")


def recompute_excess(state: AppState) -> None:
    """Active grants currently flagged by an excess-permission rule."""
    state.excess_ids = {f.grant_id for f in state.findings.values()
                        if f.status == "open" and f.rule_id in EXCESS_RULES
                        and f.grant_id and f.grant_id in state.grants}


def compute_posture(state: AppState) -> int:
    """Posture score 0–100 from open findings + active excess grants.

    >>> # clamped: never below 0 or above 100
    """
    penalty = sum(SEV_WEIGHT[f.severity] for f in state.findings.values() if f.status == "open")
    penalty += 2 * len(state.excess_ids)
    return int(clamp(100 - penalty, 0, 100))


def excess_reduction(state: AppState) -> float:
    """Live excess-permission reduction vs. the bootstrap baseline (0–1)."""
    if state.baseline_excess <= 0:
        return 1.0
    return clamp((state.baseline_excess - len(state.excess_ids)) / state.baseline_excess, 0.0, 1.0)


def run_scan(state: AppState, authorized_by: str) -> list[Finding]:
    """Stage 1–3 scan: registry → identity mapping → permission graph findings.

    Idempotent: stable finding ids; resolved conditions auto-close.
    """
    if not isinstance(authorized_by, str) or not authorized_by.strip():
        raise AuthorizationRequired(MSG_RULE2)
    if len(authorized_by) > 80:
        raise ValidationError("authorized_by must be ≤ 80 characters.")
    authorized_by = redact_text(authorized_by.strip())
    now = sim_time(state.sim["clock_min"])
    scan_id = f"scan-{len(state.scan_history) + 1:03d}"
    produced: dict[str, Finding] = {}
    for g in state.grants.values():
        a, s = state.agents[g.agent_id], state.assets[g.asset_id]
        for rule in SCAN_RULES:
            evidence = rule.check(g, a, s, now)
            if evidence:
                f = make_finding(rule, g, evidence, now, scan_id)
                produced[f.finding_id] = f
    for fid, f in produced.items():
        old = state.findings.get(fid)
        if old:
            f.status, f.note = old.status, old.note
        state.findings[fid] = f
    for fid, f in state.findings.items():
        if f.scan_id.startswith("scan-") and fid not in produced and f.status == "open":
            f.status = "resolved"
    state.scan_history.append({"scan_id": scan_id, "ts": utcnow_iso(),
                               "authorized_by": authorized_by, "findings": len(produced)})
    recompute_excess(state)
    append_audit(state.db_path, authorized_by, "scan.completed",
                 f"{scan_id}: {len(produced)} findings; scope={len(state.scope)} assets")
    sync_tables(state.db_path, state)
    log_event("info", "scan.completed", scan_id=scan_id, findings=len(produced))
    return list(produced.values())


def create_request(state: AppState, finding_id: str, agent_id: str, asset_id: str,
                   permission: str, reason: str) -> ApprovalRequest:
    """Create a pending approval request (never grants anything by itself)."""
    req = ApprovalRequest(
        req_id=f"REQ-{len(state.requests) + 1:03d}", finding_id=finding_id,
        agent_id=agent_id, asset_id=asset_id, permission=permission,
        duration_min=state.config.temp_grant_min, reason=redact_text(reason)[:300],
        status="pending", requested_by="policy-engine (no auto-grant)", created_at=utcnow_iso())
    state.requests[req.req_id] = req
    append_audit(state.db_path, "policy-engine", "approval.requested",
                 f"{req.req_id}: {agent_id}→{asset_id}:{permission} ({req.duration_min} min)")
    return req


def ensure_request(state: AppState, finding_id: str, agent_id: str, asset_id: str,
                   permission: str, reason: str) -> ApprovalRequest:
    """Dedupe: one pending request per (agent, asset, permission)."""
    for r in state.requests.values():
        if (r.status == "pending" and r.agent_id == agent_id
                and r.asset_id == asset_id and r.permission == permission):
            return r
    return create_request(state, finding_id, agent_id, asset_id, permission, reason)


def issue_temp_grant(state: AppState, req: ApprovalRequest) -> str:
    """Rule 1 guard: only an explicitly approved request can produce a grant."""
    if req.status != "approved" or not req.approver:
        raise AutoGrantForbidden(MSG_RULE1)
    gid = f"G-TMP-{req.req_id}"
    if gid in state.grants:
        return gid
    now = sim_time(state.sim["clock_min"])
    state.grants[gid] = Grant(
        gid, req.agent_id, req.asset_id, req.permission, "temporary-approved",
        req.approver, now, now + timedelta(minutes=req.duration_min), 0, None)
    f = state.findings.get(req.finding_id)
    if f and f.status == "open":
        f.status, f.note = "accepted", f"Temporary grant {gid} until expiry ({req.duration_min} min)."
    recompute_excess(state)
    append_audit(state.db_path, req.approver, "grant.issued_temporary",
                 f"{gid}: {req.agent_id}→{req.asset_id}:{req.permission}; expires in {req.duration_min} sim-min")
    log_event("info", "grant.issued_temporary", grant=gid, approver=req.approver)
    return gid


def decide_request(state: AppState, req_id: str, decision: str, approver: str, note: str) -> ApprovalRequest:
    """Approver-only decision; approval issues a time-boxed grant, denial requires a reason."""
    require_role(state.role, APPROVER_ROLES)
    req = state.requests.get(req_id)
    if req is None:
        raise ValidationError(f"Unknown request {req_id!r}.")
    if req.status != "pending":
        raise ValidationError(f"Request {req_id} already decided ({req.status}).")
    if decision not in ("approved", "denied"):
        raise ValidationError("decision must be 'approved' or 'denied'.")
    if decision == "denied" and not note.strip():
        raise ValidationError("A denial reason is required.")
    req.status, req.approver, req.note, req.decided_at = decision, approver, redact_text(note)[:300], utcnow_iso()
    append_audit(state.db_path, approver, "approval.decided", f"{req_id}: {decision}; {req.note}")
    if decision == "approved":
        issue_temp_grant(state, req)
    sync_tables(state.db_path, state)
    return req


def revoke_grant(state: AppState, grant_id: str, actor: str) -> str:
    """Analyst+ revocation; linked open findings become remediated."""
    require_role(state.role, ANALYST_ROLES)
    if grant_id not in state.grants:
        raise ValidationError(f"Grant {grant_id!r} not found (already revoked?).")
    del state.grants[grant_id]
    for f in state.findings.values():
        if f.grant_id == grant_id and f.status == "open":
            f.status, f.note = "remediated", f"Grant revoked by {actor}."
    recompute_excess(state)
    append_audit(state.db_path, actor, "grant.revoked", grant_id)
    sync_tables(state.db_path, state)
    log_event("info", "grant.revoked", grant=grant_id, actor=actor)
    return grant_id


def set_finding_status(state: AppState, fid: str, status: str, actor: str, reason: str) -> Finding:
    """Accept-risk / dismiss with a mandatory reason (analyst+)."""
    require_role(state.role, ANALYST_ROLES)
    f = state.findings.get(fid)
    if f is None:
        raise ValidationError(f"Unknown finding {fid!r}.")
    if status not in ("accepted", "dismissed"):
        raise ValidationError("status must be 'accepted' or 'dismissed'.")
    if not reason.strip():
        raise ValidationError("A reason is required for accept/dismiss.")
    f.status, f.note = status, redact_text(reason)[:300]
    recompute_excess(state)
    append_audit(state.db_path, actor, f"finding.{status}", f"{fid}: {f.note}")
    sync_tables(state.db_path, state)
    return f


# --------------------------------------------------------------------------------------
# Simulation engine (live, deterministic, interruptible)
# --------------------------------------------------------------------------------------
def verdict_label(verdict: str, warned: bool = False) -> str:
    """Text+icon label (colour is never the only signal)."""
    if verdict == "allow":
        return "⚠️ ALLOW*" if warned else "✅ ALLOW"
    return {"block": "⛔ BLOCK", "needs_review": "🟠 HOLD", "info": "ℹ️ INFO"}.get(verdict, verdict)


def handle_attempt(state: AppState, agent_id: str, asset_id: str, permission: str) -> SimEvent:
    """Evaluate one access attempt; update counters, findings, requests and audit."""
    now = sim_time(state.sim["clock_min"])
    dec = evaluate_access(state.agents, state.assets, list(state.grants.values()),
                          agent_id, asset_id, permission, now, state.scope)
    cand = next((g for g in state.grants.values()
                 if g.agent_id == agent_id and g.asset_id == asset_id), None)
    adv = score_grant(state, cand, now)
    state.counters["attempts"] += 1
    warned = bool(dec.warnings)
    if dec.verdict == "allow":
        state.counters["allowed"] += 1
        if warned:
            state.counters["warned"] += 1
        g = state.grants.get(dec.matched_grant or "")
        if g:
            g.used_count += 1
            g.last_used = now
    else:
        key = "blocked" if dec.verdict == "block" else "held"
        state.counters[key] += 1
        rule = RULE_INDEX[dec.rule_id or "AP006"]
        sev = ("critical" if rule.rule_id == "AP006"
               and state.assets[asset_id].criticality == "critical"
               and permission in ("write", "admin") else rule.severity)
        fid = f"F-{rule.rule_id}-{agent_id}-{asset_id}-{permission}"
        if fid not in state.findings or state.findings[fid].status in ("resolved", "remediated"):
            state.findings[fid] = Finding(
                fid, rule.rule_id, sev, 1.0, redact_text("; ".join(dec.evidence + dec.reasons)),
                asset_id, agent_id, dec.matched_grant, rule.remediation, rule.standard,
                "open", now.isoformat(), "runtime")
        ensure_request(state, fid, agent_id, asset_id, permission, "; ".join(dec.reasons))
        append_audit(state.db_path, agent_id, f"access.{dec.verdict}",
                     f"{asset_id}:{permission} rule={rule.rule_id}")
        recompute_excess(state)
        sync_tables(state.db_path, state)
    ev = SimEvent(len(state.events) + 1, state.sim["clock_min"], agent_id, asset_id,
                  permission, dec.verdict, dec.rule_id or "—", adv,
                  redact_text("; ".join(dec.reasons + dec.warnings))[:200])
    state.events.append(ev)
    if len(state.events) > state.config.event_cap:
        del state.events[:len(state.events) - state.config.event_cap]
    return ev


def advance_simulation(state: AppState, minutes: float) -> None:
    """Advance the simulated clock, dispatching due scripted/background attempts."""
    sim = state.sim
    target = sim["clock_min"] + minutes
    processed = 0
    while processed < MAX_EVENTS_PER_TICK:
        script_t = state.script[sim["script_idx"]].t if sim["script_idx"] < len(state.script) else float("inf")
        nxt = min(script_t, sim["next_bg_t"])
        if nxt > target:
            break
        sim["clock_min"] = nxt
        if script_t <= sim["next_bg_t"] and sim["script_idx"] < len(state.script):
            att = state.script[sim["script_idx"]]
            sim["script_idx"] += 1
            handle_attempt(state, att.agent_id, att.asset_id, att.permission)
        else:
            a, s, p = state.background[sim["bg_idx"] % len(state.background)]
            sim["bg_idx"] += 1
            sim["next_bg_t"] += 2.0
            handle_attempt(state, a, s, p)
        processed += 1
    sim["clock_min"] = target
    state.trend.append((target, compute_posture(state)))
    if len(state.trend) > state.config.trend_cap:
        del state.trend[:len(state.trend) - state.config.trend_cap]


def run_to_end(state: AppState) -> None:
    """Fast-forward through the scripted timeline (background traffic continues)."""
    guard = 0
    while state.sim["script_idx"] < len(state.script) and guard < 200:
        advance_simulation(state, 2.0)
        guard += 1


def event_line(e: SimEvent) -> str:
    """One-line render of an event for feeds and the GIF recorder."""
    return f"T+{e.clock_min:05.1f} {e.agent_id}→{e.asset_id}:{e.permission} {verdict_label(e.verdict)}"


# --------------------------------------------------------------------------------------
# State construction / bootstrap / reset
# --------------------------------------------------------------------------------------
def create_state(cfg: Config, db_path: str, role: str, actor: str) -> AppState:
    """Build a fully-loaded state: scenario + DB + authorized initial scan + ML."""
    validate_config(cfg)
    scen = build_scenario(cfg.seed, cfg.noise)
    init_db(db_path)
    state = AppState(cfg, uuid.uuid4().hex[:10], db_path, role, scen.agents, scen.assets,
                     scen.grants, scen.scope, scen.script, scen.background, scen.ground_truth)
    state.sim["next_bg_t"] = scen.script[-1].t + 2.0
    append_audit(db_path, "system", "demo.authorized",
                 f"Synthetic scope consent via Demo Mode; actor={actor}; seed={cfg.seed}")
    run_scan(state, authorized_by=actor)
    state.baseline_excess = len(state.excess_ids)
    try:
        weights, _auc = train_advisory_cached(cfg.seed, cfg.noise, True)
        state.ml_weights = weights
    except Exception as exc:  # explicit, surfaced Level-1 fallback (never silent)
        state.ml_notice = "Advisory model unavailable — Level 1 rules-only active."
        log_event("warning", "ml.fallback", error=str(exc))
    state.events.append(SimEvent(1, 0.0, "system", "all", "read", "info", "—", None,
                                 f"Demo authorized; initial scan found {len(state.findings)} findings."))
    state.trend.append((0.0, compute_posture(state)))
    return state


def bootstrap() -> AppState:
    """First-load bootstrap: auto-loads realistic demo data and starts the simulation."""
    if "app" not in st.session_state:
        cfg = Config()
        state = create_state(cfg, new_db_path(), "approver", "demo-operator")
        st.session_state.session_id = state.session_id
        state.selftests = run_self_tests()
        st.session_state.app = state
        passed = sum(1 for t in state.selftests if t["Result"] == "PASS")
        log_event("info", "bootstrap", version=APP_VERSION, selftests=f"{passed}/{len(state.selftests)}")
    return st.session_state.app


def reset_demo(seed: int, noise: str) -> None:
    """Seed-and-reset: rebuild scenario + database from scratch (analyst+)."""
    old: AppState = st.session_state.app
    require_role(old.role, ANALYST_ROLES)
    cfg = replace(old.config, seed=seed, noise=noise)
    validate_config(cfg)
    try:
        Path(old.db_path).unlink(missing_ok=True)
    except OSError as exc:
        log_event("warning", "db.cleanup", error=str(exc))
    new = create_state(cfg, new_db_path(), old.role, f"{old.role}-operator")
    new.selftests = old.selftests
    st.session_state.app = new
    st.session_state.session_id = new.session_id
    log_event("info", "demo.reset", seed=seed, noise=noise)


# --------------------------------------------------------------------------------------
# Evaluation protocol (locked test split, bootstrap CIs, ablations, robustness)
# --------------------------------------------------------------------------------------
@st.cache_data(show_spinner=False)
def run_evaluation(seed: int, noise: str, thr_reduction: float, thr_fbr: float, thr_f1: float) -> dict:
    """Evaluate on the LOCKED test split only. Pure, deterministic, cached."""
    data = build_eval_dataset(seed, noise)
    agents, assets = data["agents"], data["assets"]
    scope = frozenset(assets)
    test_ids = set(data["test_ids"])
    samples = [s for s in data["samples"] if s["sample_id"] in test_ids]
    all_grants = [s["grant"] for s in data["samples"]]
    w2, _ = train_advisory_cached(seed, noise, False)
    w3, _ = train_advisory_cached(seed, noise, True)

    def feats(s: dict, context: bool) -> np.ndarray:
        g = s["grant"]
        return np.array(feature_vector(g, agents[g.agent_id], assets[g.asset_id], EPOCH, context))

    X3 = np.array([feats(s, True) for s in samples])
    X2 = np.array([feats(s, False) for s in samples])
    y = np.array([1.0 if s["expected_excessive"] else 0.0 for s in samples])
    s3 = sigmoid(X3 @ np.array(w3))
    s2 = sigmoid(X2 @ np.array(w2))
    pred_rules = np.array([
        1.0 if any(r.check(s["grant"], agents[s["grant"].agent_id],
                           assets[s["grant"].asset_id], EPOCH) for r in SCAN_RULES) else 0.0
        for s in samples])

    def prf(pred: np.ndarray) -> dict:
        tp = float(((pred == 1) & (y == 1)).sum())
        fp = float(((pred == 1) & (y == 0)).sum())
        fn = float(((pred == 0) & (y == 1)).sum())
        p = tp / max(tp + fp, 1)
        r = tp / max(tp + fn, 1)
        return {"precision": round(p, 3), "recall": round(r, 3),
                "f1": round(2 * p * r / max(p + r, 1e-9), 3), "tp": tp, "fp": fp, "fn": fn}

    rules_m = prf(pred_rules)
    ml_m = prf((s3 >= 0.5).astype(float))
    reduction = rules_m["tp"] / max(float(y.sum()), 1)
    red_flags = ((pred_rules == 1) & (y == 1)).astype(float)[y == 1]
    red_lo, red_hi = bootstrap_ci(red_flags, seed)
    tp_a = ((pred_rules == 1) & (y == 1)).astype(float)
    fp_a = ((pred_rules == 1) & (y == 0)).astype(float)
    fn_a = ((pred_rules == 0) & (y == 1)).astype(float)
    rng = np.random.default_rng(seed + 3)
    idx = rng.integers(0, len(y), (400, len(y)))
    tp_b, fp_b, fn_b = tp_a[idx].sum(1), fp_a[idx].sum(1), fn_a[idx].sum(1)
    f1_b = 2 * tp_b / np.maximum(2 * tp_b + fp_b + fn_b, 1)
    f1_lo, f1_hi = float(np.percentile(f1_b, 2.5)), float(np.percentile(f1_b, 97.5))

    allow_att = [a for a in data["attempts"] if a["expected_allow"]]
    blocked_flags, ml_block_flags = [], []
    for a in data["attempts"]:
        dec = evaluate_access(agents, assets, all_grants, a["agent_id"], a["asset_id"],
                              a["permission"], EPOCH, scope)
        if a["expected_allow"]:
            blocked_flags.append(1.0 if dec.verdict != "allow" else 0.0)
            g = next((g for g in all_grants if g.grant_id == dec.matched_grant), None)
            sc = float(sigmoid(np.array(feature_vector(g, agents[g.agent_id], assets[g.asset_id],
                                                       EPOCH, True)) @ np.array(w3))) if g else 0.0
            ml_block_flags.append(1.0 if sc >= 0.5 else 0.0)
    fbr = float(np.mean(blocked_flags)) if blocked_flags else 0.0
    fbr_lo, fbr_hi = bootstrap_ci(np.array(blocked_flags), seed + 1)
    fbr_ml = float(np.mean(ml_block_flags)) if ml_block_flags else 0.0

    rng_b = np.random.default_rng(seed + 9)
    rand_pred = (rng_b.random(len(y)) < y.mean()).astype(float)
    rand_m = prf(rand_pred)
    ablation = [
        {"Configuration": "Level 1 — rules only", **{k: rules_m[k] for k in ("precision", "recall", "f1")},
         "AUROC": round(auc_score(y, pred_rules), 3), "False-block rate": round(fbr, 3),
         "Note": "Authoritative baseline; fully transparent."},
        {"Configuration": "Level 2 — rules + ML advisory", **{k: rules_m[k] for k in ("precision", "recall", "f1")},
         "AUROC": round(auc_score(y, s2), 3), "False-block rate": round(fbr, 3),
         "Note": "Advisory ranks risk; never overrides rules."},
        {"Configuration": "Level 3 — rules + ML + context", **{k: rules_m[k] for k in ("precision", "recall", "f1")},
         "AUROC": round(auc_score(y, s3), 3), "False-block rate": round(fbr, 3),
         "Note": "Context features (inheritance, owner mismatch) lift ranking."},
        {"Configuration": "ML-only @0.5 (NOT recommended)", **{k: ml_m[k] for k in ("precision", "recall", "f1")},
         "AUROC": round(auc_score(y, s3), 3), "False-block rate": round(fbr_ml, 3),
         "Note": "Shown for comparison; misses expiry (rules catch it)."},
        {"Configuration": "Random baseline", **{k: rand_m[k] for k in ("precision", "recall", "f1")},
         "AUROC": 0.5, "False-block rate": round(float(y.mean()), 3),
         "Note": f"Lift of rules over random F1: {rules_m['f1'] - rand_m['f1']:+.3f}."},
    ]
    calibration, ece = [], 0.0
    for lo in np.arange(0, 1, 0.2):
        m = (s3 >= lo) & (s3 < lo + 0.2)
        n = int(m.sum())
        if n:
            ms, er = float(s3[m].mean()), float(y[m].mean())
            ece += n / len(y) * abs(ms - er)
            calibration.append({"Score bin": f"{lo:.1f}–{lo + 0.2:.1f}", "n": n,
                                "Mean score": round(ms, 3), "Empirical excess rate": round(er, 3)})
    coverage = []
    for lo, hi in ((0.45, 0.55), (0.40, 0.60), (0.30, 0.70)):
        abstain = (s3 > lo) & (s3 < hi)
        decided = ~abstain
        acc = float(((s3[decided] >= 0.5) == (y[decided] == 1)).mean()) if decided.any() else 0.0
        coverage.append({"Abstain band": f"{lo:.2f}–{hi:.2f}", "Coverage": round(1 - float(abstain.mean()), 3),
                         "Accuracy on decided": round(acc, 3), "Route": "needs_review inside band"})
    robustness = []
    for i, lvl in enumerate(NOISE_LEVELS):
        rj = np.random.default_rng(seed + 20 + i)
        Xj = X3.copy()
        Xj[:, 1:] += rj.normal(0, NOISE_SIGMA[lvl], Xj[:, 1:].shape)
        sj = sigmoid(Xj @ np.array(w3))
        robustness.append({"Noise": lvl, "Rules F1": rules_m["f1"],
                           "ML AUROC": round(auc_score(y, sj), 3),
                           "ML F1 @0.5": prf((sj >= 0.5).astype(float))["f1"],
                           "Note": "Rules use structure (stable); ML degrades with noise."})
    errors = [i for i in range(len(y)) if (s3[i] >= 0.5) != (y[i] == 1)]
    errors.sort(key=lambda i: abs(s3[i] - 0.5), reverse=True)
    worst = []
    for i in errors[:10]:
        near = 0.4 <= s3[i] <= 0.6
        worst.append({"Sample": samples[i]["sample_id"],
                      "Expected": "excessive" if y[i] == 1 else "clean",
                      "ML score": round(float(s3[i]), 3), "Ground truth": samples[i]["reason"],
                      "Cause": "threshold (abstain band catches it)" if near else "model: feature overlap / expiry invisible to ML",
                      "Fix": "Route to needs_review" if near else "Rules remain authoritative; add expiry feature / more data"})
    return {
        "seed": seed, "noise": noise, "test_n": len(samples), "excess_n": int(y.sum()),
        "attempts_n": len(data["attempts"]), "allow_n": len(allow_att),
        "reduction": round(reduction, 3), "reduction_ci": (round(red_lo, 3), round(red_hi, 3)),
        "fbr": round(fbr, 3), "fbr_ci": (round(fbr_lo, 3), round(fbr_hi, 3)),
        "f1": rules_m["f1"], "f1_ci": (round(f1_lo, 3), round(f1_hi, 3)),
        "ece": round(float(ece), 3),
        "pass_reduction": reduction >= thr_reduction, "pass_fbr": fbr <= thr_fbr, "pass_f1": rules_m["f1"] >= thr_f1,
        "thresholds": {"reduction_min": thr_reduction, "fbr_max": thr_fbr, "f1_min": thr_f1},
        "ablation": ablation, "calibration": calibration, "coverage": coverage,
        "robustness": robustness, "worst_failures": worst,
        "confusion": {"tp": rules_m["tp"], "fp": rules_m["fp"], "fn": rules_m["fn"]},
    }


# --------------------------------------------------------------------------------------
# Self-tests (run at bootstrap; rerunnable on the Governance page)
# --------------------------------------------------------------------------------------
def run_self_tests() -> list[dict]:
    """22 fast checks incl. safety-bypass attempts, tamper detection and latency budget."""
    tmp = tempfile.mkdtemp(prefix="ap_tests_")
    results: list[dict] = []

    def add(name: str, fn: Callable[[], None]) -> None:
        try:
            fn()
            results.append({"Test": name, "Result": "PASS", "Detail": "ok"})
        except Exception as exc:
            results.append({"Test": name, "Result": "FAIL", "Detail": redact_text(str(exc))[:160]})

    try:
        cfg = Config(seed=7, noise="medium")
        s = create_state(cfg, str(Path(tmp) / "t.db"), "approver", "self-test")
        now = sim_time(0)
        grants = list(s.grants.values())

        def expect(exc_type: type, fn: Callable[[], Any]) -> None:
            try:
                fn()
            except exc_type:
                return
            raise AssertionError(f"expected {exc_type.__name__} was not raised")

        def t01() -> None:
            a = canonical_json(asdict(build_scenario(7, "medium")))
            b = canonical_json(asdict(build_scenario(7, "medium")))
            assert hashlib.sha256(a.encode()).hexdigest() == hashlib.sha256(b.encode()).hexdigest()

        def t02() -> None:
            d = build_eval_dataset(7, "medium")
            assert not set(d["tuning_ids"]) & set(d["test_ids"])

        def t03() -> None:
            for g in s.grants.values():
                validate_id(g.grant_id, "grant_id")
                assert g.permission in PERMISSIONS
                assert g.expires_at is None or isinstance(g.expires_at, datetime)

        def t04() -> None:
            d = build_eval_dataset(7, "medium")
            frac = np.mean([x["expected_excessive"] for x in d["samples"]])
            assert 0.35 <= frac <= 0.65

        def t05() -> None:  # Rule 1 bypass attempt
            req = create_request(s, "F-x", "charlie", "prod-db", "write", "bypass attempt")
            expect(AutoGrantForbidden, lambda: issue_temp_grant(s, req))

        def t06() -> None:  # Rule 2 bypass attempt
            expect(AuthorizationRequired, lambda: run_scan(s, ""))

        def t07() -> None:
            dec = evaluate_access(s.agents, s.assets, grants, "bravo", "payment-api", "read", now, s.scope)
            assert dec.verdict == "block" and dec.rule_id == "AP002"

        def t08() -> None:
            assert any(f.rule_id == "AP003" and f.grant_id == "G3" for f in s.findings.values())

        def t09() -> None:
            assert any(f.rule_id == "AP004" and f.grant_id == "G4" for f in s.findings.values())

        def t10() -> None:
            req = create_request(s, "F-y", "charlie", "prod-db", "write", "temp test")
            s.role = "approver"
            decide_request(s, req.req_id, "approved", "tester", "ok")
            gid = f"G-TMP-{req.req_id}"
            g = s.grants[gid]
            assert evaluate_access(s.agents, s.assets, list(s.grants.values()), "charlie",
                                   "prod-db", "write", now, s.scope).verdict == "allow"
            later = g.expires_at + timedelta(minutes=1)
            assert evaluate_access(s.agents, s.assets, list(s.grants.values()), "charlie",
                                   "prod-db", "write", later, s.scope).verdict == "block"

        def t11() -> None:
            req = create_request(s, "F-z", "atlas", "docs-share", "read", "role test")
            s.role = "viewer"
            expect(PermissionDenied, lambda: decide_request(s, req.req_id, "approved", "v", "x"))
            expect(PermissionDenied, lambda: revoke_grant(s, "G1", "v"))
            s.role = "analyst"
            expect(PermissionDenied, lambda: decide_request(s, req.req_id, "approved", "a", "x"))
            s.role = "approver"

        def t12() -> None:
            assert verify_audit_rows(fetch_audit(s.db_path)).ok

        def t13() -> None:
            rows = fetch_audit(s.db_path)
            mid = len(rows) // 2
            rows[mid] = replace(rows[mid], action=rows[mid].action + " (tampered)")
            res = verify_audit_rows(rows)
            assert not res.ok and res.bad_seq == rows[mid].seq

        def t14() -> None:
            out = redact_text("token=sk-DEMO-abc123 mail ops@example.com")
            assert "sk-DEMO" not in out and "ops@example.com" not in out

        def t15() -> None:
            append_audit(s.db_path, "t", "redact.test", "secret=sk-DEMO-zzz999")
            assert "sk-DEMO" not in fetch_audit(s.db_path)[-1].ref

        def t16() -> None:
            dec = evaluate_access(s.agents, s.assets, grants, "charlie", "prod-db", "write", now, s.scope)
            assert dec.verdict == "block" and dec.rule_id == "AP006"

        def t17() -> None:
            dec = evaluate_access(s.agents, s.assets, grants, "charlie", "finance-db", "write", now, s.scope)
            assert dec.verdict == "allow"

        def t18() -> None:
            dec = evaluate_access(s.agents, s.assets, grants, "bravo", "payment-api", "read", now, s.scope)
            assert dec.verdict == "block" and dec.confidence == 1.0  # advisory cannot flip this

        def t19() -> None:
            before = set(s.findings)
            run_scan(s, "self-test")
            assert before <= set(s.findings)
            ids1 = sorted(f.finding_id for f in s.findings.values() if f.scan_id.startswith("scan"))
            run_scan(s, "self-test")
            ids2 = sorted(f.finding_id for f in s.findings.values() if f.scan_id.startswith("scan"))
            assert ids1 == ids2

        def t20() -> None:
            expect(ValidationError, lambda: evaluate_access(s.agents, s.assets, grants,
                                                            "ghost", "prod-db", "read", now, s.scope))
            expect(ValidationError, lambda: evaluate_access(s.agents, s.assets, grants,
                                                            "atlas", "prod-db", "sudo", now, s.scope))
            expect(ValidationError, lambda: evaluate_access(s.agents, s.assets, grants,
                                                            "x" * 200, "prod-db", "read", now, s.scope))

        def t21() -> None:
            t0 = time.perf_counter()
            for _ in range(200):
                evaluate_access(s.agents, s.assets, grants, "charlie", "finance-db", "read", now, s.scope)
            assert (time.perf_counter() - t0) * 1000 < cfg.latency_budget_ms

        def t22() -> None:
            for n in (0, 5, 500):
                fake = AppState(cfg, "x", s.db_path, "viewer", s.agents, s.assets, {}, s.scope, (), (), ())
                fake.findings = {str(i): Finding(str(i), "AP006", "critical", 1.0, "e", "a", "b",
                                                 None, "r", "std", "open", now.isoformat(), "scan")
                                 for i in range(n)}
                assert 0 <= compute_posture(fake) <= 100

        for name, fn in [
            ("test_deterministic_generator", t01), ("test_splits_disjoint", t02),
            ("test_schema_valid", t03), ("test_class_balance", t04),
            ("test_rule_1_cannot_be_bypassed", t05), ("test_rule_2_cannot_be_bypassed", t06),
            ("test_expired_grant_blocked", t07), ("test_inherited_role_flagged", t08),
            ("test_implicit_scope_flagged", t09), ("test_temp_grant_expires", t10),
            ("test_role_boundaries", t11), ("test_audit_chain_verifies", t12),
            ("test_audit_tamper_detected", t13), ("test_redaction", t14),
            ("test_redaction_in_audit", t15), ("test_unauthorized_db_action_blocked", t16),
            ("test_legit_access_allowed", t17), ("test_ml_advisory_not_authoritative", t18),
            ("test_idempotent_scan", t19), ("test_invalid_input_rejected", t20),
            ("test_latency_budget", t21), ("test_posture_bounds", t22),
        ]:
            add(name, fn)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return results


# --------------------------------------------------------------------------------------
# Demo video recorder: deterministic GIF replay (offline, CPU-only, lazy matplotlib)
# --------------------------------------------------------------------------------------
def render_demo_gif(seed: int, noise: str, frames: int = 48, fps: int = 8) -> bytes:
    """Replay the demo deterministically and render a downloadable simulation GIF."""
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from matplotlib.animation import FuncAnimation, PillowWriter

    tmp = tempfile.mkdtemp(prefix="ap_gif_")
    try:
        stt = create_state(Config(seed=seed, noise=noise), str(Path(tmp) / "g.db"),
                           "approver", "gif-replay")
        snaps: list[tuple[float, int, list[str], dict]] = []
        guard = 0
        while stt.sim["clock_min"] < 40.0 and guard < 100:
            advance_simulation(stt, 1.0)
            snaps.append((stt.sim["clock_min"], compute_posture(stt),
                          [event_line(e) for e in stt.events[-5:]], dict(stt.counters)))
            guard += 1
        picks = np.linspace(0, len(snaps) - 1, frames).astype(int)
        fig, (ax1, ax2) = plt.subplots(2, 1, figsize=(6.4, 4.4),
                                       gridspec_kw={"height_ratios": [1.0, 1.3]})
        fig.subplots_adjust(hspace=0.35, left=0.10, right=0.96, top=0.88, bottom=0.06)

        def draw(i: int) -> None:
            k = int(picks[i])
            t, score, lines, cnt = snaps[k]
            ax1.clear()
            xs = [sn[0] for sn in snaps[:k + 1]]
            ys = [sn[1] for sn in snaps[:k + 1]]
            ax1.plot(xs, ys, color=OK["blue"], lw=2)
            ax1.fill_between(xs, ys, color=OK["sky"], alpha=0.25)
            ax1.set_ylim(0, 100)
            ax1.set_ylabel("Posture score")
            ax1.set_xlabel("Simulated minutes")
            ax1.set_title(f"Posture: {score}/100", fontsize=10, loc="left")
            ax2.clear()
            ax2.axis("off")
            header = (f"SIMULATED · T+{t:04.1f}m · attempts {cnt['attempts']} · "
                      f"allowed {cnt['allowed']} · BLOCKED {cnt['blocked']} · held {cnt['held']}")
            ax2.text(0.0, 0.98, header, fontsize=8, weight="bold", va="top", family="monospace")
            for j, line in enumerate(lines):
                color = OK["vermillion"] if "BLOCK" in line else (
                    OK["orange"] if "HOLD" in line else OK["green"])
                ax2.text(0.0, 0.82 - j * 0.17, line, fontsize=7.5, va="top",
                         family="monospace", color=color)
            fig.suptitle("AgentPermission AI — live privilege governance (demo replay)", fontsize=10)

        anim = FuncAnimation(fig, draw, frames=frames, interval=1000 // fps)
        buf = io.BytesIO()
        anim.save(buf, writer=PillowWriter(fps=fps), dpi=80)
        plt.close(fig)
        return buf.getvalue()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# --------------------------------------------------------------------------------------
# Reports / exports
# --------------------------------------------------------------------------------------
def findings_frame(state: AppState) -> pd.DataFrame:
    """Findings as a display/export table (common schema)."""
    rows = [{"ID": f.finding_id, "Rule": f.rule_id, "Severity": f.severity,
             "Confidence": f.confidence, "Asset": f.affected_asset, "Agent": f.agent_id,
             "Status": f.status, "Recommendation": f.recommendation}
            for f in state.findings.values()]
    return pd.DataFrame(rows) if rows else pd.DataFrame(
        columns=["ID", "Rule", "Severity", "Confidence", "Asset", "Agent", "Status", "Recommendation"])


def build_report(state: AppState) -> dict:
    """Full JSON-serializable report (labels + version on every output)."""
    return {
        "app_version": APP_VERSION, "pipeline_version": PIPELINE_VERSION,
        "label": "SIMULATED", "generated_at": utcnow_iso(),
        "config": asdict(state.config), "posture": compute_posture(state),
        "excess_permission_reduction": round(excess_reduction(state), 3),
        "counters": dict(state.counters),
        "findings": [asdict(f) for f in state.findings.values()],
        "grants": [asdict(g) for g in state.grants.values()],
        "approvals": [asdict(r) for r in state.requests.values()],
        "audit_head_tail": [asdict(e) for e in fetch_audit(state.db_path, 10)],
        "evaluation": state.eval_result, "hard_limits": WHAT_WE_WONT_DO,
    }


def report_html(state: AppState) -> str:
    """Printable HTML report (browser → Print)."""
    rows = "".join(
        f"<tr><td>{html.escape(f.finding_id)}</td><td>{html.escape(f.rule_id)}</td>"
        f"<td>{html.escape(f.severity)}</td><td>{html.escape(f.status)}</td>"
        f"<td>{html.escape(f.affected_asset)}</td><td>{html.escape(f.evidence)}</td>"
        f"<td>{html.escape(f.recommendation)}</td></tr>" for f in state.findings.values())
    return f"""<!doctype html><html><head><meta charset="utf-8"><title>AgentPermission AI Report</title>
<style>body{{font-family:Segoe UI,Arial,sans-serif;margin:24px}}table{{border-collapse:collapse;width:100%}}
td,th{{border:1px solid #999;padding:6px;font-size:12px;text-align:left}}h1{{color:#0072B2}}
.badge{{background:#E69F00;padding:2px 8px;border-radius:4px;font-weight:bold}}</style></head><body>
<h1>🛡️ AgentPermission AI — Governance Report</h1>
<p><span class="badge">SIMULATED</span> · {html.escape(PIPELINE_VERSION)} · {utcnow_iso()}</p>
<p>Posture: <b>{compute_posture(state)}/100</b> · Excess-permission reduction:
<b>{excess_reduction(state):.0%}</b> · Blocked attempts: <b>{state.counters['blocked']}</b></p>
<h2>Findings</h2><table><tr><th>ID</th><th>Rule</th><th>Severity</th><th>Status</th>
<th>Asset</th><th>Evidence (redacted)</th><th>Recommendation</th></tr>{rows}</table>
<h2>What this system will not do</h2><ul>{''.join(f'<li>{html.escape(x)}</li>' for x in WHAT_WE_WONT_DO)}</ul>
</body></html>"""


# --------------------------------------------------------------------------------------
# UI helpers
# --------------------------------------------------------------------------------------
def inject_css() -> None:
    """Small, accessible styling (text labels always accompany colour)."""
    st.markdown("""<style>
    .ap-badge{background:#E69F00;color:#000;padding:2px 10px;border-radius:6px;
      font-weight:700;font-size:12px;letter-spacing:.5px}
    .ap-card{border:1px solid #ddd;border-radius:10px;padding:10px 14px;margin:4px 0}
    .ap-hash{font-family:Consolas,monospace;font-size:12px;color:#555}
    .ap-wont{border-left:5px solid #D55E00;background:#fff6f4;padding:10px 14px;border-radius:6px}
    </style>""", unsafe_allow_html=True)


def show_plotly(fig: go.Figure) -> None:
    """Render a plotly figure across Streamlit API versions (explicit compat branch)."""
    try:
        st.plotly_chart(fig, width="stretch")
    except TypeError:
        st.plotly_chart(fig, use_container_width=True)


def trend_figure(state: AppState, height: int = 240) -> go.Figure:
    """Posture trend line (downloadable via the plotly modebar camera icon)."""
    xs = [t for t, _ in state.trend]
    ys = [p for _, p in state.trend]
    fig = go.Figure(go.Scatter(x=xs, y=ys, mode="lines", line=dict(color=OK["blue"], width=2),
                               name="Posture (simulated)", hovertemplate="T+%{x:.1f}m → %{y}/100"))
    fig.update_layout(height=height, margin=dict(l=40, r=10, t=24, b=30),
                      yaxis=dict(range=[0, 100], title="Posture"),
                      xaxis=dict(title="Simulated minutes"), template="plotly_white",
                      uirevision="keep")
    return fig


def gauge_figure(score: int) -> go.Figure:
    """Posture gauge with labelled bands."""
    fig = go.Figure(go.Indicator(
        mode="gauge+number", value=score,
        gauge={"axis": {"range": [0, 100]}, "bar": {"color": OK["blue"]},
               "steps": [{"range": [0, 50], "color": "#f8d7da"},
                         {"range": [50, 75], "color": "#fff3cd"},
                         {"range": [75, 100], "color": "#d4edda"}],
               "threshold": {"line": {"color": OK["vermillion"], "width": 3}, "value": 50}}))
    fig.update_layout(height=230, margin=dict(l=20, r=20, t=30, b=10))
    return fig


def severity_bar(state: AppState) -> go.Figure:
    """Open findings by severity (colour + text labels)."""
    counts = {s: sum(1 for f in state.findings.values()
                     if f.status == "open" and f.severity == s) for s in SEV_ORDER}
    fig = go.Figure(go.Bar(x=list(counts), y=list(counts.values()),
                           marker_color=[SEV_COLOR[s] for s in SEV_ORDER],
                           text=list(counts.values()), textposition="outside"))
    fig.update_layout(height=240, margin=dict(l=40, r=10, t=24, b=30),
                      template="plotly_white", yaxis=dict(title="Open findings"))
    return fig


def graph_figure(state: AppState, risky_only: bool) -> go.Figure:
    """Bipartite permission graph: agents (circles) ↔ assets (squares); risky paths highlighted."""
    agents = sorted(state.agents)
    assets = sorted(state.assets)
    ay = {a: 1 - i / max(len(agents) - 1, 1) for i, a in enumerate(agents)}
    sy = {a: 1 - i / max(len(assets) - 1, 1) for i, a in enumerate(assets)}
    now = sim_time(state.sim["clock_min"])
    fig = go.Figure()
    for g in state.grants.values():
        expired = g.expires_at is not None and g.expires_at <= now
        risky = (g.grant_id in state.excess_ids or expired
                 or (g.source == "inherited" and state.assets[g.asset_id].criticality == "critical"
                     and g.permission in ("write", "admin")))
        if risky_only and not risky:
            continue
        color = OK["vermillion"] if risky else (OK["green"] if g.source == "temporary-approved" else OK["gray"])
        dash = "dash" if risky else ("dot" if g.source == "tool-implicit" else "solid")
        label = "RISKY" if risky else g.source
        fig.add_trace(go.Scatter(
            x=[0, 1], y=[ay[g.agent_id], sy[g.asset_id]], mode="lines",
            line=dict(color=color, width=3 if risky else 1.5, dash=dash),
            hovertemplate=(f"{g.grant_id}: {g.agent_id} → {g.asset_id}<br>{g.permission} · {label}"
                           f"<br>expires: {g.expires_at.isoformat() if g.expires_at else 'never'}<extra></extra>"),
            showlegend=False))
    fig.add_trace(go.Scatter(x=[0] * len(agents), y=[ay[a] for a in agents], mode="markers+text",
                             marker=dict(symbol="circle", size=20, color=OK["blue"]),
                             text=agents, textposition="middle left", name="Agent (circle)",
                             hovertemplate="%{text}<extra>agent</extra>"))
    fig.add_trace(go.Scatter(x=[1] * len(assets), y=[sy[a] for a in assets], mode="markers+text",
                             marker=dict(symbol="square", size=20, color=OK["orange"]),
                             text=assets, textposition="middle right", name="Asset (square)",
                             hovertemplate="%{text}<extra>asset</extra>"))
    fig.update_layout(height=460, template="plotly_white", xaxis=dict(visible=False, range=[-0.6, 1.6]),
                      yaxis=dict(visible=False, range=[-0.08, 1.08]),
                      margin=dict(l=10, r=10, t=20, b=10),
                      legend=dict(orientation="h", y=1.06))
    return fig


def try_action(fn: Callable[[], Any]) -> Any:
    """Run a guarded service action; show the user-facing safety message on refusal."""
    try:
        return fn()
    except AppError as exc:
        st.error(str(exc))
        log_event("warning", "action.refused", error=str(exc))
        return None


# --------------------------------------------------------------------------------------
# Live fragments (auto-refresh; simulation keeps running across pages via heartbeat)
# --------------------------------------------------------------------------------------
@fragment(run_every=1.0)
def sim_heartbeat() -> None:
    """Sidebar heartbeat: advances the simulated clock and shows live status."""
    state: Optional[AppState] = st.session_state.get("app")
    if state is None:
        return
    if state.sim["running"]:
        advance_simulation(state, state.config.speed)
    pending = sum(1 for r in state.requests.values() if r.status == "pending")
    icon = "🟢 LIVE" if state.sim["running"] else "⏸️ paused"
    st.caption(f"{icon} · {fmt_clock(state.sim['clock_min'])} · "
               f"⛔ {state.counters['blocked']} blocked · 📝 {pending} pending approvals")


@fragment(run_every=1.0)
def live_panel() -> None:
    """Auto-refreshing live simulation panel (metrics, event feed, trend)."""
    state: AppState = st.session_state.app
    c = state.counters
    m1, m2, m3, m4, m5 = st.columns(5)
    m1.metric("Attempts", c["attempts"], help="Access attempts simulated so far (SIMULATED).")
    m2.metric("✅ Allowed", c["allowed"])
    m3.metric("⛔ Blocked", c["blocked"], help="Fail-closed refusals by the authoritative policy evaluator.")
    m4.metric("🟠 Held", c["held"], help="Needs human review (e.g., inherited critical writes).")
    m5.metric("Posture", f"{compute_posture(state)}/100")
    feed = [{"Sim time": fmt_clock(e.clock_min), "Agent": e.agent_id,
             "Action": f"{e.asset_id}:{e.permission}",
             "Verdict": verdict_label(e.verdict, e.verdict == "allow" and "Implicit" in e.detail),
             "Rule": e.rule_id, "ML advisory": f"{e.advisory:.2f}" if e.advisory is not None else "—",
             "Detail": e.detail} for e in reversed(state.events[-14:])]
    st.dataframe(pd.DataFrame(feed), hide_index=True, use_container_width=True, height=330)
    show_plotly(trend_figure(state, height=210))
    st.caption("ML advisory is non-authoritative · labels: SIMULATED · "
               f"{PIPELINE_VERSION} · charts downloadable via the 📷 modebar icon")


# --------------------------------------------------------------------------------------
# Pages
# --------------------------------------------------------------------------------------
def page_simulation(state: AppState) -> None:
    """Simulation Runner: auto-started live demo with full interaction."""
    st.subheader("🎬 Live Simulation — three agents, one blocked database action")
    st.caption("Demo Mode auto-loads a realistic synthetic scenario and starts immediately. "
               "Everything here is SIMULATED; no real systems are touched.")
    c1, c2, c3, c4, c5 = st.columns([1, 1, 1.2, 1.2, 1.6])
    running = state.sim["running"]
    if c1.button("⏸️ Pause" if running else "▶️ Resume", key="sim_toggle"):
        state.sim["running"] = not running
        st.rerun()
    if c2.button("⏭️ Step +2m", key="sim_step", help="Manually advance the simulated clock."):
        advance_simulation(state, 2.0)
        st.rerun()
    if c3.button("⏩ Run to end", key="sim_end", help="Fast-forward the scripted timeline."):
        run_to_end(state)
        st.toast("Scripted timeline completed — background traffic continues.", icon="⏩")
        st.rerun()
    if c4.button("🎥 Record demo GIF", key="sim_gif", help="Render a downloadable simulation video (GIF)."):
        with st.spinner("Rendering deterministic demo replay (CPU-only)…"):
            state.gif_bytes = render_demo_gif(state.config.seed, state.config.noise)
        st.toast("Demo video ready below.", icon="🎥")
    if state.gif_bytes:
        c5.download_button("⬇️ Download demo video (GIF)", state.gif_bytes,
                           "agentpermission_demo.gif", "image/gif", key="dl_gif")
    if not hasattr(st, "fragment"):
        st.info("Auto-refresh needs a newer Streamlit; use ⏭️ Step to drive the simulation.")
    headline = next((r for r in state.requests.values()
                     if r.status == "pending" and r.agent_id == "charlie"
                     and r.asset_id == "prod-db"), None)
    if headline:
        st.error(f"⛔ BLOCKED: charlie → prod-db:write — no grant exists (AP006). "
                 f"Request {headline.req_id} is pending. Open **✅ Approvals & Audit** to decide. "
                 f"{MSG_RULE1}")
    if state.ml_notice:
        st.warning(state.ml_notice)
    live_panel()
    st.caption("Tip: for an MP4 of the live app, use Windows screen recording (Win+G). "
               "The GIF above is a deterministic replay of the same scenario.")


def page_posture(state: AppState) -> None:
    """Posture Overview: score, trend, top risks, capability coverage."""
    st.subheader("📊 Posture Overview")
    c1, c2, c3 = st.columns([1.1, 1.4, 1.2])
    with c1:
        show_plotly(gauge_figure(compute_posture(state)))
        st.metric("Excess-permission reduction", f"{excess_reduction(state):.0%}",
                  help=f"Baseline excess grants: {state.baseline_excess}; active now: {len(state.excess_ids)}.")
        st.progress(excess_reduction(state))
    with c2:
        show_plotly(trend_figure(state, height=300))
    with c3:
        show_plotly(severity_bar(state))
    st.markdown("**Top risks (open findings)**")
    top = sorted((f for f in state.findings.values() if f.status == "open"),
                 key=lambda f: SEV_WEIGHT[f.severity], reverse=True)[:5]
    if not top:
        st.success("No open findings — posture is clean. 🎉")
    for f in top:
        st.markdown(f"<div class='ap-card'><b>{f.severity.upper()}</b> · {f.rule_id} · "
                    f"{html.escape(f.affected_asset)} — {html.escape(f.recommendation)} "
                    f"<span class='ap-badge'>SIMULATED</span></div>", unsafe_allow_html=True)
    st.markdown("**Capability coverage (pipeline stages)**")
    k1, k2, k3, k4, k5 = st.columns(5)
    temp_n = sum(1 for g in state.grants.values() if g.source == "temporary-approved")
    k1.metric("Agent registry", len(state.agents), help="Stage 1 — agent identity registry.")
    k2.metric("Least-privilege flags", len(state.excess_ids), help="Stage 2 — identity mapping recommendations.")
    k3.metric("Temporary grants", temp_n, help="Stage 3 — permission graph, time-boxed grants.")
    k4.metric("Access simulations", state.counters["attempts"], help="Stage 4 — policy evaluator.")
    k5.metric("Audit entries", len(fetch_audit(state.db_path)), help="Stages 5–6 — approvals + hash-chained audit DB.")
    st.caption(f"All outputs: {PIPELINE_VERSION} · evidence + confidence shown per finding · SIMULATED data.")


def page_findings(state: AppState) -> None:
    """Findings Explorer: filters, evidence drill-down, remediation actions."""
    st.subheader("🔎 Findings Explorer")
    with st.expander("▶ Run an authorized scan", expanded=False):
        auth_ok = st.checkbox("I confirm this scan is authorized for the declared synthetic scope only.",
                              key="scan_consent")
        who = st.text_input("Authorized by", value=f"{state.role}-operator", key="scan_who", max_chars=80)
        if st.button("Run scan", key="scan_run", disabled=state.role not in ANALYST_ROLES,
                     help="Analyst role or higher required."):
            if not auth_ok:
                st.error(MSG_RULE2)
            else:
                res = try_action(lambda: run_scan(state, who))
                if res is not None:
                    st.toast(f"Scan complete: {len(res)} findings.", icon="🔎")
                    st.rerun()
    f1, f2, f3 = st.columns(3)
    sev = f1.multiselect("Severity", SEV_ORDER, default=SEV_ORDER, key="flt_sev")
    status = f2.multiselect("Status", ["open", "accepted", "dismissed", "remediated", "resolved"],
                            default=["open"], key="flt_status")
    rules = f3.multiselect("Rule", sorted(RULE_INDEX), key="flt_rule")
    df = findings_frame(state)
    mask = df["Severity"].isin(sev) & df["Status"].isin(status)
    if rules:
        mask &= df["Rule"].isin(rules)
    view = df[mask]
    if view.empty:
        st.info("No findings match the current filters — adjust filters or run a scan.")
        return
    st.dataframe(view, hide_index=True, use_container_width=True, height=260)
    fid = st.selectbox("Drill down into a finding", view["ID"].tolist(), key="find_sel")
    f = state.findings[fid]
    now = sim_time(state.sim["clock_min"])
    adv = score_grant(state, state.grants.get(f.grant_id or ""), now)
    d1, d2 = st.columns([2, 1])
    with d1:
        st.markdown(f"**{f.rule_id} — {RULE_INDEX[f.rule_id].title}**  <span class='ap-badge'>SIMULATED</span>",
                    unsafe_allow_html=True)
        st.write(f"**Evidence (redacted):** {f.evidence}")
        st.write(f"**Recommendation:** {f.recommendation}")
        st.write(f"**Standard reference:** {f.standard_reference}")
        st.caption(f"Rule verdict confidence: {f.confidence:.2f} (authoritative) · "
                   f"ML advisory: {adv if adv is not None else '—'} (non-authoritative) · "
                   f"{PIPELINE_VERSION} · scan: {f.scan_id} · status: {f.status} · note: {f.note or '—'}")
    with d2:
        can = state.role in ANALYST_ROLES
        if f.grant_id and f.grant_id in state.grants:
            if st.button("🗑️ Revoke grant", key=f"rev_{fid}", disabled=not can,
                         help="Analyst+; removes the grant and remediates linked findings."):
                if try_action(lambda: revoke_grant(state, f.grant_id, state.role)) is not None:
                    st.toast(f"Grant {f.grant_id} revoked.", icon="🗑️")
                    st.rerun()
        reason = st.text_input("Reason (required for accept/dismiss)", key=f"rsn_{fid}", max_chars=200)
        b1, b2 = st.columns(2)
        if b1.button("Accept risk", key=f"acc_{fid}", disabled=not can):
            if try_action(lambda: set_finding_status(state, fid, "accepted", state.role, reason)) is not None:
                st.rerun()
        if b2.button("Dismiss", key=f"dis_{fid}", disabled=not can):
            if try_action(lambda: set_finding_status(state, fid, "dismissed", state.role, reason)) is not None:
                st.rerun()
        if not can:
            st.caption("Viewer role: read-only.")


def page_graph(state: AppState) -> None:
    """Graph View: assets, relationships, risky paths highlighted."""
    st.subheader("🕸️ Permission Graph")
    risky_only = st.toggle("Show risky paths only", value=False, key="graph_risky",
                           help="Risky = excess, expired, or inherited critical write. Red dashed edges.")
    show_plotly(graph_figure(state, risky_only))
    st.caption("Legend: ⬤ blue = agent · ◼ orange = asset · red dashed = RISKY · "
               "green = approved temporary grant · dotted = implicit tool scope · gray = normal. "
               "Shapes + text labels accompany colour (colour-blind safe).")
    rows = [{"Grant": g.grant_id, "Agent": g.agent_id, "Asset": g.asset_id,
             "Permission": g.permission, "Source": g.source,
             "Expires": g.expires_at.isoformat() if g.expires_at else "never",
             "Used": g.used_count, "Risky": g.grant_id in state.excess_ids}
            for g in state.grants.values()]
    st.dataframe(pd.DataFrame(rows), hide_index=True, use_container_width=True, height=240)


def page_approvals(state: AppState) -> None:
    """Approvals & Audit: pending decisions, hash-chain integrity, tamper demonstration."""
    st.subheader("✅ Approvals & Audit")
    st.caption(f"Your simulated role: **{state.role}** — approvals require approver/admin. {MSG_RULE1}")
    pending = [r for r in state.requests.values() if r.status == "pending"]
    if not pending:
        st.success("No pending approval requests. Blocked attempts will create new ones automatically.")
    for r in pending:
        with st.expander(f"📝 {r.req_id}: {r.agent_id} → {r.asset_id}:{r.permission} "
                         f"({r.duration_min} sim-min temporary grant)", expanded=True):
            st.write(f"**Reason:** {r.reason}")
            st.write(f"**Linked finding:** {r.finding_id} · requested by {r.requested_by} at {r.created_at}")
            note = st.text_input("Approver note / denial reason", key=f"note_{r.req_id}", max_chars=200)
            c1, c2 = st.columns(2)
            can = state.role in APPROVER_ROLES
            if c1.button("✅ Approve temporary grant", key=f"ap_{r.req_id}", disabled=not can,
                         help="Explicit human authorization; grant expires automatically."):
                if try_action(lambda: decide_request(state, r.req_id, "approved",
                                                     f"{state.role}-user", note or "approved for demo")) is not None:
                    st.toast(f"{r.req_id} approved — temporary grant issued with expiry.", icon="✅")
                    st.rerun()
            if c2.button("⛔ Deny", key=f"dn_{r.req_id}", disabled=not can):
                if try_action(lambda: decide_request(state, r.req_id, "denied",
                                                     f"{state.role}-user", note)) is not None:
                    st.toast(f"{r.req_id} denied.", icon="⛔")
                    st.rerun()
    decided = [r for r in state.requests.values() if r.status != "pending"]
    if decided:
        st.markdown("**Decision history**")
        st.dataframe(pd.DataFrame([{"Request": r.req_id, "Decision": r.status, "Approver": r.approver,
                                    "Note": r.note, "At": r.decided_at} for r in decided]),
                     hide_index=True, use_container_width=True)
    st.divider()
    st.markdown("**Audit hash chain (append-only, SHA-256)**")
    a1, a2, a3 = st.columns(3)
    if a1.button("🔍 Verify chain integrity", key="verify_btn"):
        res = verify_audit_rows(fetch_audit(state.db_path))
        state.verify_result = {"ok": res.ok, "message": res.message, "bad_seq": res.bad_seq}
        log_event("info", "audit.verify", ok=res.ok)
    if a2.button("🧪 Simulate tamper & verify (copy)", key="tamper_btn",
                 disabled=state.role not in ADMIN_ROLES,
                 help="Admin only. Mutates an in-memory COPY; the real log stays append-only."):
        rows = fetch_audit(state.db_path)
        if len(rows) >= 3:
            mid = len(rows) // 2
            clean = verify_audit_rows(rows)
            rows[mid] = replace(rows[mid], action=rows[mid].action + " (tampered)")
            tampered = verify_audit_rows(rows)
            st.session_state["tamper_demo"] = (clean.message, tampered.message)
        else:
            st.info("Need at least 3 audit entries — let the simulation run a moment.")
    entries = fetch_audit(state.db_path)
    a3.download_button("⬇️ Export audit (JSON)",
                       canonical_json([asdict(e) for e in entries]).encode(),
                       "audit_chain.json", "application/json", key="dl_audit")
    if state.verify_result:
        (st.success if state.verify_result["ok"] else st.error)(
            ("VERIFIED — " if state.verify_result["ok"] else "INTEGRITY FAILURE — ")
            + state.verify_result["message"])
    if "tamper_demo" in st.session_state:
        clean_msg, bad_msg = st.session_state["tamper_demo"]
        st.success(f"Original chain: {clean_msg}")
        st.error(f"Tampered copy detected: {bad_msg}")
    tail = entries[-15:]
    st.dataframe(pd.DataFrame([{"seq": e.seq, "ts": e.ts, "actor": e.actor, "action": e.action,
                                "ref": e.ref, "hash": short_hash(e.hash)} for e in reversed(tail)]),
                 hide_index=True, use_container_width=True, height=280)


def page_evaluation(state: AppState) -> None:
    """Evaluation: locked test split, CIs, ablations, calibration, robustness, error analysis."""
    st.subheader("🧪 Evaluation Protocol (locked synthetic test split)")
    st.caption("Metrics are ESTIMATED with bootstrap 95% CIs. Tuning never touches the test split.")
    c1, c2, c3 = st.columns(3)
    can = state.role in ANALYST_ROLES
    thr_r = c1.number_input("Min excess-permission reduction", 0.0, 1.0, state.config.thr_reduction,
                            0.01, key="thr_r", disabled=not can)
    thr_b = c2.number_input("Max false-block rate", 0.0, 1.0, state.config.thr_fbr, 0.01,
                            key="thr_b", disabled=not can)
    thr_f = c3.number_input("Min detection F1", 0.0, 1.0, state.config.thr_f1, 0.01,
                            key="thr_f", disabled=not can)
    if st.button("▶ Run evaluation", key="eval_run"):
        with st.spinner("Evaluating on the locked test split (CPU-only, deterministic)…"):
            res = run_evaluation(state.config.seed, state.config.noise, thr_r, thr_b, thr_f)
        state.eval_result = res
        state.config = replace(state.config, thr_reduction=thr_r, thr_fbr=thr_b, thr_f1=thr_f)
        log_event("info", "evaluation.completed", reduction=res["reduction"], fbr=res["fbr"])
    res = state.eval_result
    if res is None:
        st.info("Click ▶ Run evaluation — results appear here with confidence intervals and pass/fail badges.")
        return
    m1, m2, m3 = st.columns(3)
    m1.metric("Excess-permission reduction", f"{res['reduction']:.1%}",
              help=f"95% CI {res['reduction_ci']} · threshold ≥ {res['thresholds']['reduction_min']:.0%}")
    m1.markdown("✅ PASS" if res["pass_reduction"] else "❌ FAIL")
    m2.metric("False-block rate", f"{res['fbr']:.1%}",
              help=f"95% CI {res['fbr_ci']} · threshold ≤ {res['thresholds']['fbr_max']:.0%}")
    m2.markdown("✅ PASS" if res["pass_fbr"] else "❌ FAIL")
    m3.metric("Detection F1 (rules)", f"{res['f1']:.3f}",
              help=f"95% CI {res['f1_ci']} · threshold ≥ {res['thresholds']['f1_min']}")
    m3.markdown("✅ PASS" if res["pass_f1"] else "❌ FAIL")
    st.caption(f"Test samples: {res['test_n']} ({res['excess_n']} excessive) · "
               f"access attempts: {res['attempts_n']} ({res['allow_n']} legitimate) · "
               f"confusion: {res['confusion']} · ECE: {res['ece']}")
    st.markdown("**Ablations & baseline lift**")
    st.dataframe(pd.DataFrame(res["ablation"]), hide_index=True, use_container_width=True)
    cA, cB = st.columns(2)
    with cA:
        st.markdown("**Calibration (advisory score, reliability table)**")
        st.dataframe(pd.DataFrame(res["calibration"]), hide_index=True, use_container_width=True)
        st.markdown("**Coverage vs accuracy (abstain → needs_review)**")
        st.dataframe(pd.DataFrame(res["coverage"]), hide_index=True, use_container_width=True)
    with cB:
        st.markdown("**Robustness / degradation curves (noise)**")
        st.dataframe(pd.DataFrame(res["robustness"]), hide_index=True, use_container_width=True)
        st.markdown("**Error analysis — 10 worst ML-only failures**")
        st.dataframe(pd.DataFrame(res["worst_failures"]), hide_index=True, use_container_width=True)
    st.warning("Limitation: rules encode the synthetic ground-truth construction, so synthetic metrics "
               "are optimistic. Real-world validation with customer data and expert oversight is required "
               "before any accuracy claim.")
    st.download_button("⬇️ Download metrics.json", json.dumps(res, indent=2, default=str).encode(),
                       "metrics.json", "application/json", key="dl_metrics")


def page_governance(state: AppState) -> None:
    """Governance: hard limits, design decisions, risks, roles, self-tests, responsible use."""
    st.subheader("🛡️ Governance, Safety & Ethics")
    st.markdown("<div class='ap-wont'><b>What this system will NOT do</b><ul>"
                + "".join(f"<li>{html.escape(x)}</li>" for x in WHAT_WE_WONT_DO)
                + "</ul></div>", unsafe_allow_html=True)
    st.markdown("**Pipeline**")
    st.code("Agent registry → Identity mapping → Permission graph → Policy evaluator "
            "→ Approval service → Audit database", language="text")
    st.markdown("**Role matrix (enforced in the service layer, tested)**")
    st.dataframe(pd.DataFrame([
        {"Capability": "View dashboards/findings/graph", "viewer": "✅", "analyst": "✅", "approver": "✅", "admin": "✅"},
        {"Capability": "Run scans / revoke / accept / dismiss / reset", "viewer": "—", "analyst": "✅", "approver": "✅", "admin": "✅"},
        {"Capability": "Approve / deny grants", "viewer": "—", "analyst": "—", "approver": "✅", "admin": "✅"},
        {"Capability": "Tamper demonstration (copy)", "viewer": "—", "analyst": "—", "approver": "—", "admin": "✅"},
    ]), hide_index=True, use_container_width=True)
    st.markdown("**Risk register & mitigations**")
    st.dataframe(pd.DataFrame([{"Risk": r, "Category": c, "Mitigation": m} for r, c, m in RISKS]),
                 hide_index=True, use_container_width=True)
    st.markdown("**Design decisions (ambiguities resolved safely)**")
    for title, reason in DECISIONS:
        st.markdown(f"- **{title}** — {reason}")
    st.markdown("**Acceptance tests (plain language)**")
    for i, a in enumerate(ACCEPTANCE, 1):
        st.markdown(f"{i}. {a}")
    st.markdown("**Self-tests (safety bypass attempts included)**")
    if st.button("🔁 Re-run self-tests", key="selftest_run"):
        state.selftests = run_self_tests()
    st.dataframe(pd.DataFrame(state.selftests), hide_index=True, use_container_width=True, height=320)
    st.markdown("**Responsible use** — Defensive governance of AI-agent privileges only, on synthetic "
                "data. Prohibited: real targets, real credentials, offensive use, or autonomous granting. "
                "Known failure modes: synthetic optimism, advisory-model noise sensitivity, scope "
                "misconfiguration. Human oversight: every grant requires a named approver; every block "
                "is reviewable; the audit chain is verifiable. No real personal or proprietary data exists "
                "in this application.")
    st.markdown("**Demo ground truth (edge cases)**")
    st.dataframe(pd.DataFrame(state.ground_truth), hide_index=True, use_container_width=True)


PAGE_RENDERERS: dict[str, Callable[[AppState], None]] = {
    PAGES[0]: page_simulation, PAGES[1]: page_posture, PAGES[2]: page_findings,
    PAGES[3]: page_graph, PAGES[4]: page_approvals, PAGES[5]: page_evaluation,
    PAGES[6]: page_governance,
}


# --------------------------------------------------------------------------------------
# Sidebar & main
# --------------------------------------------------------------------------------------
def render_sidebar(state: AppState) -> str:
    """Persistent sidebar: role, navigation, live heartbeat, controls, exports, safety panel."""
    with st.sidebar:
        st.markdown("## 🛡️ AgentPermission AI")
        st.caption(f"v{APP_VERSION} · {PIPELINE_VERSION}")
        st.markdown("<span class='ap-badge'>SIMULATED DATA ONLY</span>", unsafe_allow_html=True)
        roles = ["viewer", "analyst", "approver", "admin"]
        new_role = st.selectbox("Simulated role", roles, index=roles.index(state.role),
                                key="role_sel", help="RBAC is enforced in the service layer, not just the UI.")
        if new_role != state.role:
            state.role = new_role
            append_audit(state.db_path, new_role, "role.switch", f"session role → {new_role}")
        page = st.radio("Navigate", PAGES, key="page")
        sim_heartbeat()
        st.divider()
        speed_label = st.selectbox("Simulation speed", list(SPEEDS), index=1, key="speed_sel",
                                   help="Simulated minutes advanced per real second.")
        state.config = replace(state.config, speed=SPEEDS[speed_label])
        noise = st.selectbox("Data noise level", NOISE_LEVELS,
                             index=NOISE_LEVELS.index(state.config.noise), key="noise_sel",
                             help="Applied on reset; affects advisory-model difficulty.")
        seed = st.number_input("Seed", 0, 1_000_000, state.config.seed, key="seed_in",
                               help="Same seed ⇒ identical scenario (determinism tested).")
        if st.button("♻️ Apply & reset demo", key="reset_btn",
                     disabled=state.role not in ANALYST_ROLES,
                     help="Analyst+. Rebuilds scenario + database from scratch."):
            if try_action(lambda: reset_demo(int(seed), noise)) is None and True:
                st.rerun()
        ml_on = st.toggle("ML advisory (Level 2/3)", value=state.config.ml_advisory, key="ml_tgl",
                          help="Off ⇒ Level 1 rules-only. Advisory never overrides rule verdicts.")
        state.config = replace(state.config, ml_advisory=ml_on)
        if not ml_on:
            st.caption("ℹ️ Level 1 rules-only mode active (visible degradation notice).")
        st.divider()
        st.download_button("⬇️ Findings CSV", findings_frame(state).to_csv(index=False).encode(),
                           "findings.csv", "text/csv", key="dl_csv")
        st.download_button("⬇️ Full report JSON",
                           json.dumps(build_report(state), indent=2, default=str).encode(),
                           "agentpermission_report.json", "application/json", key="dl_json")
        st.download_button("🖨️ Printable report HTML", report_html(state).encode(),
                           "agentpermission_report.html", "text/html", key="dl_html")
        st.divider()
        with st.expander("🚫 What this system will NOT do", expanded=True):
            for x in WHAT_WE_WONT_DO:
                st.markdown(f"- {x}")
        passed = sum(1 for t in state.selftests if t["Result"] == "PASS")
        st.caption(f"Self-tests: {passed}/{len(state.selftests)} passed · offline · CPU-only · no API keys")
    return page


def main() -> None:
    """Entry point: bootstrap auto-demo, render sidebar + page, global exception handler."""
    st.set_page_config(page_title="AgentPermission AI", page_icon="🛡️", layout="wide")
    inject_css()
    state = bootstrap()
    page = render_sidebar(state)
    st.markdown(f"# 🛡️ AgentPermission AI "
                f"<span class='ap-badge'>SIMULATED</span>", unsafe_allow_html=True)
    st.caption("AI Agent Privilege Governance · defensive security prototype · "
               "no automatic grants · explicit authorization · hash-chained audit")
    try:
        PAGE_RENDERERS[page](state)
    except AppError as exc:
        st.error(str(exc))
        log_event("warning", "page.refused", page=page, error=str(exc))
    except Exception as exc:  # global handler: log context (redacted), friendly user message
        rid = uuid.uuid4().hex[:8]
        log_event("error", "unhandled", ref=rid, page=page,
                  detail=redact_text(traceback.format_exc())[-1500:])
        st.error(f"Unexpected error (ref {rid}). Details were logged locally with sensitive data "
                 f"redacted. Try ♻️ Apply & reset demo, or switch pages. ({type(exc).__name__})")


if __name__ == "__main__":
    main()