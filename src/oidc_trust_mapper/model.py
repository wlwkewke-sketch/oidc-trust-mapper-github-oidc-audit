"""Data model for parsed trust policies, workflow uses and findings."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

SEVERITY_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}

_ANSI_RE = re.compile(r"\x1b\[[0-9;:]*[ -/]*[@-~]|\x1b[@-Z\\-_]")


def _clean(value: object, multiline: bool = False) -> str:
    """Drop terminal escape/control characters from untrusted field values."""
    text = _ANSI_RE.sub("", str(value))
    out = []
    for char in text:
        if char in ("\n", "\r"):
            out.append("\n" if multiline and char == "\n" else " ")
        elif char == "\t" or (
            32 <= ord(char) != 127
            and not 128 <= ord(char) <= 159
            and not 0xD800 <= ord(char) <= 0xDFFF
        ):
            out.append(char)
        else:
            out.append(" ")
    return "".join(out)


def _clean_list(values, multiline: bool = False) -> list[str]:
    return [_clean(value, multiline) for value in values]


@dataclass
class RoleTrust:
    cloud: str  # "aws" | "gcp" | "azure"
    name: str
    identifier: str  # ARN, provider resource name, or client-id
    source: str
    subjects: list[str] = field(default_factory=list)
    audiences: list[str] = field(default_factory=list)
    evidence: list[str] = field(default_factory=list)
    privileged: bool = False
    privileged_reasons: list[str] = field(default_factory=list)
    # AWS/GCP narrowing conditions that sit next to the subject condition.
    repository_conditions: list[str] = field(default_factory=list)
    owner_conditions: list[str] = field(default_factory=list)
    # Immutable numeric-id counterparts (AWS repository_id /
    # repository_owner_id condition keys, GCP assertion.*_id claims).
    repository_id_conditions: list[str] = field(default_factory=list)
    owner_id_conditions: list[str] = field(default_factory=list)
    job_workflow_ref_conditions: list[str] = field(default_factory=list)
    # AWS: how far a same-statement repository/owner/job_workflow_ref condition
    # narrows a wider sub pattern (conditions in one statement are ANDed).
    # "" (none) | "org" | "repo" | "pinned". Across statements the narrowest
    # value is discarded: every Allow statement must carry the narrowing.
    narrow_kind: str = ""
    other_conditions: list[str] = field(default_factory=list)
    has_condition_text: bool = False  # GCP: attributeCondition was non-empty
    # GCP: condition mentions the subject in a form the extractor does not decode.
    unparsed_subject_condition: bool = False
    used_by: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.reclean()

    def reclean(self) -> None:
        """Re-apply `_clean` to every field.

        Parsers append subjects, conditions, evidence and privileged reasons
        after construction, and analysis assigns `used_by` later; those
        post-construction mutations bypass `__post_init__`, so callers that
        mutate a role must reclean before the values reach a report.
        """
        self.cloud = _clean(self.cloud)
        self.name = _clean(self.name)
        self.identifier = _clean(self.identifier)
        self.source = _clean(self.source)
        self.subjects = _clean_list(self.subjects)
        self.audiences = _clean_list(self.audiences)
        self.evidence = _clean_list(self.evidence)
        self.privileged_reasons = _clean_list(self.privileged_reasons)
        self.repository_conditions = _clean_list(self.repository_conditions)
        self.owner_conditions = _clean_list(self.owner_conditions)
        self.repository_id_conditions = _clean_list(self.repository_id_conditions)
        self.owner_id_conditions = _clean_list(self.owner_id_conditions)
        self.job_workflow_ref_conditions = _clean_list(self.job_workflow_ref_conditions)
        self.narrow_kind = _clean(self.narrow_kind)
        self.other_conditions = _clean_list(self.other_conditions)
        self.used_by = _clean_list(self.used_by)


@dataclass
class WorkflowUse:
    path: str
    kind: str  # "aws" | "gcp" | "azure"
    action: str
    role_ref: str
    line_no: int
    id_token_write: bool = False
    write_all: bool = False
    environments: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.path = _clean(self.path)
        self.kind = _clean(self.kind)
        self.action = _clean(self.action)
        self.role_ref = _clean(self.role_ref)
        self.environments = _clean_list(self.environments)


@dataclass
class InputInfo:
    path: str
    detected: str

    def __post_init__(self) -> None:
        self.path = _clean(self.path)
        self.detected = _clean(self.detected)


@dataclass
class Finding:
    code: str
    severity: str
    role_name: str
    cloud: str
    what: str
    why: str
    evidence: list[str]
    next_step: str
    fix: str = ""

    def __post_init__(self) -> None:
        self.code = _clean(self.code)
        self.severity = _clean(self.severity)
        self.role_name = _clean(self.role_name)
        self.cloud = _clean(self.cloud)
        self.what = _clean(self.what)
        self.why = _clean(self.why)
        self.evidence = _clean_list(self.evidence)
        self.next_step = _clean(self.next_step)
        self.fix = _clean(self.fix, multiline=True)


@dataclass
class RoleReport:
    role: RoleTrust
    scope_kind: str  # any | org | repo | pull_request | pinned | unknown
    who_can_match: str
    score: int
    score_components: list[tuple[str, int]] = field(default_factory=list)

    def __post_init__(self) -> None:
        # who_can_match and score labels are built from raw subject/policy
        # segments; they are report text, so they get the same cleaning as
        # every other field that reaches human, JSON or HTML output.
        self.scope_kind = _clean(self.scope_kind)
        self.who_can_match = _clean(self.who_can_match)
        self.score_components = [
            (_clean(label), points) for label, points in self.score_components
        ]


@dataclass
class ReportData:
    inputs: list[InputInfo]
    roles: list[RoleReport]
    workflows: list[WorkflowUse]
    findings: list[Finding]
    workflow_files: int = 0
    malformed: list[str] = field(default_factory=list)

    @property
    def attention(self) -> list[Finding]:
        return [f for f in self.findings if f.severity != "INFO"]

    @property
    def counts(self) -> dict[str, int]:
        counts = {name: 0 for name in SEVERITY_RANK}
        for finding in self.findings:
            counts[finding.severity] += 1
        return counts

    def verdict_line(self) -> str:
        n = len(self.attention)
        if n == 0:
            return "No issues need your attention."
        noun = "thing needs" if n == 1 else "things need"
        counts = self.counts
        parts = [
            f"{counts[level]} {level.lower()}"
            for level in ("CRITICAL", "HIGH", "MEDIUM", "LOW")
            if counts[level]
        ]
        return f"{n} {noun} your attention ({', '.join(parts)})."
