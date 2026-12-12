"""Checks over parsed GitHub OIDC trust and workflow uses.

Severity calibration follows the portfolio rule: anyone can assume the role
= CRITICAL, exploitable with extra conditions = HIGH, hygiene = MEDIUM/LOW.
One finding per (role, code): repeated subjects merge into one finding that
lists all of its evidence.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass

from oidc_trust_mapper.model import (
    Finding,
    InputInfo,
    ReportData,
    RoleReport,
    RoleTrust,
    WorkflowUse,
    _clean,
)

EXPECTED_AUDIENCE = {
    "aws": "sts.amazonaws.com",
    "azure": "api://AzureADTokenExchange",
    # GCP has no single audience string; an empty allowedAudiences list is
    # reported at MEDIUM instead of HIGH (see MISSING-AUD).
}

LIMITS = [
    "Workflow YAML is read with a line scanner, not a full YAML parser: anchors, "
    "reusable workflows and role ARNs built by expressions at runtime can be missed.",
    "Cloud trust must be exported locally. Roles that are not in the inputs cannot "
    "be assessed; workflows pointing at them are reported as unverified.",
    "GCP attributeCondition checks beyond extracted assertion.sub / "
    "assertion.repository / assertion.repository_owner equality, in-list and "
    "startsWith checks need manual review.",
    "No cloud calls are made and nothing is validated against a live provider.",
]

DETECTIONS = {
    "splunk": (
        "Splunk (CloudTrail, starting point): index=aws_cloudtrail "
        'eventName="AssumeRoleWithWebIdentity" | stats count by '
        "userIdentity.arn, sourceIPAddress | sort -count | head 50"
    ),
    "note": (
        "Alert on AssumeRoleWithWebIdentity for the roles listed above coming "
        "from repository or ref values outside the pinned subject. Adapt field "
        "names to your SIEM before relying on it."
    ),
}


@dataclass
class SubjectInfo:
    pattern: str
    owner: str = ""  # raw owner segment, including any @id part
    repo: str = ""  # raw repository segment, including any @id part
    suffix: str = ""
    suffix_kind: str = "unknown"  # pinned | wildcard | pull_request | any | bare
    scope: str = "unknown"  # any | org | repo | pull_request | pinned | unknown
    # Immutable-id decoding of the raw segments: repo:OWNER@123/REPO@456...
    # gives owner_name="OWNER", owner_id="123". A purely numeric owner
    # segment is an owner id; an empty name with an @id is an id-only
    # segment. Name and id are both empty for a plain wildcard segment.
    owner_name: str = ""
    repo_name: str = ""
    owner_id: str = ""
    repo_id: str = ""

    @property
    def immutable(self) -> bool:
        return bool(self.owner_id or self.repo_id)


def _is_segment_wildcard(suffix: str) -> bool:
    for index, char in enumerate(suffix):
        if char == "*" and (index == 0 or suffix[index - 1] in "/:*"):
            return True
    return False


def _split_segment_id(segment: str) -> tuple[str, str] | None:
    """(name, numeric id) for a NAME@123 or @123 segment.

    Returns None when '@' is present but is not followed by a numeric id
    (GitHub names never contain '@'), so such a segment is unrecognisable
    rather than a name pin. A segment without '@' returns (segment, "").
    """
    if "@" not in segment:
        return segment, ""
    name, _, ident = segment.rpartition("@")
    if "@" in name or not re.fullmatch(r"[0-9]+", ident):
        return None
    return name, ident


def _is_digits(segment: str) -> bool:
    return bool(re.fullmatch(r"[0-9]+", segment))


def classify_subject(pattern: str) -> SubjectInfo:
    text = pattern.strip()
    info = SubjectInfo(pattern=text)
    if text in {"*", "*:*", "**", "repo:*", "repo:*:*"}:
        info.owner, info.repo, info.suffix_kind, info.scope = "*", "*", "any", "any"
        info.owner_name, info.repo_name = "*", "*"
        return info
    if not text.startswith("repo:"):
        info.scope = "any" if "*" in text else "unknown"
        info.suffix_kind = "any" if "*" in text else "unknown"
        return info
    rest = text[len("repo:") :]
    if "/" not in rest:
        info.scope = "any" if "*" in rest else "unknown"
        return info
    owner, remainder = rest.split("/", 1)
    info.owner = owner
    if ":" in remainder:
        repo, suffix = remainder.split(":", 1)
    else:
        repo, suffix = remainder, ""
    info.repo = repo
    info.suffix = suffix
    owner_parts = _split_segment_id(owner)
    repo_parts = _split_segment_id(repo)
    if (
        not owner
        or not repo
        or "/" in repo
        or ":" in owner
        or any(ch.isspace() for ch in owner + repo)
        or owner_parts is None
        or repo_parts is None
    ):
        # GitHub owner/repo names are single non-empty segments. A pattern
        # outside that shape can never match a real sub claim, so it is not
        # treated as pinned; it needs manual review. The same goes for an
        # '@' that does not introduce a numeric immutable id.
        info.scope = "unknown"
        info.suffix_kind = "unknown"
        return info
    info.owner_name, info.owner_id = owner_parts
    info.repo_name, info.repo_id = repo_parts
    # Numeric-only segments are the id-only immutable form. Owner logins
    # are never purely numeric, so a numeric owner segment is an owner
    # id. Repository names can be numeric, so a numeric repository
    # segment only reads as a repository id next to an id-form owner.
    if _is_digits(info.owner_name) and not info.owner_id:
        info.owner_id, info.owner_name = info.owner_name, ""
    if _is_digits(info.repo_name) and not info.repo_id and info.owner_id:
        info.repo_id, info.repo_name = info.repo_name, ""
    if suffix == "":
        info.suffix_kind = "bare"
    elif suffix == "*":
        info.suffix_kind = "any"
    elif suffix == "pull_request":
        info.suffix_kind = "pull_request"
    elif ("*" in suffix and _is_segment_wildcard(suffix)) or "?" in suffix:
        # `?` is the StringLike single-character wildcard and cannot appear
        # in a real branch, tag or environment name either.
        info.suffix_kind = "wildcard"
    else:
        # A trailing prefix such as .../refs/heads/main* (from a GCP
        # startsWith check) stays inside one ref segment; a * that starts a
        # segment (refs/heads/*, environment:*, repo:*) is a real wildcard.
        info.suffix_kind = "pinned"
    if "*" in owner or "?" in owner:
        # A partial owner wildcard (repo:acme*/...) matches owners other
        # than the intended one, so it is an any-owner pattern.
        info.scope = "any"
    elif "*" in repo or "?" in repo:
        info.scope = "org"
    elif info.suffix_kind in {"any", "bare", "wildcard"}:
        info.scope = "repo"
    elif info.suffix_kind == "pull_request":
        info.scope = "pull_request"
    else:
        info.scope = "pinned"
    return info


_SCOPE_RANK = {"any": 5, "org": 4, "repo": 3, "pull_request": 2, "pinned": 1, "unknown": 0}


def _exact_repository_pin(role: RoleTrust) -> str:
    for value in role.repository_conditions:
        parts = value.strip().split("/")
        if (
            len(parts) == 2
            and all(parts)
            and "*" not in value
            and "?" not in value
            and ":" not in value
            and not any(ch.isspace() for ch in value)
        ):
            return value.strip()
    return ""


def _exact_owner_pin(role: RoleTrust) -> str:
    for value in role.owner_conditions:
        text = value.strip()
        if (
            text
            and "/" not in text
            and "*" not in text
            and "?" not in text
            and ":" not in text
            and not any(ch.isspace() for ch in text)
        ):
            return text
    return ""


def _pinned_job_workflow_ref(role: RoleTrust) -> str:
    for value in role.job_workflow_ref_conditions:
        if "*" not in value and "?" not in value and "@" in value and "/" in value:
            return value.strip()
    return ""


def _exact_id_pin(values: list[str]) -> str:
    for value in values:
        if _is_digits(value.strip()):
            return value.strip()
    return ""


def _segment_name(segment: str) -> str:
    parts = _split_segment_id(segment)
    if parts is None:
        return segment
    name, ident = parts
    if name:
        return name
    return ident


def _name_based_dimensions(
    role: RoleTrust, infos: list[SubjectInfo], effective_scope: str
) -> tuple[set[str], list[str]]:
    """Owner/repository dimensions pinned by mutable name with no id pin.

    A dimension counts as covered when the pin for it carries an
    immutable id: a numeric repository_id / repository_owner_id
    condition, or the name@id / id-only form inside the value itself.
    Subject dimensions only count at pinned/repo/pull_request scope,
    where the name is the deciding pin; repository/owner conditions
    count when there is no subject at all or when they are what narrows
    a wider subject (the AWS/GCP same-statement narrowing case).
    """
    dims: set[str] = set()
    patterns: list[str] = []
    owner_id_pin = _exact_id_pin(role.owner_id_conditions)
    repo_id_pin = _exact_id_pin(role.repository_id_conditions)

    def note(pattern: str) -> None:
        if pattern not in patterns:
            patterns.append(pattern)

    for info in infos:
        if info.scope not in {"pinned", "repo", "pull_request"}:
            continue
        if (
            info.owner_name
            and "*" not in info.owner_name
            and "?" not in info.owner_name
            and not info.owner_id
            and not owner_id_pin
        ):
            dims.add("owner")
            note(info.pattern)
        if (
            info.repo_name
            and "*" not in info.repo_name
            and "?" not in info.repo_name
            and not info.repo_id
            and not repo_id_pin
        ):
            dims.add("repository")
            note(info.pattern)

    conditions_decide = (
        not infos and effective_scope in {"repo", "org"}
    ) or role.narrow_kind in {"repo", "org"}
    if conditions_decide:
        for value in role.repository_conditions:
            pin = value.strip()
            parts = pin.split("/")
            if len(parts) != 2 or not all(parts) or "*" in pin or "?" in pin or ":" in pin:
                continue
            if any(ch.isspace() for ch in pin):
                continue
            owner_parts = _split_segment_id(parts[0])
            repo_parts = _split_segment_id(parts[1])
            if owner_parts is None or repo_parts is None:
                continue
            owner_name, owner_id = owner_parts
            repo_name, repo_id = repo_parts
            if _is_digits(owner_name) and not owner_id:
                owner_id, owner_name = owner_name, ""
            if _is_digits(repo_name) and not repo_id and owner_id:
                repo_id, repo_name = repo_name, ""
            if owner_name and not owner_id and not owner_id_pin:
                dims.add("owner")
                note(pin)
            if repo_name and not repo_id and not repo_id_pin:
                dims.add("repository")
                note(pin)
        for value in role.owner_conditions:
            pin = value.strip()
            if not pin or "/" in pin or "*" in pin or "?" in pin or ":" in pin:
                continue
            if any(ch.isspace() for ch in pin):
                continue
            owner_parts = _split_segment_id(pin)
            if owner_parts is None:
                continue
            owner_name, owner_id = owner_parts
            if _is_digits(owner_name) and not owner_id:
                owner_id, owner_name = owner_name, ""
            if owner_name and not owner_id and not owner_id_pin:
                dims.add("owner")
                note(pin)
    return dims, patterns


def _immutable_id_evidence(infos: list[SubjectInfo]) -> list[str]:
    lines: list[str] = []
    seen: set[tuple[str, str]] = set()
    for info in infos:
        if not info.immutable:
            continue
        key = (info.owner_id, info.repo_id)
        if key in seen:
            continue
        seen.add(key)
        bits: list[str] = []
        if info.owner_id:
            bits.append(f"owner id {info.owner_id}")
        if info.repo_id:
            bits.append(f"repository id {info.repo_id}")
        lines.append(
            "immutable id pin in subject pattern "
            f"{info.pattern!r}: {', '.join(bits)}"
        )
    return lines


def _apply_narrowing(role: RoleTrust, scope: str, infos: list[SubjectInfo]) -> str:
    """Cap a wide subject scope by a same-statement AWS narrowing condition."""
    narrow = role.narrow_kind
    if not narrow or scope not in {"any", "org", "repo", "pull_request"}:
        return scope
    if narrow == "pinned":
        return "pinned"
    if not infos:
        return scope
    if scope in {"repo", "pull_request"}:
        return scope
    if narrow == "org" and scope == "org":
        widest = max(infos, key=lambda i: _SCOPE_RANK.get(i.scope, 0))
        if widest.suffix_kind in {"pinned", "pull_request"}:
            return widest.suffix_kind
        return scope
    widest = max(infos, key=lambda i: _SCOPE_RANK.get(i.scope, 0))
    if widest.suffix_kind == "pinned":
        return "pinned"
    if widest.suffix_kind == "pull_request":
        return "pull_request"
    return narrow


def _pinned_parts(role: RoleTrust, infos: list[SubjectInfo]) -> tuple[str, str, str]:
    """Best owner/repo/pinned-suffix guess for building a fixed policy."""
    owner, repo, sub = "YOUR-ORG", "YOUR-REPO", "repo:YOUR-ORG/YOUR-REPO:environment:prod"
    for value in role.repository_conditions:
        parts = value.split("/", 1)
        if len(parts) == 2 and "*" not in value:
            owner, repo = parts
            break
    for value in role.owner_conditions:
        if "*" not in value:
            owner = value
            break
    for info in infos:
        if info.owner and "*" not in info.owner:
            owner = info.owner
        if info.repo and "*" not in info.repo:
            repo = info.repo
        if info.suffix_kind == "pinned" and "*" not in info.owner and "*" not in info.repo:
            sub = f"repo:{info.owner}/{info.repo}:{info.suffix}"
            return owner, repo, sub
    sub = f"repo:{owner}/{repo}:environment:prod"
    return owner, repo, sub


def _fix(role: RoleTrust, owner: str, repo: str, sub: str) -> str:
    if role.cloud == "aws":
        statement = {
            "Effect": "Allow",
            "Principal": {
                "Federated": (
                    "arn:aws:iam::<ACCOUNT-ID>:oidc-provider/token.actions.githubusercontent.com"
                )
            },
            "Action": "sts:AssumeRoleWithWebIdentity",
            "Condition": {
                "StringEquals": {
                    "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
                    "token.actions.githubusercontent.com:sub": sub,
                }
            },
        }
        if owner != "YOUR-ORG" and repo != "YOUR-REPO":
            statement["Condition"]["StringEquals"][
                "token.actions.githubusercontent.com:repository"
            ] = f"{owner}/{repo}"
        return (
            "Fixed trust policy starting point (replace <ACCOUNT-ID> and confirm "
            "the environment/ref; test in staging first):\n" + json.dumps(statement, indent=2)
        )
    if role.cloud == "gcp":
        condition = (
            f"assertion.repository_owner == '{owner}' && "
            f"assertion.repository == '{owner}/{repo}' && "
            f"assertion.sub == '{sub}'"
        )
        fragment = {
            "attributeCondition": condition,
            "oidc": {"allowedAudiences": ["<audience-for-this-provider>"]},
        }
        return (
            "Fixed provider starting point (replace the audience placeholder "
            "with this pool provider's audience; test in staging first):\n"
            + json.dumps(fragment, indent=2)
        )
    fragment = {
        "issuer": "https://token.actions.githubusercontent.com",
        "subject": sub,
        "audiences": ["api://AzureADTokenExchange"],
    }
    return (
        "Fixed federated credential starting point (confirm the "
        "environment/ref; test in staging first):\n" + json.dumps(fragment, indent=2)
    )


def _name_based_fix(role: RoleTrust, owner: str, repo: str, sub: str) -> str:
    owner_name = _segment_name(owner)
    repo_name = _segment_name(repo)
    if role.cloud == "aws":
        statement = {
            "Effect": "Allow",
            "Principal": {
                "Federated": (
                    "arn:aws:iam::<ACCOUNT-ID>:oidc-provider/token.actions.githubusercontent.com"
                )
            },
            "Action": "sts:AssumeRoleWithWebIdentity",
            "Condition": {
                "StringEquals": {
                    "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
                    "token.actions.githubusercontent.com:sub": sub,
                    "token.actions.githubusercontent.com:repository_owner_id": "<OWNER-ID>",
                    "token.actions.githubusercontent.com:repository_id": "<REPOSITORY-ID>",
                }
            },
        }
        return (
            "Fixed trust policy starting point (replace <ACCOUNT-ID>, <OWNER-ID> and "
            "<REPOSITORY-ID> with the numeric GitHub ids and confirm the "
            "environment/ref; test in staging first):\n" + json.dumps(statement, indent=2)
        )
    if role.cloud == "gcp":
        condition = (
            f"assertion.repository_owner_id == '<OWNER-ID>' && "
            f"assertion.repository_id == '<REPOSITORY-ID>' && "
            f"assertion.sub == '{sub}'"
        )
        fragment = {
            "attributeCondition": condition,
            "oidc": {"allowedAudiences": ["<audience-for-this-provider>"]},
        }
        return (
            "Fixed provider starting point (replace the id and audience "
            "placeholders with this provider's values; test in staging first):\n"
            + json.dumps(fragment, indent=2)
        )
    fragment = {
        "issuer": "https://token.actions.githubusercontent.com",
        "subject": (
            f"repo:{owner_name}@<OWNER-ID>/{repo_name}@<REPOSITORY-ID>:environment:prod"
        ),
        "audiences": ["api://AzureADTokenExchange"],
    }
    return (
        "Fixed federated credential starting point (replace the id placeholders "
        "with the numeric GitHub ids and confirm the environment/ref; test in "
        "staging first):\n" + json.dumps(fragment, indent=2)
    )


def _who_can_match(scope: str, infos: list[SubjectInfo], role: RoleTrust) -> str:
    if scope == "pinned" and role.narrow_kind == "pinned":
        jwr = _pinned_job_workflow_ref(role)
        if jwr:
            return (
                f"Only jobs calling job_workflow_ref '{jwr}' (the wider subject "
                "pattern is narrowed by that condition in the same statement)"
            )
    if scope == "any":
        widest_any = next(
            (i for i in infos if i.scope == "any"), infos[0] if infos else None
        )
        if widest_any is not None and widest_any.owner and widest_any.owner != "*":
            return (
                f"Any repository in a GitHub owner matching '{widest_any.owner}' "
                f"(subject {widest_any.pattern!r})"
            )
        return "Anyone who can run a GitHub Actions job in any repository (any owner)"
    widest = next(
        (i for i in infos if _SCOPE_RANK.get(i.scope, 0) == _SCOPE_RANK.get(scope, 0)),
        infos[0] if infos else None,
    )
    if widest is None:
        if role.repository_conditions:
            return (
                f"Only {role.repository_conditions[0]}, but the token subject is "
                "unconstrained (any ref, environment or pull_request job)"
            )
        if role.repository_id_conditions:
            return (
                f"Only the repository with id {role.repository_id_conditions[0]}, but "
                "the token subject is unconstrained (any ref, environment or "
                "pull_request job)"
            )
        if role.owner_conditions:
            return (
                f"Any repository owned by {role.owner_conditions[0]}, on any ref, "
                "environment or pull_request job"
            )
        if role.owner_id_conditions:
            return (
                f"Any repository owned by the owner with id "
                f"{role.owner_id_conditions[0]}, on any ref, environment or "
                "pull_request job"
            )
        if any("restricts by repository or owner" in c for c in role.other_conditions):
            return (
                "Unknown from the export: a repository or owner condition "
                "this tool cannot decode (manual review)"
            )
        return "Unknown from the export: no subject constraint was found (manual review)"
    repo_pin = _exact_repository_pin(role)
    if repo_pin and scope in {"repo", "pinned", "pull_request"}:
        where = repo_pin
    elif widest.immutable:
        base_owner = widest.owner_name or widest.owner
        base_repo = widest.repo_name or widest.repo
        id_bits: list[str] = []
        if widest.owner_id:
            id_bits.append(f"owner id {widest.owner_id}")
        if widest.repo_id:
            id_bits.append(f"repository id {widest.repo_id}")
        where = f"{base_owner}/{base_repo} ({', '.join(id_bits)})"
    else:
        where = f"{widest.owner}/{widest.repo}"
    if scope == "org":
        extra = ""
        if widest.suffix_kind == "pinned":
            extra = f" at {widest.suffix}"
        owner_text = _exact_owner_pin(role) or widest.owner
        return f"Any repository in {owner_text}{extra}"
    if scope == "repo":
        return f"Only {where}, but any branch, tag, environment or pull_request job in it"
    if scope == "pull_request":
        return (
            f"Only {where} pull_request jobs, including pull_request jobs a fork "
            "can trigger (the sub claim does not name the fork head repository)"
        )
    if scope == "pinned":
        return f"Only {where}:{widest.suffix}"
    return f"Subject pattern {widest.pattern!r} (manual review)"


def _scope_points(scope: str, has_subject: bool) -> tuple[int, str]:
    if not has_subject and scope == "any":
        return 50, "no subject constraint (any repository)"
    return {
        "any": (50, "any-repository subject"),
        "org": (35, "org-wide subject"),
        "repo": (25, "single repo, any ref/environment/pull_request"),
        "pull_request": (20, "pull_request subject"),
        "pinned": (0, "pinned subject (ref/environment/workflow)"),
        "unknown": (15, "unrecognised subject pattern (manual review)"),
    }[scope]


def _privileged_severity(role: RoleTrust, base: str) -> str:
    if not role.privileged:
        return base
    return "HIGH" if base == "MEDIUM" else base


def role_matches_workflow(role: RoleTrust, use: WorkflowUse) -> bool:
    ref = use.role_ref.strip()
    if not ref or "${{" in ref or role.cloud != use.kind:
        return False
    if role.cloud == "aws":
        # The workflow input is a role ARN (or, leniently, the bare role name).
        # A trailing name match alone would join a same-named role in another
        # account or with another path, so ARN references must match exactly.
        return ref == role.identifier or ref == role.name
    if role.cloud == "gcp":
        # workload_identity_provider is the full provider resource name.
        return ref == role.identifier
    return bool(role.identifier) and ref == role.identifier


def _role_findings(
    role: RoleTrust, infos: list[SubjectInfo], effective_scope: str | None = None
) -> list[Finding]:
    findings: list[Finding] = []
    owner, repo, sub = _pinned_parts(role, infos)
    fix = _fix(role, owner, repo, sub)
    priv_note = ""
    if role.privileged:
        priv_note = " Privileged because: " + "; ".join(role.privileged_reasons) + "."

    def add(code, severity, patterns, what, why, next_step, fix_override=None):
        evidence = list(role.evidence)
        if role.repository_conditions:
            evidence.append("repository condition = " + ", ".join(role.repository_conditions))
        if role.owner_conditions:
            evidence.append("repository_owner condition = " + ", ".join(role.owner_conditions))
        if role.repository_id_conditions:
            evidence.append(
                "repository_id condition = " + ", ".join(role.repository_id_conditions)
            )
        if role.owner_id_conditions:
            evidence.append(
                "repository_owner_id condition = " + ", ".join(role.owner_id_conditions)
            )
        evidence.extend(_immutable_id_evidence(infos))
        if role.job_workflow_ref_conditions:
            evidence.append(
                "job_workflow_ref condition = " + ", ".join(role.job_workflow_ref_conditions)
            )
        evidence.extend(role.other_conditions)
        if patterns:
            evidence.append("subject pattern(s): " + ", ".join(patterns))
        findings.append(
            Finding(
                code=code,
                severity=severity,
                role_name=role.name,
                cloud=role.cloud,
                what=what,
                why=why + priv_note,
                evidence=evidence,
                next_step=next_step,
                fix=fix_override if fix_override is not None else fix,
            )
        )

    by_scope: dict[str, list[SubjectInfo]] = {}
    for info in infos:
        by_scope.setdefault(info.scope, []).append(info)

    derived_repo = (
        role.cloud == "gcp"
        and not infos
        and any("*" not in r and "?" not in r for r in role.repository_conditions)
    )
    # A same-statement narrowing condition caps the effective scope: a wide
    # sub pattern narrowed to pinned emits no scope finding, and one narrowed
    # to a repo/pull_request scope emits that finding instead of ANY/ORG.
    suppressed = bool(role.narrow_kind and infos and effective_scope == "pinned")
    transformed_repo = bool(
        role.narrow_kind == "repo"
        and infos
        and effective_scope == "repo"
        and ("any" in by_scope or "org" in by_scope)
    )
    transformed_pull = bool(
        role.narrow_kind
        and infos
        and effective_scope == "pull_request"
        and ("any" in by_scope or "org" in by_scope)
    )
    transformed_org = bool(
        role.narrow_kind == "org"
        and infos
        and effective_scope == "org"
        and "any" in by_scope
    )
    if transformed_repo:
        pats = [i.pattern for i in infos if i.scope in {"any", "org", "repo"}]
        add(
            "REPO-WILDCARD",
            _privileged_severity(role, "MEDIUM"),
            pats,
            f"{role.name} accepts any ref, environment or pull_request job in {owner}/{repo}.",
            "Branch or environment protections in that repo do not limit this "
            "role: a pull_request job or a push to any branch can assume it. "
            "The subject pattern is wider than one repository, but the "
            "repository condition in the same statement narrows it to this repo.",
            f"Pin the subject to a specific ref or environment ({sub}). If "
            "previews need cloud access, give them a separate read-only role.",
        )
    elif transformed_org:
        pats = [i.pattern for i in infos if i.scope in {"any", "org"}]
        add(
            "ORG-WILDCARD",
            _privileged_severity(role, "MEDIUM"),
            pats,
            f"{role.name} accepts any repository in one GitHub owner.",
            "Every repository in the owner (including a compromised or newly "
            "created one) can assume this role, not just the intended repo. "
            "The subject pattern is wider than one owner, but the "
            "repository_owner condition in the same statement narrows it to this owner.",
            f"Pin the subject to {owner}/{repo} plus an environment or ref "
            f"({sub}) instead of a repo wildcard.",
        )
    elif transformed_pull:
        pats = [
            i.pattern
            for i in infos
            if i.scope in {"any", "org", "repo", "pull_request"}
        ]
        add(
            "PULL-REQUEST-SUBJECT",
            _privileged_severity(role, "MEDIUM"),
            pats,
            f"{role.name} accepts pull_request jobs from {owner}/{repo}.",
            "Pull_request jobs can be triggered by forks, and the sub claim "
            "for them names the base repository, not the fork head. "
            "Contributor code can therefore reach this role.",
            "Do not pin cloud roles to pull_request. Pin an environment or a "
            f"protected ref instead ({sub}), or use a dedicated read-only role "
            "for PR previews.",
        )
    if "any" in by_scope and not (
        suppressed or transformed_repo or transformed_pull or transformed_org
    ):
        pats = [i.pattern for i in by_scope["any"]]
        add(
            "ANY-REPO",
            "CRITICAL",
            pats,
            f"{role.name} can be assumed from any GitHub repository.",
            "The subject pattern matches work in any owner and repository, so "
            "anyone who can run a GitHub Actions job can request this role's "
            "credentials. No secret needs to leak for this to be exercised.",
            "Pin the subject to one repository and one environment or ref "
            f"(for example {sub}), then re-export and re-run this tool.",
        )
    if "org" in by_scope and not (
        suppressed or transformed_repo or transformed_pull or transformed_org
    ):
        pats = [i.pattern for i in by_scope["org"]]
        add(
            "ORG-WILDCARD",
            _privileged_severity(role, "MEDIUM"),
            pats,
            f"{role.name} accepts any repository in one GitHub owner.",
            "Every repository in the owner (including a compromised or newly "
            "created one) can assume this role, not just the intended repo.",
            f"Pin the subject to {owner}/{repo} plus an environment or ref "
            f"({sub}) instead of a repo wildcard.",
        )
    if (
        "repo" in by_scope
        and not suppressed
        and not transformed_repo
        and not transformed_pull
        and effective_scope != "pinned"
    ):
        pats = [i.pattern for i in by_scope["repo"]]
        add(
            "REPO-WILDCARD",
            _privileged_severity(role, "HIGH" if role.privileged else "MEDIUM"),
            pats,
            f"{role.name} accepts any ref, environment or pull_request job in {owner}/{repo}.",
            "Branch or environment protections in that repo do not limit this "
            "role: a pull_request job or a push to any branch can assume it.",
            f"Pin the subject to a specific ref or environment ({sub}). If "
            "previews need cloud access, give them a separate read-only role.",
        )
    if (
        "pull_request" in by_scope
        and not suppressed
        and not transformed_repo
        and not transformed_pull
    ):
        pats = [i.pattern for i in by_scope["pull_request"]]
        add(
            "PULL-REQUEST-SUBJECT",
            _privileged_severity(role, "MEDIUM"),
            pats,
            f"{role.name} accepts pull_request jobs from {owner}/{repo}.",
            "Pull_request jobs can be triggered by forks, and the sub claim "
            "for them names the base repository, not the fork head. "
            "Contributor code can therefore reach this role.",
            "Do not pin cloud roles to pull_request. Pin an environment or a "
            f"protected ref instead ({sub}), or use a dedicated read-only role "
            "for PR previews.",
        )

    if "unknown" in by_scope:
        pats = [i.pattern for i in by_scope["unknown"]]
        add(
            "UNKNOWN-SUBJECT",
            "LOW",
            pats,
            f"{role.name} has a subject pattern this tool cannot classify.",
            "GitHub OIDC sub claims use repo:OWNER/REPO plus a ref, "
            "environment or pull_request suffix. A pattern outside that "
            "shape is either a trust that can never match or a format "
            "that needs manual review, so it is not treated as pinned.",
            f"Check the raw subject value in the evidence and replace it "
            f"with a pinned subject ({sub}) if it is not intentional.",
        )

    name_dims, name_patterns = _name_based_dimensions(role, infos, effective_scope or "")
    if name_dims:
        dims_text = " and ".join(sorted(name_dims))
        if role.cloud == "aws":
            next_step = (
                "Add StringEquals repository_owner_id and/or repository_id "
                "conditions with the numeric GitHub ids for this pin (keeping "
                "the name conditions alongside is fine), or switch the subject "
                "to the name@id immutable form, then re-export and re-run."
            )
        elif role.cloud == "gcp":
            next_step = (
                "Add assertion.repository_owner_id and/or "
                "assertion.repository_id equality checks to "
                "attributeCondition for this pin, or switch the subject to "
                "the name@id immutable form, then re-run."
            )
        else:
            next_step = (
                "Change the federated subject to the immutable name@id form "
                f"(repo:{owner}@<owner-id>/{repo}@<repository-id>:... with "
                "your numeric ids), then re-run."
            )
        add(
            "NAME-BASED-TRUST",
            "MEDIUM" if role.privileged else "LOW",
            name_patterns,
            f"{role.name} pins the trusted GitHub {dims_text} by name only, "
            "with no immutable id counterpart.",
            "GitHub owner and repository names are mutable. A rename or "
            "transfer silently stops matching a name-only pin, and a freed "
            "owner or repository name can be re-registered by someone else, "
            "after which jobs under that name match the trust again. A "
            "numeric id pin (repository_owner_id / repository_id, or the "
            "name@id subject form) keeps identifying the same owner or "
            "repository across renames and transfers.",
            next_step,
            fix_override=_name_based_fix(role, owner, repo, sub),
        )

    if not infos and not derived_repo:
        if role.narrow_kind == "pinned" and _pinned_job_workflow_ref(role):
            pass  # job_workflow_ref alone pins the calling workflow; aud checks below still run
        elif (
            role.unparsed_subject_condition
            and not role.repository_conditions
            and not role.owner_conditions
            and not role.repository_id_conditions
            and not role.owner_id_conditions
        ):
            repo_owner_restriction = any(
                "restricts by repository or owner" in c
                for c in role.other_conditions
            )
            add(
                "UNKNOWN-SUBJECT",
                "LOW",
                [],
                (
                    f"{role.name} limits by repository or owner in a form "
                    "this tool cannot decode."
                    if repo_owner_restriction
                    else f"{role.name} limits the subject in a form this tool cannot decode."
                ),
                (
                    "The condition restricts by repository or owner but not "
                    "in an equality or in-list form that can be read as a "
                    "subject constraint, so the pin cannot be confirmed or "
                    "cleared from the export alone."
                    if repo_owner_restriction
                    else "The condition references the subject but not in an "
                    "equality, in-list or startsWith form that can be checked "
                    "statically, so the pin cannot be confirmed or cleared "
                    "from the export alone."
                ),
                "Review the attributeCondition shown in the evidence by "
                f"hand, or rewrite it as a pinned equality ({sub}).",
            )
        elif role.repository_conditions and any(
            "*" not in r and "?" not in r for r in role.repository_conditions
        ):
            add(
                "REPO-WILDCARD",
                _privileged_severity(role, "MEDIUM"),
                [],
                f"{role.name} has a repository condition but no subject (sub) condition.",
                "The repository pin does not limit the subject: any branch, "
                "environment or pull_request job in that repo can assume it.",
                f"Add a pinned subject condition ({sub}) alongside the repository condition.",
            )
        elif _exact_id_pin(role.repository_id_conditions):
            add(
                "REPO-WILDCARD",
                _privileged_severity(role, "MEDIUM"),
                [],
                f"{role.name} has a repository_id condition but no subject (sub) condition.",
                "The repository id pin does not limit the subject: any branch, "
                "environment or pull_request job in that repository can assume it.",
                f"Add a pinned subject condition ({sub}) alongside the repository_id condition.",
            )
        elif role.owner_conditions and any(
            "*" not in o and "?" not in o for o in role.owner_conditions
        ):
            add(
                "ORG-WILDCARD",
                _privileged_severity(role, "MEDIUM"),
                [],
                f"{role.name} has an owner condition but no subject (sub) condition.",
                "Any repository in the owner, on any ref or pull_request job, "
                "can assume this role.",
                f"Add a subject condition pinned to {sub}.",
            )
        elif _exact_id_pin(role.owner_id_conditions):
            add(
                "ORG-WILDCARD",
                _privileged_severity(role, "MEDIUM"),
                [],
                f"{role.name} has a repository_owner_id condition but no subject (sub) condition.",
                "Any repository in the owner, on any ref or pull_request job, "
                "can assume this role.",
                f"Add a subject condition pinned to {sub}.",
            )
        else:
            add(
                "MISSING-SUB",
                "CRITICAL",
                [],
                f"{role.name} trusts the GitHub OIDC provider with no subject "
                "(sub) condition at all.",
                "Without a subject condition, tokens from any GitHub "
                "repository can be exchanged for this role.",
                f"Add a subject condition pinned to {sub} (and keep the audience condition below).",
            )
    elif derived_repo:
        add(
            "REPO-WILDCARD",
            _privileged_severity(role, "MEDIUM"),
            [f"repo:{role.repository_conditions[0]}:* (derived)"],
            f"{role.name} is gated by repository only, with no assertion.sub restriction.",
            "Any branch, environment or pull_request job in that repository "
            "can assume the bound service account.",
            f"Add an assertion.sub equality for {sub} to attributeCondition.",
        )

    expected = EXPECTED_AUDIENCE.get(role.cloud)
    aud_evidence = f"audience(s) = {', '.join(role.audiences) or '(none in export)'}"
    if any(a.strip() == "*" or a.strip().endswith(":*") for a in role.audiences):
        finding = Finding(
            code="AUD-WILDCARD",
            severity="HIGH",
            role_name=role.name,
            cloud=role.cloud,
            what=f"{role.name} accepts any audience.",
            why="A wildcard audience removes the binding between this trust "
            "and the one cloud service it was meant for." + priv_note,
            evidence=[*role.evidence, *_immutable_id_evidence(infos), aud_evidence],
            next_step=f"Pin the audience to {expected or 'this provider'} only.",
            fix=fix,
        )
        findings.append(finding)
    elif not role.audiences:
        severity = "MEDIUM" if role.cloud == "gcp" else "HIGH"
        findings.append(
            Finding(
                code="MISSING-AUD",
                severity=severity,
                role_name=role.name,
                cloud=role.cloud,
                what=f"{role.name} has no audience (aud) restriction in the export.",
                why="Without an audience pin the trust is not bound to the "
                "intended cloud token exchange." + priv_note,
                evidence=[*role.evidence, *_immutable_id_evidence(infos), aud_evidence],
                next_step=(
                    f"Add an audience condition ({expected}) for {role.cloud}."
                    if expected
                    else "Set allowedAudiences explicitly on this provider."
                ),
                fix=fix,
            )
        )
    elif expected and expected not in role.audiences:
        findings.append(
            Finding(
                code="WRONG-AUD",
                severity="HIGH",
                role_name=role.name,
                cloud=role.cloud,
                what=f"{role.name} pins the wrong audience ({', '.join(role.audiences)}).",
                why=f"GitHub tokens for this exchange carry aud={expected}; a "
                "different audience either breaks the intended login or points "
                "the trust at another service." + priv_note,
                evidence=[*role.evidence, *_immutable_id_evidence(infos), aud_evidence],
                next_step=f"Replace the audience with {expected}.",
                fix=fix,
            )
        )
    return findings


def _score(
    role: RoleTrust,
    scope: str,
    has_subject: bool,
    used: bool,
    aud_code: str | None,
    name_based: bool = False,
) -> tuple[int, list[tuple[str, int]]]:
    components: list[tuple[str, int]] = []
    points, label = _scope_points(scope, has_subject)
    if points:
        components.append((label, points))
    else:
        components.append((label, 0))
    if aud_code in {"MISSING-AUD", "AUD-WILDCARD"}:
        components.append(("missing or wildcard audience", 15))
    elif aud_code == "WRONG-AUD":
        components.append(("unexpected audience", 10))
    if name_based:
        components.append(("name-based pin with no immutable id counterpart", 5))
    if role.privileged and points > 0:
        components.append(("privileged role (" + "; ".join(role.privileged_reasons[:1]) + ")", 15))
    if used and points > 0:
        components.append(("used by a workflow in the scanned inputs", 5))
    total = min(100, sum(p for _, p in components))
    return total, components


EXPLAIN: dict[str, dict[str, str]] = {
    "ANY-REPO": {
        "what": (
            "The subject pattern matches any GitHub owner/repository (for "
            "example `*`, `repo:*`, or `repo:*:*`)."
        ),
        "why": (
            "Anyone who can run a GitHub Actions job anywhere can exchange a "
            "token for this role. No leaked secret is needed."
        ),
        "false_positives": (
            "Export files that truncated a longer subject. Re-export and "
            "check the raw condition values listed as evidence."
        ),
        "references": (
            "AWS IAM User Guide (IAM OIDC identity providers); GitHub docs "
            "(Configuring OpenID Connect in cloud providers; OIDC subject claims)."
        ),
    },
    "MISSING-SUB": {
        "what": (
            "The trust accepts the GitHub OIDC provider but carries no sub "
            "(subject) condition, and no narrower repository/owner condition "
            "either."
        ),
        "why": (
            "Without a subject condition the audience check alone does not "
            "say which repository minted the token, so any repo can assume "
            "the role."
        ),
        "false_positives": (
            "Trusts gated by a condition operator this tool does not decode "
            "(for example ForAnyValue with sub). Raw condition lines are "
            "shown as evidence for manual review."
        ),
        "references": ("AWS IAM OIDC provider docs; GitHub Actions OIDC subject claims."),
    },
    "MISSING-AUD": {
        "what": (
            "No aud condition is present. HIGH on AWS/Azure; MEDIUM on GCP, "
            "where provider defaults differ."
        ),
        "why": (
            "The audience binds the trust to one token exchange. Without it "
            "the trust is broader than intended."
        ),
        "false_positives": (
            "GCP providers that rely on the provider default audience; set "
            "allowedAudiences explicitly to silence this."
        ),
        "references": (
            "AWS sts.amazonaws.com audience; Azure api://AzureADTokenExchange audience."
        ),
    },
    "AUD-WILDCARD": {
        "what": (
            "The audience condition contains a wildcard rather than the one expected audience."
        ),
        "why": (
            "Any audience is accepted, removing the binding between this "
            "trust and its intended cloud service."
        ),
        "false_positives": (
            "None expected; a wildcard audience is never the intended state "
            "for a GitHub OIDC trust."
        ),
        "references": ("AWS/GCP/Azure workload identity federation docs."),
    },
    "WRONG-AUD": {
        "what": (
            "An audience is pinned, but it is not the audience GitHub mints "
            "for this cloud (AWS sts.amazonaws.com, Azure "
            "api://AzureADTokenExchange)."
        ),
        "why": (
            "Either the intended login is broken, or the trust points at a "
            "different service than the export suggests."
        ),
        "false_positives": (
            "Custom setups that deliberately use a non-default audience on "
            "both sides. Confirm the workload side expects the same value."
        ),
        "references": ("AWS STS AssumeRoleWithWebIdentity; Azure federated credentials audience."),
    },
    "ORG-WILDCARD": {
        "what": (
            "The subject pins the GitHub owner but wildcards the repository "
            "(repo:OWNER/*:...), or only an owner condition is present."
        ),
        "why": (
            "Every repo in the owner, including compromised or newly created "
            "ones, can assume the role. HIGH when privileged, otherwise "
            "MEDIUM."
        ),
        "false_positives": (
            "Deliberate mono-repo platforms issuing short-lived roles to many "
            "repos in one owner. Split roles per repo if blast radius "
            "matters."
        ),
        "references": (
            "GitHub OIDC sub claim format: repo:OWNER/REPO:<ref|environment|pull_request>."
        ),
    },
    "REPO-WILDCARD": {
        "what": (
            "One repository is pinned but any ref/environment/pull_request in "
            "it is allowed (repo:OWNER/REPO:*), or no sub condition limits "
            "subjects from that repo."
        ),
        "why": (
            "Branch and environment protections do not constrain this role; "
            "any job in the repo, including pull_request jobs, can assume it. "
            "HIGH when privileged, otherwise MEDIUM."
        ),
        "false_positives": (
            "Repos where every branch is equally trusted and PR jobs cannot "
            "reach secrets. Document that decision instead of pinning."
        ),
        "references": ("GitHub OIDC sub claims for ref and environment subjects."),
    },
    "PULL-REQUEST-SUBJECT": {
        "what": ("The pinned subject is exactly repo:OWNER/REPO:pull_request."),
        "why": (
            "pull_request jobs can be triggered by forks, and the sub claim "
            "names the base repository rather than the fork head, so the pin "
            "does not exclude fork code."
        ),
        "false_positives": (
            "Workflows that never run cloud steps on pull_request events "
            "despite the trust allowing it. One workflow edit away from "
            "exposure."
        ),
        "references": ("GitHub docs on OIDC subject claims for pull_request events."),
    },
    "UNKNOWN-SUBJECT": {
        "what": (
            "A subject pattern that is not classifiable as a GitHub OIDC "
            "sub claim (repo:OWNER/REPO plus a ref, environment, "
            "pull_request or workflow suffix), or a subject condition in "
            "a form the static extractor cannot decode."
        ),
        "why": (
            "The pin cannot be confirmed from the export. An "
            "unrecognised pattern is either dead (no GitHub token will "
            "ever match it) or broader than it looks."
        ),
        "false_positives": (
            "Newer GitHub sub formats (the immutable name@id and id-only "
            "forms are decoded), and GCP CEL forms beyond equality, "
            "in-list and startsWith on the subject. Review the condition "
            "shown as evidence by hand."
        ),
        "references": ("GitHub Actions OIDC subject claim formats."),
    },
    "NAME-BASED-TRUST": {
        "what": (
            "The trusted GitHub owner and/or repository is pinned by its "
            "mutable name (in the subject, or in a repository / "
            "repository_owner condition) with no immutable numeric id "
            "counterpart in the same statement: no repository_owner_id / "
            "repository_id condition and no name@id or id-only segment in "
            "the subject. Scoped to pins that decide who can assume the "
            "role (pinned, single-repo or pull_request subjects, and "
            "repository/owner conditions that narrow a wider subject)."
        ),
        "why": (
            "Names are mutable identifiers. A rename or transfer silently "
            "stops matching a name-only pin, so the login breaks rather "
            "than widening. The sharper edge is a freed name: if the owner "
            "or repository name is released and re-registered by someone "
            "else, jobs under that name match the trust again. A live "
            "check can only test whether the name exists today; this "
            "offline check flags the missing stable identifier instead. "
            "MEDIUM on a privileged role, LOW otherwise; worth 5 score "
            "points, shown inline."
        ),
        "false_positives": (
            "Name pins are the documented default form and most trusts "
            "use them deliberately. Id conditions or the name@id subject "
            "form are not available everywhere (for example they must be "
            "supported by the cloud condition keys in use), and a "
            "rename is usually a planned change that updates the trust "
            "at the same time. Keep the name alongside the id for "
            "readability if you add the id pin."
        ),
        "references": (
            "GitHub OIDC claims repository_owner_id and repository_id; "
            "immutable name@id subject forms (repo:OWNER@id/REPO@id:...). "
            "AWS IAM condition keys "
            "token.actions.githubusercontent.com:repository_owner_id and "
            ":repository_id; GCP assertion.repository_owner_id / "
            "assertion.repository_id."
        ),
    },
    "WORKFLOW-USES-WIDE-ROLE": {
        "what": (
            "A workflow in the scanned folder references a role whose trust "
            "is broader than a pinned subject."
        ),
        "why": (
            "The wide trust is reachable today: a real workflow mints tokens "
            "for it. Severity matches the role's worst scope finding."
        ),
        "false_positives": (
            "Workflows that reference the role only in a comment (the scanner "
            "requires a real with: key) or in a job that never runs."
        ),
        "references": (
            "configure-aws-credentials, google-github-actions/auth and azure/login inputs."
        ),
    },
    "WORKFLOW-IDTOKEN-MISSING": {
        "what": (
            "A workflow uses an OIDC login action but no `id-token: write` "
            "permission was found by the line scan."
        ),
        "why": (
            "The job cannot mint a token under least privilege, or it relies "
            "on broad repository-default token permissions."
        ),
        "false_positives": (
            "Reusable workflows or permission blocks built by YAML "
            "anchors/expressions the line scanner cannot see. Check by hand."
        ),
        "references": ("GitHub Actions permissions: id-token: write is required for OIDC."),
    },
    "WORKFLOW-ROLE-UNVERIFIED": {
        "what": (
            "A workflow references a role/provider/client-id that matches no "
            "trust in the supplied exports, or the reference is an "
            "expression."
        ),
        "why": (
            "Without the cloud-side export the subject pin for that role "
            "cannot be confirmed from local files."
        ),
        "false_positives": (
            "Roles whose ARNs are assembled from secrets or vars at runtime. "
            "Export those trusts and pass them as inputs."
        ),
        "references": (
            "The tool never calls a cloud API; unverified means 'not in the "
            "inputs', not 'misconfigured'."
        ),
    },
    "MALFORMED-INPUT": {
        "what": (
            "A file in the inputs could not be parsed as JSON trust or was "
            "unreadable. One root finding per bad file, no cascade."
        ),
        "why": (
            "A trust export that cannot be read cannot be cleared. The gap is "
            "visible instead of silently skipped."
        ),
        "false_positives": (
            "JSON files in the folder that are not trust exports. Move them "
            "out of the scanned folder or accept the finding."
        ),
        "references": ("Re-export with the cloud CLI commands shown in the README."),
    },
}


def analyze(
    roles: list[RoleTrust],
    workflows: list[WorkflowUse],
    malformed: list[str],
    inputs: list[InputInfo],
    workflow_files: int,
) -> ReportData:
    findings: list[Finding] = []
    role_reports: list[RoleReport] = []

    unique_roles: list[RoleTrust] = []
    seen_roles: set[tuple] = set()
    for role in roles:
        # Parsers append to role fields after construction, bypassing the
        # cleaning in __post_init__; clean again before anything is scored
        # or printed.
        role.reclean()
        role.subjects = list(dict.fromkeys(role.subjects))
        role.audiences = list(dict.fromkeys(role.audiences))
        role.repository_conditions = list(dict.fromkeys(role.repository_conditions))
        role.owner_conditions = list(dict.fromkeys(role.owner_conditions))
        role.repository_id_conditions = list(dict.fromkeys(role.repository_id_conditions))
        role.owner_id_conditions = list(dict.fromkeys(role.owner_id_conditions))
        role.job_workflow_ref_conditions = list(dict.fromkeys(role.job_workflow_ref_conditions))
        key = (
            role.cloud,
            role.name,
            role.identifier,
            tuple(role.subjects),
            tuple(role.audiences),
            tuple(role.repository_conditions),
            tuple(role.owner_conditions),
            tuple(role.repository_id_conditions),
            tuple(role.owner_id_conditions),
            tuple(role.job_workflow_ref_conditions),
            role.narrow_kind,
            tuple(role.other_conditions),
        )
        if key not in seen_roles:
            seen_roles.add(key)
            unique_roles.append(role)
    roles = unique_roles

    unique_workflows: list[WorkflowUse] = []
    seen_workflows: set[tuple] = set()
    for use in workflows:
        wf_key = (
            use.path,
            use.kind,
            use.action,
            use.role_ref,
            use.line_no,
            use.id_token_write,
            use.write_all,
        )
        if wf_key not in seen_workflows:
            seen_workflows.add(wf_key)
            unique_workflows.append(use)
    workflows = unique_workflows
    malformed = [_clean(entry) for entry in dict.fromkeys(malformed)]

    for finding_role in roles:
        infos = [classify_subject(s) for s in finding_role.subjects]
        if finding_role.cloud == "gcp" and not infos:
            for repo in finding_role.repository_conditions:
                if "*" not in repo and "?" not in repo:
                    infos.append(classify_subject(f"repo:{repo}:*"))
        scope = "unknown"
        if infos:
            scope = max(infos, key=lambda i: _SCOPE_RANK[i.scope]).scope
        elif finding_role.cloud == "gcp" and finding_role.has_condition_text:
            if (
                finding_role.unparsed_subject_condition
                and not finding_role.repository_conditions
                and not finding_role.owner_conditions
                and not finding_role.repository_id_conditions
                and not finding_role.owner_id_conditions
            ):
                scope = "unknown"
            elif any(
                "*" not in r and "?" not in r for r in finding_role.repository_conditions
            ) or _exact_id_pin(finding_role.repository_id_conditions):
                scope = "repo"
            elif any(
                "*" not in o and "?" not in o for o in finding_role.owner_conditions
            ) or _exact_id_pin(finding_role.owner_id_conditions):
                scope = "org"
            else:
                # Condition text with no usable sub/repository/owner pin (for
                # example an unrelated claim, or a wildcard repository value
                # that CEL equality can never match) is no pin at all, which
                # matches the MISSING-SUB finding's critical scope.
                scope = "any"
        elif not infos:
            scope = "any"
            if finding_role.repository_conditions and any(
                "*" not in r and "?" not in r for r in finding_role.repository_conditions
            ):
                scope = "repo"
            elif _exact_id_pin(finding_role.repository_id_conditions):
                scope = "repo"
            elif finding_role.owner_conditions and any(
                "*" not in o and "?" not in o for o in finding_role.owner_conditions
            ):
                scope = "org"
            elif _exact_id_pin(finding_role.owner_id_conditions):
                scope = "org"
        scope = _apply_narrowing(finding_role, scope, infos)

        used_refs = [
            f"{use.path}:{use.line_no}"
            for use in workflows
            if role_matches_workflow(finding_role, use)
        ]
        finding_role.used_by = used_refs
        finding_role.reclean()
        role_findings = _role_findings(finding_role, infos, effective_scope=scope)
        findings.extend(role_findings)
        aud_code = next(
            (
                f.code
                for f in role_findings
                if f.code in {"MISSING-AUD", "AUD-WILDCARD", "WRONG-AUD"}
            ),
            None,
        )
        name_dims, _name_patterns = _name_based_dimensions(finding_role, infos, scope)
        score, components = _score(
            finding_role,
            scope,
            bool(finding_role.subjects or infos),
            bool(used_refs),
            aud_code,
            name_based=bool(name_dims),
        )
        role_reports.append(
            RoleReport(
                role=finding_role,
                scope_kind=scope,
                who_can_match=_who_can_match(scope, infos, finding_role),
                score=score,
                score_components=components,
            )
        )

    # Cross-join: scanned workflows that use a wide role.
    wide_scopes = {"any", "org", "repo", "pull_request"}
    for report in role_reports:
        if report.scope_kind not in wide_scopes or not report.role.used_by:
            continue
        worst = "MEDIUM"
        for f in findings:
            if f.cloud == report.role.cloud and f.role_name == report.role.name:
                rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
                if rank[f.severity] < rank[worst]:
                    worst = f.severity
        findings.append(
            Finding(
                code="WORKFLOW-USES-WIDE-ROLE",
                severity=worst,
                role_name=report.role.name,
                cloud=report.role.cloud,
                what=f"A scanned workflow uses the wide role {report.role.name}.",
                why=f"The trust scope is '{report.scope_kind}', and a real "
                "workflow in the scanned folder references this role, so the "
                "exposure is reachable today, not just in the export.",
                evidence=[f"workflow use: {ref}" for ref in report.role.used_by]
                + [f"subject(s): {', '.join(report.role.subjects) or '(see role map)'}"],
                next_step="Tighten the trust to the pinned subject first; the "
                "workflow keeps working because its own context already "
                "matches the pinned ref/environment.",
                fix=_fix(
                    report.role,
                    *_pinned_parts(
                        report.role,
                        [classify_subject(s) for s in report.role.subjects],
                    ),
                ),
            )
        )

    by_file: dict[str, list[WorkflowUse]] = {}
    for use in workflows:
        by_file.setdefault(use.path, []).append(use)
    for path, uses in sorted(by_file.items()):
        # permissions: write-all grants id-token: write like every scope.
        missing_id_token = [
            u for u in uses if not u.id_token_write and not u.write_all
        ]
        if missing_id_token:
            findings.append(
                Finding(
                    code="WORKFLOW-IDTOKEN-MISSING",
                    severity="MEDIUM",
                    role_name="(workflow)",
                    cloud="workflow",
                    what=f"{path} uses an OIDC login without id-token: write.",
                    why="The job cannot mint its OIDC token under least "
                    "privilege, or it relies on broad default token permissions.",
                    evidence=[
                        f"{u.path}:{u.line_no} uses {u.action}"
                        + (f" with {u.role_ref}" if u.role_ref else " (no role input found)")
                        for u in missing_id_token
                    ],
                    next_step="Add `permissions: id-token: write` (and nothing else) "
                    "to the job that logs in.",
                    fix="permissions:\n  id-token: write",
                )
            )
        unverified = [
            u for u in uses if u.role_ref and not any(role_matches_workflow(r, u) for r in roles)
        ]
        expressions = [u for u in unverified if "${{" in u.role_ref]
        literals = [u for u in unverified if "${{" not in u.role_ref]
        if literals:
            findings.append(
                Finding(
                    code="WORKFLOW-ROLE-UNVERIFIED",
                    severity="LOW" if roles else "INFO",
                    role_name="(workflow)",
                    cloud="workflow",
                    what=f"{path} references role(s) with no matching trust in the inputs.",
                    why="The cloud-side subject pin for these roles cannot be "
                    "confirmed from the supplied files."
                    + ("" if roles else " No trust exports were supplied at all."),
                    evidence=[f"{u.path}:{u.line_no} {u.action} -> {u.role_ref}" for u in literals],
                    next_step="Export the trust policy for each role and pass it "
                    "as an input, then re-run.",
                    fix="",
                )
            )
        if expressions:
            findings.append(
                Finding(
                    code="WORKFLOW-ROLE-UNVERIFIED",
                    severity="INFO",
                    role_name="(workflow)",
                    cloud="workflow",
                    what=f"{path} builds a role reference by expression.",
                    why="Expressions such as secrets/vars cannot be resolved "
                    "statically, so the matching trust cannot be confirmed.",
                    evidence=[
                        f"{u.path}:{u.line_no} {u.action} -> {u.role_ref}" for u in expressions
                    ],
                    next_step="Export the trust for the concrete role the "
                    "expression resolves to and pass it as an input.",
                    fix="",
                )
            )

    for entry in malformed:
        findings.append(
            Finding(
                code="MALFORMED-INPUT",
                severity="LOW",
                role_name="(input)",
                cloud="input",
                what="An input file could not be parsed.",
                why="Unparsed trust exports cannot be cleared; the gap is "
                "reported instead of silently skipped.",
                evidence=[entry],
                next_step="Re-export the file (see README) or remove it from "
                "the scanned folder if it is not a trust export.",
                fix="",
            )
        )

    rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    findings.sort(key=lambda f: (rank[f.severity], f.cloud, f.role_name, f.code))
    return ReportData(
        inputs=inputs,
        roles=role_reports,
        workflows=workflows,
        findings=findings,
        workflow_files=workflow_files,
        malformed=malformed,
    )
