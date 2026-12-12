"""Parsers for AWS, GCP and Azure GitHub OIDC trust exports, plus workflows.

Workflow YAML is read with a line scanner, not a full YAML parser. That keeps
the tool dependency-free and fast; the limits section of every report says so.
"""

from __future__ import annotations

import fnmatch
import json
import re
from pathlib import Path
from urllib.parse import unquote_plus

from oidc_trust_mapper import _safe_json as safe_json
from oidc_trust_mapper.model import InputInfo, RoleTrust, WorkflowUse

GITHUB_ISSUER_FRAGMENT = "token.actions.githubusercontent.com"
_GITHUB_ISSUER_URL = "https://token.actions.githubusercontent.com"
_GH_CONDITION_PREFIX = "token.actions.githubusercontent.com:"


def _is_github_issuer(value: object) -> bool:
    return str(value).strip().rstrip("/") == _GITHUB_ISSUER_URL


def _is_github_principal(value: object) -> bool:
    text = str(value).strip()
    return text == GITHUB_ISSUER_FRAGMENT or text.endswith("/" + GITHUB_ISSUER_FRAGMENT)
_PRIVILEGED_TOKENS = {
    "admin",
    "administrator",
    "prod",
    "production",
    "deploy",
    "deployment",
    "root",
    "superuser",
    "privileged",
    "owner",
}


def _tokens(text: str) -> set[str]:
    return set(re.findall(r"[a-z0-9]+", text.lower()))


def _privileged_from_name(name: str) -> list[str]:
    hits = sorted(_tokens(name) & _PRIVILEGED_TOKENS)
    return [f"role name contains '{hits[0]}'"] if hits else []


def _as_list(value: object) -> list[str]:
    if value is None:
        return []
    if isinstance(value, list):
        return [str(item) for item in value]
    return [str(value)]


class ParseResult:
    def __init__(self) -> None:
        self.roles: list[RoleTrust] = []
        self.workflows: list[WorkflowUse] = []
        self.inputs: list[InputInfo] = []
        self.malformed: list[str] = []
        self.workflow_files = 0
        self.non_github_roles = 0


# --------------------------------------------------------------------------
# AWS
# --------------------------------------------------------------------------


def _decode_policy_document(raw: object, source: str, name: str) -> dict | None:
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str):
        text = raw.strip()
        for candidate in (text, unquote_plus(text)):
            try:
                decoded = safe_json.loads(candidate)
            except (json.JSONDecodeError, ValueError):
                continue
            if isinstance(decoded, dict):
                return decoded
        raise ValueError(f"role '{name}' in {source}: AssumeRolePolicyDocument is not JSON")
    raise ValueError(
        f"role '{name}' in {source}: AssumeRolePolicyDocument has an unexpected "
        f"type ({type(raw).__name__})"
    )


def _aws_privileged_reasons(obj: dict, name: str, doc_text: str) -> list[str]:
    reasons = _privileged_from_name(name)
    policies: list[str] = []
    attached = obj.get("AttachedManagedPolicies")
    if isinstance(attached, list):
        for item in attached:
            if isinstance(item, dict):
                policies.append(str(item.get("PolicyName", "")))
            else:
                policies.append(str(item))
    for policy in policies:
        lowered = policy.lower()
        if "administratoraccess" in lowered.replace("-", "").replace("_", ""):
            reasons.append(f"attached managed policy '{policy}'")
        elif "fullaccess" in lowered.replace("-", "").replace("_", ""):
            reasons.append(f"attached managed policy '{policy}'")
    for policy in obj.get("RolePolicyList") or []:
        if isinstance(policy, dict):
            doc = policy.get("PolicyDocument")
            text = unquote_plus(doc) if isinstance(doc, str) else json.dumps(doc or {})
            if re.search(r'"Action"\s*:\s*(\[\s*)?"\*"', text):
                reasons.append(f"inline policy '{policy.get('PolicyName', '?')}' allows Action *")
    if re.search(r'"Action"\s*:\s*(\[\s*)?"\*"', doc_text):
        reasons.append("policy document in the export allows Action *")
    return reasons


def _is_exact_repo_value(value: str) -> bool:
    parts = value.strip().split("/")
    return (
        len(parts) == 2
        and all(parts)
        and "*" not in value
        and "?" not in value
        and ":" not in value
        and not any(ch.isspace() for ch in value)
    )


def _is_exact_owner_value(value: str) -> bool:
    text = value.strip()
    return (
        bool(text)
        and "/" not in text
        and "*" not in text
        and "?" not in text
        and ":" not in text
        and not any(ch.isspace() for ch in text)
    )


def _is_exact_id_value(value: str) -> bool:
    return bool(re.fullmatch(r"[0-9]+", value.strip()))


def _statement_narrow_kind(role: RoleTrust) -> str:
    """How far this statement's own conditions narrow a wider sub pattern.

    Conditions inside one statement are ANDed, so an exact repository,
    repository_owner or job_workflow_ref value in the same statement caps the
    subject scope. A wildcard value in those keys does not count here.
    Immutable numeric id conditions (repository_id / repository_owner_id)
    narrow the same way their name counterparts do.
    """
    if any(
        "*" not in value and "?" not in value and "@" in value and "/" in value
        for value in role.job_workflow_ref_conditions
    ):
        return "pinned"
    if any(_is_exact_repo_value(value) for value in role.repository_conditions) or any(
        _is_exact_id_value(value) for value in role.repository_id_conditions
    ):
        return "repo"
    if any(_is_exact_owner_value(value) for value in role.owner_conditions) or any(
        _is_exact_id_value(value) for value in role.owner_id_conditions
    ):
        return "org"
    return ""


_NARROW_LEVELS = {"": 0, "org": 1, "repo": 2, "pinned": 3}


def _aws_role(obj: dict, source: str, result: ParseResult) -> None:
    name = str(obj.get("RoleName") or obj.get("name") or "<unnamed role>")
    arn = str(obj.get("Arn") or obj.get("arn") or "")
    raw_doc = obj.get("AssumeRolePolicyDocument")
    if raw_doc is None and "Statement" in obj:
        raw_doc = obj
    try:
        doc = _decode_policy_document(raw_doc, source, name)
    except ValueError as exc:
        result.malformed.append(str(exc))
        return
    if doc is None:
        return
    doc_text = json.dumps(doc)
    statements = doc.get("Statement")
    if isinstance(statements, dict):
        statements = [statements]
    if not isinstance(statements, list):
        return
    matched = False
    for statement in statements:
        if not isinstance(statement, dict):
            continue
        effect = statement.get("Effect")
        if isinstance(effect, str) and effect.lower() != "allow":
            continue
        principal = statement.get("Principal") or {}
        federated: list[str] = []
        if isinstance(principal, dict):
            federated = _as_list(principal.get("Federated"))
        elif isinstance(principal, str):
            federated = [principal]
        github_arn = next((f for f in federated if _is_github_principal(f)), None)
        if not github_arn:
            continue
        actions = _as_list(statement.get("Action"))
        if actions and not any(
            fnmatch.fnmatchcase("sts:assumerolewithwebidentity", a.strip().lower())
            for a in actions
        ):
            continue
        matched = True
        role = RoleTrust(
            cloud="aws",
            name=name,
            identifier=arn or github_arn,
            source=source,
            evidence=[
                f"Principal.Federated = {github_arn}",
                f"Action = {', '.join(actions) or 'sts:AssumeRoleWithWebIdentity (implied)'}",
            ],
        )
        condition = statement.get("Condition")
        if isinstance(condition, dict):
            for operator, keys in condition.items():
                if not isinstance(keys, dict):
                    continue
                for key, value in keys.items():
                    values = _as_list(value)
                    role.evidence.append(f"Condition {operator}: {key} = {', '.join(values)}")
                    # Only positive equality-style operators on this provider's
                    # own keys narrow who can assume the role. A negated
                    # operator (StringNotEquals and similar) must never be
                    # read as an allow list.
                    base_operator = str(operator).rsplit(":", 1)[-1]
                    positive = base_operator in {
                        "StringEquals",
                        "StringLike",
                        "StringEqualsIfExists",
                        "StringEqualsIgnoreCase",
                        "StringEqualsIgnoreCaseIfExists",
                    }
                    if not str(key).startswith(_GH_CONDITION_PREFIX):
                        role.other_conditions.append(
                            f"{operator} {key} = {', '.join(values)} "
                            "(condition key is not for the GitHub provider; "
                            "not treated as a subject/audience condition)"
                        )
                        continue
                    suffix = str(key)[len(_GH_CONDITION_PREFIX):]
                    if suffix == "sub":
                        if positive:
                            role.subjects.extend(values)
                        else:
                            role.other_conditions.append(
                                f"{operator} {key} = {', '.join(values)} "
                                "(negated/non-positive operator; not an allow subject)"
                            )
                    elif suffix == "aud":
                        if positive:
                            role.audiences.extend(values)
                        else:
                            role.other_conditions.append(
                                f"{operator} {key} = {', '.join(values)} "
                                "(negated/non-positive operator; not an allow audience)"
                            )
                    elif suffix == "repository":
                        if positive:
                            role.repository_conditions.extend(values)
                        else:
                            role.other_conditions.append(
                                f"{operator} {key} = {', '.join(values)} "
                                "(negated/non-positive operator; not a repository pin)"
                            )
                    elif suffix == "repository_owner":
                        if positive:
                            role.owner_conditions.extend(values)
                        else:
                            role.other_conditions.append(
                                f"{operator} {key} = {', '.join(values)} "
                                "(negated/non-positive operator; not an owner pin)"
                            )
                    elif suffix == "repository_id":
                        if positive:
                            role.repository_id_conditions.extend(values)
                        else:
                            role.other_conditions.append(
                                f"{operator} {key} = {', '.join(values)} "
                                "(negated/non-positive operator; not a repository id pin)"
                            )
                    elif suffix == "repository_owner_id":
                        if positive:
                            role.owner_id_conditions.extend(values)
                        else:
                            role.other_conditions.append(
                                f"{operator} {key} = {', '.join(values)} "
                                "(negated/non-positive operator; not an owner id pin)"
                            )
                    elif suffix == "job_workflow_ref":
                        if positive:
                            role.job_workflow_ref_conditions.extend(values)
                        else:
                            role.other_conditions.append(
                                f"{operator} {key} = {', '.join(values)} "
                                "(negated/non-positive operator; not a workflow pin)"
                            )
                    else:
                        role.other_conditions.append(
                            f"{operator} {key} = {', '.join(values)} "
                            "(not a subject/audience condition; review manually)"
                        )
        role.narrow_kind = _statement_narrow_kind(role)
        reasons = _aws_privileged_reasons(obj, name, doc_text)
        role.privileged = bool(reasons)
        role.privileged_reasons = reasons
        existing = next(
            (
                r
                for r in result.roles
                if r.cloud == "aws"
                and r.name == role.name
                and r.identifier == role.identifier
                and r.source == role.source
            ),
            None,
        )
        if existing is None:
            result.roles.append(role)
        else:
            for attr in (
                "subjects",
                "audiences",
                "repository_conditions",
                "owner_conditions",
                "repository_id_conditions",
                "owner_id_conditions",
                "job_workflow_ref_conditions",
                "other_conditions",
                "evidence",
                "privileged_reasons",
            ):
                target = getattr(existing, attr)
                for item in getattr(role, attr):
                    if item not in target:
                        target.append(item)
            # Narrowing only counts when every merged statement carries it:
            # statements are ORed, so the least-narrow statement governs.
            merged_level = min(
                _NARROW_LEVELS.get(existing.narrow_kind, 0),
                _NARROW_LEVELS.get(role.narrow_kind, 0),
            )
            existing.narrow_kind = next(
                kind for kind, level in _NARROW_LEVELS.items() if level == merged_level
            )
            existing.privileged = existing.privileged or role.privileged
    if not matched:
        result.non_github_roles += 1


def _is_aws_role(obj: dict) -> bool:
    return (
        "AssumeRolePolicyDocument" in obj
        or "RoleDetailList" in obj
        or ("Statement" in obj and "RoleName" in obj)
    )


# --------------------------------------------------------------------------
# GCP
# --------------------------------------------------------------------------

_SUBJECT_REF = r"(?:assertion\.sub|attribute\.sub|google\.subject)"
_REPOSITORY_REF = r"(?:assertion\.repository|attribute\.repository)"
_OWNER_REF = r"(?:assertion\.repository_owner|attribute\.repository_owner)"
_REPOSITORY_ID_REF = r"(?:assertion\.repository_id|attribute\.repository_id)"
_OWNER_ID_REF = r"(?:assertion\.repository_owner_id|attribute\.repository_owner_id)"


def _cel_string_values(condition: str, ref: str, allow_prefix: bool = False) -> list[str]:
    """Extract every quoted value compared with one CEL reference, in order."""
    patterns: list[tuple[str, bool]] = [
        (rf"{ref}\s*==\s*(['\"])(.*?)\1", False),
        (rf"(['\"])(.*?)\1\s*==\s*{ref}", False),
    ]
    if allow_prefix:
        patterns.extend(
            [
                (rf"startsWith\(\s*{ref}\s*,\s*(['\"])(.*?)\1\s*\)", True),
                (rf"{ref}\s*\.\s*startsWith\(\s*(['\"])(.*?)\1\s*\)", True),
            ]
        )
    found: list[tuple[int, str]] = []
    for pattern, is_prefix in patterns:
        for match in re.finditer(pattern, condition):
            value = match.group(2) + ("*" if is_prefix else "")
            found.append((match.start(), value))
    for match in re.finditer(rf"{ref}\s+in\s*\[([^\]]*)\]", condition):
        for quoted in re.finditer(r"(['\"])(.*?)\1", match.group(1)):
            found.append((match.start(), quoted.group(2)))
    found.sort(key=lambda item: item[0])
    values: list[str] = []
    for _, value in found:
        if value not in values:
            values.append(value)
    return values


def _split_top_level_or(condition: str) -> list[str]:
    """Split a CEL condition on top-level || (parenthesis depth 0, outside quotes)."""
    parts: list[str] = []
    depth = 0
    quote = ""
    start = 0
    index = 0
    while index < len(condition):
        char = condition[index]
        if quote:
            if char == "\\":
                index += 2
                continue
            if char == quote:
                quote = ""
        elif char in "'\"":
            quote = char
        elif char == "(":
            depth += 1
        elif char == ")":
            depth = max(0, depth - 1)
        elif depth == 0 and condition.startswith("||", index):
            parts.append(condition[start:index])
            index += 2
            start = index
            continue
        index += 1
    parts.append(condition[start:])
    return parts


def _gcp_provider(obj: dict, source: str, result: ParseResult) -> None:
    oidc = obj.get("oidc")
    if not isinstance(oidc, dict):
        oidc = {}
    issuer = str(oidc.get("issuerUri") or "")
    mapping = obj.get("attributeMapping")
    if not isinstance(mapping, dict):
        mapping = {}
    mapping_text = " ".join(str(v) for v in mapping.values())
    looks_github = _is_github_issuer(issuer) or (not issuer and "assertion." in mapping_text)
    if not looks_github:
        result.non_github_roles += 1
        return
    resource = str(obj.get("name") or "")
    display = str(obj.get("displayName") or "")
    name = display or (resource.rsplit("/", 1)[-1] if resource else "<unnamed provider>")
    condition = str(obj.get("attributeCondition") or "")
    role = RoleTrust(
        cloud="gcp",
        name=name,
        identifier=resource or name,
        source=source,
        audiences=_as_list(oidc.get("allowedAudiences")),
        evidence=[f"oidc.issuerUri = {issuer or '(not present in export)'}"],
        has_condition_text=bool(condition.strip()),
    )
    if condition.strip():
        role.evidence.append(f"attributeCondition = {condition.strip()[:300]}")
    for key, value in mapping.items():
        role.evidence.append(f"attributeMapping {key} = {value}")
    # Drop negated parenthesised groups before extracting positive pins:
    # !(assertion.sub == '...') excludes that subject, it does not pin to it.
    # The same cleaning is used for top-level || branches below. A group
    # may itself contain a call such as startsWith(...), so allow one
    # level of nested parentheses; removing a negated group can only make
    # the condition read as less restrictive, never more pinned.
    negated_group = re.compile(r"!\s*\((?:[^()]|\([^()]*\))*\)")
    positive_condition = negated_group.sub("", condition)
    role.subjects.extend(
        _cel_string_values(positive_condition, _SUBJECT_REF, allow_prefix=True)
    )
    role.repository_conditions.extend(_cel_string_values(positive_condition, _REPOSITORY_REF))
    role.owner_conditions.extend(_cel_string_values(positive_condition, _OWNER_REF))
    role.repository_id_conditions.extend(
        _cel_string_values(positive_condition, _REPOSITORY_ID_REF)
    )
    role.owner_id_conditions.extend(_cel_string_values(positive_condition, _OWNER_ID_REF))
    # A single disjunct is one ANDed condition set: an exact repository or
    # owner check (by name or immutable id) narrows a wider subject the
    # same way an AWS same-statement condition does. With top-level ||
    # branches the widest branch governs instead, so no narrowing is set.
    if len(_split_top_level_or(condition)) == 1:
        if any(_is_exact_id_value(v) for v in role.repository_id_conditions) or any(
            _is_exact_repo_value(v) for v in role.repository_conditions
        ):
            role.narrow_kind = "repo"
        elif any(_is_exact_id_value(v) for v in role.owner_id_conditions) or any(
            _is_exact_owner_value(v) for v in role.owner_conditions
        ):
            role.narrow_kind = "org"
    # Top-level || branches are alternatives: the widest branch governs. A
    # branch gated only by repository/owner (or by a negated check) admits
    # more than a pinned sub equality in another branch, so it contributes a
    # derived subject pattern at that branch's scope.
    disjuncts = _split_top_level_or(condition)
    if len(disjuncts) > 1:
        derived: list[str] = []
        any_ref = (
            rf"(?:{_SUBJECT_REF}|{_REPOSITORY_REF}|{_OWNER_REF}"
            rf"|{_REPOSITORY_ID_REF}|{_OWNER_ID_REF})"
        )
        for disjunct in disjuncts:
            # Drop negated parenthesised groups so their == values are not
            # read as positive pins for this branch.
            cleaned = negated_group.sub("", disjunct)
            if _cel_string_values(cleaned, _SUBJECT_REF, allow_prefix=True):
                continue
            branch_repos = [
                repo
                for repo in _cel_string_values(cleaned, _REPOSITORY_REF)
                if "*" not in repo and "?" not in repo
            ]
            branch_owners = [
                owner
                for owner in _cel_string_values(cleaned, _OWNER_REF)
                if "*" not in owner and "?" not in owner
            ]
            if branch_repos:
                derived.extend(f"repo:{repo}:*" for repo in branch_repos)
                continue
            if branch_owners:
                derived.extend(f"repo:{owner}/*:*" for owner in branch_owners)
                continue
            branch_repo_ids = [
                value
                for value in _cel_string_values(cleaned, _REPOSITORY_ID_REF)
                if _is_exact_id_value(value)
            ]
            branch_owner_ids = [
                value
                for value in _cel_string_values(cleaned, _OWNER_ID_REF)
                if _is_exact_id_value(value)
            ]
            if branch_repo_ids and branch_owner_ids:
                derived.extend(
                    f"repo:@{owner_id}/@{repo_id}:*"
                    for owner_id in branch_owner_ids
                    for repo_id in branch_repo_ids
                )
                continue
            negated = bool(
                re.search(rf"{any_ref}\s*!=", disjunct)
                or re.search(rf"!\s*\(?\s*{any_ref}\s*==", disjunct)
            )
            if negated or (
                re.search(any_ref, disjunct)
                and not _cel_string_values(cleaned, _REPOSITORY_REF)
                and not _cel_string_values(cleaned, _OWNER_REF)
            ):
                derived.append("*")
            elif disjunct.strip().strip("()").strip() == "true":
                derived.append("*")
        for pattern in derived:
            if pattern not in role.subjects:
                role.subjects.append(pattern)
        if derived:
            role.evidence.append(
                "derived subject pattern(s) from a top-level || branch in "
                f"attributeCondition: {', '.join(derived)}"
            )
    if condition.strip() and not role.subjects:
        negated = re.search(rf"{_SUBJECT_REF}\s*!=", condition)
        mentions = re.search(rf"{_SUBJECT_REF}\b", positive_condition)
        # A repository/owner startsWith restricts the trust in a form the
        # extractor does not decode. The README limits promise manual
        # review (UNKNOWN-SUBJECT) for such CEL, not MISSING-SUB.
        narrowing_ref = (
            rf"(?:{_REPOSITORY_ID_REF}|{_OWNER_ID_REF}"
            rf"|{_REPOSITORY_REF}|{_OWNER_REF})"
        )
        starts_with_restriction = re.search(
            rf"(?:{narrowing_ref}\s*\.\s*startsWith\s*\("
            rf"|startsWith\s*\(\s*{narrowing_ref}\s*,)",
            positive_condition,
        )
        if (mentions and not negated) or starts_with_restriction:
            role.unparsed_subject_condition = True
            role.other_conditions.append(
                "attributeCondition references the subject in a form this tool "
                "does not decode (manual review)"
                if mentions
                else "attributeCondition restricts by repository or owner in a "
                "form this tool does not decode (manual review)"
            )
    reasons = _privileged_from_name(" ".join([name, display, resource]))
    role.privileged = bool(reasons)
    role.privileged_reasons = [
        f"provider name suggests a privileged bound service account: {r}" for r in reasons
    ]
    result.roles.append(role)


def _is_gcp_provider(obj: dict) -> bool:
    if any(
        key in obj
        for key in ("attributeCondition", "attributeMapping", "workloadIdentityPoolProvider")
    ):
        return True
    oidc = obj.get("oidc")
    return (
        isinstance(oidc, dict)
        and "issuerUri" in oidc
        and "workloadIdentityPools" in str(obj.get("name") or "")
    )


# --------------------------------------------------------------------------
# Azure
# --------------------------------------------------------------------------


def _azure_credential(obj: dict, source: str, result: ParseResult) -> None:
    issuer = str(obj.get("issuer") or "")
    if not _is_github_issuer(issuer):
        result.non_github_roles += 1
        return
    subject = str(obj.get("subject") or "")
    # A bare federated-credential export carries no client-id; exports that
    # merge in the app registration (az ad app show) use appId for the same value.
    client_id = str(
        obj.get("clientId") or obj.get("client_id") or obj.get("appId") or obj.get("app_id") or ""
    )
    name = str(
        obj.get("displayName")
        or obj.get("name")
        or (f"federated credential for client {client_id}" if client_id else "<unnamed credential>")
    )
    role = RoleTrust(
        cloud="azure",
        name=name,
        identifier=client_id or str(obj.get("id") or name),
        source=source,
        subjects=[subject] if subject else [],
        audiences=_as_list(obj.get("audiences")),
        evidence=[f"issuer = {issuer}"],
    )
    role.evidence.append(f"subject = {subject!r}" if subject else "subject = (missing)")
    reasons = _privileged_from_name(name)
    role.privileged = bool(reasons)
    role.privileged_reasons = reasons
    result.roles.append(role)


def _is_azure_credential(obj: dict) -> bool:
    return "issuer" in obj and ("subject" in obj or "audiences" in obj)


def _collect(obj: object, source: str, result: ParseResult, depth: int = 0) -> None:
    if depth > 8:
        return
    if isinstance(obj, list):
        for item in obj:
            _collect(item, source, result, depth + 1)
        return
    if not isinstance(obj, dict):
        return
    if _is_aws_role(obj):
        if "RoleDetailList" in obj:
            _collect(obj.get("RoleDetailList"), source, result, depth + 1)
            return
        _aws_role(obj, source, result)
        return
    if _is_azure_credential(obj):
        _azure_credential(obj, source, result)
        return
    if _is_gcp_provider(obj):
        inner = obj.get("workloadIdentityPoolProvider")
        _gcp_provider(inner if isinstance(inner, dict) else obj, source, result)
        return
    # A bare trust policy (Version + Statement) with a GitHub principal.
    if "Statement" in obj:
        _aws_role(obj, source, result)
        return
    for value in obj.values():
        _collect(value, source, result, depth + 1)


# --------------------------------------------------------------------------
# Workflow YAML (line scanner)
# --------------------------------------------------------------------------

_USES_RE = re.compile(r"^(\s*)(?:-\s*)?uses:\s*(\S+)")
_WITH_KEY_RE = re.compile(
    r"^(\s*)(role-to-assume|workload_identity_provider|client-id)\s*:\s*(.+)$"
)
_ENV_RE = re.compile(r"^\s*environment:\s*['\"]?([A-Za-z0-9_./-]+)['\"]?\s*(?:#.*)?$")
_ID_TOKEN_RE = re.compile(r"^\s*id-token:\s*write\b")

_ACTION_KINDS = (
    ("aws-actions/configure-aws-credentials", "aws", "role-to-assume"),
    ("google-github-actions/auth", "gcp", "workload_identity_provider"),
    ("azure/login", "azure", "client-id"),
)


def _strip_value(raw: str) -> str:
    value = raw.strip()
    if " #" in value and "${{" not in value:
        value = value.split(" #", 1)[0].strip()
    return value.strip("'\"")


def _indent_of(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def _permissions_in_range(lines: list[str], start: int, end: int) -> tuple[bool, bool, bool]:
    """(has a permissions block, id-token: write, write-all) within a line range."""
    has_block = False
    id_token_write = False
    write_all = False
    index = start
    while index < end:
        line = lines[index]
        if not line.strip() or line.lstrip().startswith("#"):
            index += 1
            continue
        match = re.match(r"^(\s*)permissions:\s*(.*)$", line)
        if not match:
            index += 1
            continue
        has_block = True
        base_indent = len(match.group(1))
        value = match.group(2).strip()
        if re.match(r"write-all\b", value):
            write_all = True
        if re.search(r"id-token\s*:\s*write\b", value):
            id_token_write = True
        index += 1
        while index < end:
            inner = lines[index]
            if not inner.strip() or inner.lstrip().startswith("#"):
                index += 1
                continue
            if _indent_of(inner) <= base_indent:
                break
            if _ID_TOKEN_RE.search(inner):
                id_token_write = True
            index += 1
    return has_block, id_token_write, write_all


def _flags_outside_ranges(
    lines: list[str], ranges: list[tuple[int, int]]
) -> tuple[bool, bool, bool]:
    """Permissions flags from blocks outside every job range (workflow level).

    Top-level keys may appear after `jobs:` in YAML, so workflow-level
    permissions are collected from every segment that is not inside a job.
    """
    has_block = id_token_write = write_all = False
    segments: list[tuple[int, int]] = []
    cursor = 0
    for start, end in sorted(ranges):
        if cursor < start:
            segments.append((cursor, start))
        cursor = max(cursor, end)
    if cursor < len(lines):
        segments.append((cursor, len(lines)))
    for start, end in segments:
        has, idw, wall = _permissions_in_range(lines, start, end)
        has_block = has_block or has
        id_token_write = id_token_write or idw
        write_all = write_all or wall
    return has_block, id_token_write, write_all


def _job_ranges(lines: list[str]) -> tuple[list[tuple[int, int]] | None, tuple[bool, bool, bool]]:
    """Line ranges of each job under `jobs:`, plus workflow-level permissions."""
    jobs_idx = None
    jobs_indent = 0
    for idx, line in enumerate(lines):
        if line.lstrip().startswith("#"):
            continue
        match = re.match(r"^(\s*)jobs:\s*(?:#.*)?$", line)
        if match:
            jobs_idx, jobs_indent = idx, len(match.group(1))
            break
    if jobs_idx is None:
        return None, (False, False, False)
    workflow_flags = _permissions_in_range(lines, 0, jobs_idx)
    job_indent = None
    for idx in range(jobs_idx + 1, len(lines)):
        line = lines[idx]
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if _indent_of(line) <= jobs_indent:
            return None, workflow_flags
        if re.match(r"^\s*-?\s*[\w.-]+\s*:", line):
            job_indent = _indent_of(line)
            break
    if job_indent is None:
        return None, workflow_flags
    ranges: list[tuple[int, int]] = []
    start: int | None = None
    end = len(lines)
    for idx in range(jobs_idx + 1, len(lines)):
        line = lines[idx]
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if _indent_of(line) <= jobs_indent:
            end = idx
            break
        if _indent_of(line) == job_indent and re.match(r"^\s*[\w.-]+\s*:", line):
            if start is not None:
                ranges.append((start, idx))
            start = idx
    if start is None:
        return None, workflow_flags
    ranges.append((start, end))
    return ranges, _flags_outside_ranges(lines, ranges)


def parse_workflow_text(text: str, path: str) -> list[WorkflowUse]:
    lines = text.splitlines()
    lines = [line.expandtabs(8) for line in lines]
    ranges, workflow_flags = _job_ranges(lines)
    job_flags = [_permissions_in_range(lines, s, e) for s, e in ranges] if ranges else []
    fallback = _permissions_in_range(lines, 0, len(lines))

    def effective(line_idx: int) -> tuple[bool, bool]:
        if ranges:
            for (start, end), (has_block, idw, wall) in zip(ranges, job_flags, strict=True):
                if start <= line_idx < end:
                    return (idw, wall) if has_block else (workflow_flags[1], workflow_flags[2])
            return workflow_flags[1], workflow_flags[2]
        return fallback[1], fallback[2]
    env_entries: list[tuple[int, str]] = []
    for idx, line in enumerate(lines):
        stripped = line.lstrip()
        if stripped.startswith("#"):
            continue
        env_match = _ENV_RE.match(line)
        if env_match:
            env_entries.append((idx, env_match.group(1)))

    def envs_for(line_idx: int) -> list[str]:
        # An environment belongs to the job that declares it, not the whole file.
        if ranges:
            for start, end in ranges:
                if start <= line_idx < end:
                    return [v for i, v in env_entries if start <= i < end]
            return []
        return [v for _, v in env_entries]
    uses: list[WorkflowUse] = []
    active: dict | None = None
    with_indent: int | None = None
    for lineno, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(line) - len(line.lstrip(" "))
        uses_match = _USES_RE.match(line)
        if uses_match:
            if active is not None:
                uses.append(
                    _finish_use(
                        active,
                        effective(int(active["line_no"]) - 1),
                        envs_for(int(active["line_no"]) - 1),
                    )
                )
            ref = uses_match.group(2).strip("'\"")
            base = ref.split("@", 1)[0]
            kind = next(
                (
                    k
                    for prefix, k, _ in _ACTION_KINDS
                    if base == prefix or base.startswith(prefix + "/")
                ),
                None,
            )
            active = None
            with_indent = None
            if kind:
                active = {
                    "path": path,
                    "kind": kind,
                    "action": ref,
                    "role_ref": "",
                    "line_no": lineno,
                    "base_indent": indent,
                }
            continue
        if active is None:
            continue
        if with_indent is not None:
            if indent <= with_indent:
                uses.append(
                    _finish_use(
                        active,
                        effective(int(active["line_no"]) - 1),
                        envs_for(int(active["line_no"]) - 1),
                    )
                )
                active = None
                with_indent = None
                continue
            key_match = _WITH_KEY_RE.match(line)
            if key_match:
                active["role_ref"] = _strip_value(key_match.group(3))
            continue
        if stripped == "with:" and indent >= active["base_indent"]:
            with_indent = indent
            continue
        if indent < active["base_indent"]:
            uses.append(
                _finish_use(
                    active,
                    effective(int(active["line_no"]) - 1),
                    envs_for(int(active["line_no"]) - 1),
                )
            )
            active = None
    if active is not None:
        uses.append(
            _finish_use(
                active,
                effective(int(active["line_no"]) - 1),
                envs_for(int(active["line_no"]) - 1),
            )
        )
    return uses


def _finish_use(
    active: dict, flags: tuple[bool, bool], envs: list[str]
) -> WorkflowUse:
    id_token_write, write_all = flags
    return WorkflowUse(
        path=str(active["path"]),
        kind=str(active["kind"]),
        action=str(active["action"]),
        role_ref=str(active["role_ref"]),
        line_no=int(active["line_no"]),
        id_token_write=id_token_write,
        write_all=write_all,
        environments=list(envs),
    )


# --------------------------------------------------------------------------
# File / folder entry points
# --------------------------------------------------------------------------


def _parse_json_file(path: Path, result: ParseResult) -> str:
    try:
        raw = path.read_bytes()
        # PowerShell 5.1 writes UTF-16LE; utf-8-sig also drops a UTF-8 BOM.
        encoding = (
            "utf-16" if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig"
        )
        data = safe_json.loads(raw.decode(encoding, errors="replace"))
    except (json.JSONDecodeError, ValueError, OSError, RecursionError) as exc:
        result.malformed.append(f"{path}: not valid JSON ({exc})")
        return "JSON (unparseable)"
    before = len(result.roles)
    _collect(data, str(path), result)
    found = len(result.roles) - before
    if found:
        clouds = sorted({r.cloud for r in result.roles[before:]})
        label = ", ".join(clouds).upper()
        return f"{label} trust JSON ({found} GitHub OIDC role{'s' if found != 1 else ''})"
    return "JSON (no GitHub OIDC trust found)"


def _parse_workflow_file(path: Path, result: ParseResult) -> str:
    result.workflow_files += 1
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        result.malformed.append(f"{path}: cannot read workflow ({exc})")
        return "workflow (unreadable)"
    if "\x00" in text:
        result.malformed.append(f"{path}: contains NUL bytes (binary data, not workflow YAML)")
        return "workflow (unparseable)"
    found = parse_workflow_text(text, str(path))
    result.workflows.extend(found)
    return f"GitHub workflow ({len(found)} OIDC login use{'s' if len(found) != 1 else ''})"


def parse_path(path: Path) -> ParseResult:
    """Parse one file or folder. Never raises for bad content."""
    result = ParseResult()
    if path.is_dir():
        files = sorted(
            p
            for p in path.rglob("*")
            if p.is_file() and p.suffix.lower() in {".json", ".yml", ".yaml"}
        )
        if not files:
            result.inputs.append(
                InputInfo(str(path), "directory (no .json/.yml/.yaml files found)")
            )
            return result
        for file in files:
            if file.suffix.lower() == ".json":
                detected = _parse_json_file(file, result)
            else:
                detected = _parse_workflow_file(file, result)
            result.inputs.append(InputInfo(str(file), detected))
        return result
    suffix = path.suffix.lower()
    if suffix == ".json":
        detected = _parse_json_file(path, result)
    elif suffix in {".yml", ".yaml"}:
        detected = _parse_workflow_file(path, result)
    else:
        # Sniff the first non-space character (read only a prefix, not the whole file).
        try:
            with path.open("rb") as handle:
                prefix = handle.read(1024)
            if prefix[:2] in (b"\xff\xfe", b"\xfe\xff"):
                head = "{"
            else:
                head = prefix.decode("utf-8-sig", errors="replace").lstrip()[:1]
        except OSError as exc:
            result.malformed.append(f"{path}: cannot read ({exc})")
            head = ""
        if head in {"{", "["}:
            detected = _parse_json_file(path, result)
        else:
            detected = "unrecognized"
    result.inputs.append(InputInfo(str(path), detected))
    return result
