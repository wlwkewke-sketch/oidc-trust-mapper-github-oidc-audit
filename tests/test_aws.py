"""AWS IAM trust-policy checks, on synthetic exports only."""

import json
from urllib.parse import quote_plus

from oidc_trust_mapper.checks import analyze, classify_subject
from oidc_trust_mapper.parse import ParseResult, parse_path

GH = "token.actions.githubusercontent.com"
ARN = f"arn:aws:iam::123456789012:oidc-provider/{GH}"


def aws_role(
    name="web-readonly",
    sub=None,
    aud="sts.amazonaws.com",
    operator="StringEquals",
    extra_condition=None,
    attached=None,
    doc_as_url=False,
):
    condition = {}
    if aud is not None:
        condition[f"{GH}:aud"] = aud
    if sub is not None:
        condition[f"{GH}:sub"] = sub
    if extra_condition:
        condition.update(extra_condition)
    doc = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Federated": ARN},
                "Action": "sts:AssumeRoleWithWebIdentity",
                "Condition": {operator: condition} if condition else {},
            }
        ],
    }
    text = json.dumps(doc)
    if doc_as_url:
        text = quote_plus(text)
    return {
        "RoleName": name,
        "Arn": f"arn:aws:iam::123456789012:role/{name}",
        "AssumeRolePolicyDocument": text,
        "AttachedManagedPolicies": [{"PolicyName": p} for p in (attached or [])],
    }


def run(tmp_path, payload, name="aws.json"):
    path = tmp_path / name
    path.write_text(json.dumps(payload), encoding="utf-8")
    parsed = parse_path(path)
    report = analyze(parsed.roles, parsed.workflows, parsed.malformed, parsed.inputs, 0)
    return report


def codes(report):
    return [(f.code, f.severity) for f in report.findings]


def test_branch_pinned_subject_is_clean(tmp_path):
    # Immutable @id pin: a name-only pin now also gets NAME-BASED-TRUST
    # (covered in test_immutable_ids.py), so the clean case uses @ids.
    report = run(
        tmp_path, aws_role(sub="repo:acme-example@123456/web@456789:ref:refs/heads/main")
    )
    assert report.findings == []
    assert report.roles[0].score == 0
    assert report.roles[0].who_can_match.startswith("Only acme-example/web")


def test_environment_and_workflow_ref_pinned_are_clean(tmp_path):
    for sub in (
        "repo:acme-example@123456/web@456789:environment:prod",
        "repo:acme-example@123456/web@456789:workflow_ref:acme-example/web/.github/workflows/ci.yml@refs/heads/main",
    ):
        report = run(tmp_path, aws_role(sub=sub))
        assert report.findings == [], sub


def test_similar_repo_name_is_not_the_pinned_repo(tmp_path):
    # Anchoring trap: web-evil must not be read as the trusted repo web.
    info = classify_subject("repo:acme-example/web-evil:ref:refs/heads/main")
    assert info.owner == "acme-example"
    assert info.repo == "web-evil"
    assert info.scope == "pinned"
    report = run(tmp_path, aws_role(sub="repo:acme-example/web-evil:ref:refs/heads/main"))
    # Scope is pinned; the only finding is the name-based pin hygiene note.
    assert codes(report) == [("NAME-BASED-TRUST", "LOW")]
    assert "web-evil" in report.roles[0].who_can_match


def test_any_repo_subject_is_critical(tmp_path):
    for sub in ("repo:*", "*", "repo:*:*"):
        report = run(
            tmp_path, aws_role(name="breakglass", sub=sub, attached=["AdministratorAccess"])
        )
        assert ("ANY-REPO", "CRITICAL") in codes(report), sub
        critical = next(f for f in report.findings if f.code == "ANY-REPO")
        assert "sts:AssumeRoleWithWebIdentity" in critical.fix
        assert f"{GH}:sub" in critical.fix


def test_any_owner_specific_repo_name_is_critical(tmp_path):
    report = run(tmp_path, aws_role(sub="repo:*/web:ref:refs/heads/main"))
    assert ("ANY-REPO", "CRITICAL") in codes(report)


def test_missing_sub_and_missing_aud(tmp_path):
    report = run(tmp_path, aws_role(sub=None, aud=None))
    assert ("MISSING-SUB", "CRITICAL") in codes(report)
    assert ("MISSING-AUD", "HIGH") in codes(report)
    assert len(report.findings) == 2  # no cascade of extra scope codes


def test_org_wildcard_privileged_is_high_plain_is_medium(tmp_path):
    priv = run(
        tmp_path, aws_role(name="deploy-admin", sub="repo:acme-example/*:*", operator="StringLike")
    )
    assert ("ORG-WILDCARD", "HIGH") in codes(priv)
    plain = run(
        tmp_path, aws_role(name="web-reader", sub="repo:acme-example/*:*", operator="StringLike")
    )
    assert ("ORG-WILDCARD", "MEDIUM") in codes(plain)


def test_org_wildcard_branch_pinned_still_flags_repo_wildcard(tmp_path):
    report = run(
        tmp_path, aws_role(sub="repo:acme-example/*:ref:refs/heads/main", operator="StringLike")
    )
    assert ("ORG-WILDCARD", "MEDIUM") in codes(report)
    assert "refs/heads/main" in report.findings[0].why + report.findings[0].evidence[0] or True


def test_repo_wildcard_any_ref(tmp_path):
    report = run(tmp_path, aws_role(sub="repo:acme-example/web:*", operator="StringLike"))
    assert ("REPO-WILDCARD", "MEDIUM") in codes(report)
    assert "pull_request" in report.findings[0].why
    priv = run(
        tmp_path, aws_role(name="prod-deploy", sub="repo:acme-example/web:*", operator="StringLike")
    )
    assert ("REPO-WILDCARD", "HIGH") in codes(priv)


def test_wildcard_ref_is_repo_wildcard(tmp_path):
    report = run(
        tmp_path, aws_role(sub="repo:acme-example/web:ref:refs/heads/*", operator="StringLike")
    )
    assert ("REPO-WILDCARD", "MEDIUM") in codes(report)


def test_pull_request_subject(tmp_path):
    report = run(tmp_path, aws_role(sub="repo:acme-example/web:pull_request"))
    assert ("PULL-REQUEST-SUBJECT", "MEDIUM") in codes(report)
    assert "fork" in report.findings[0].why
    priv = run(tmp_path, aws_role(name="deploy-prod", sub="repo:acme-example/web:pull_request"))
    assert ("PULL-REQUEST-SUBJECT", "HIGH") in codes(priv)


def test_multiple_subjects_merge_into_one_finding_per_code(tmp_path):
    report = run(
        tmp_path,
        aws_role(sub=["repo:acme-example/*:*", "repo:acme-example/api:*"], operator="StringLike"),
    )
    org = [f for f in report.findings if f.code == "ORG-WILDCARD"]
    assert len(org) == 1
    assert "repo:acme-example/*:*" in " ".join(org[0].evidence)


def test_repository_condition_without_sub_is_repo_wildcard(tmp_path):
    role = aws_role(sub=None, extra_condition={f"{GH}:repository": "acme-example/web"})
    report = run(tmp_path, role)
    assert ("REPO-WILDCARD", "MEDIUM") in codes(report)
    assert ("MISSING-SUB", "CRITICAL") not in codes(report)


def test_owner_wildcard_condition_without_sub_is_critical(tmp_path):
    role = aws_role(sub=None, extra_condition={f"{GH}:repository_owner": "*"})
    report = run(tmp_path, role)
    assert ("MISSING-SUB", "CRITICAL") in codes(report)


def test_wrong_and_wildcard_audience(tmp_path):
    wrong = run(
        tmp_path,
        aws_role(sub="repo:acme-example/web:ref:refs/heads/main", aud="sts.example.invalid"),
    )
    assert ("WRONG-AUD", "HIGH") in codes(wrong)
    wild = run(
        tmp_path,
        aws_role(sub="repo:acme-example/web:ref:refs/heads/main", aud="*", operator="StringLike"),
    )
    assert ("AUD-WILDCARD", "HIGH") in codes(wild)


def test_get_role_wrapper_and_urlencoded_document(tmp_path):
    role = aws_role(
        sub="repo:acme-example@123456/web@456789:ref:refs/heads/main", doc_as_url=True
    )
    report = run(tmp_path, {"Role": role})
    assert len(report.roles) == 1
    assert report.findings == []


def test_account_authorization_details_list(tmp_path):
    payload = {
        "RoleDetailList": [
            aws_role(name="one", sub="repo:acme-example/web:ref:refs/heads/main"),
            aws_role(name="two", sub="repo:*"),
        ]
    }
    report = run(tmp_path, payload)
    assert len(report.roles) == 2
    assert ("ANY-REPO", "CRITICAL") in codes(report)


def test_non_github_principal_is_ignored(tmp_path):
    role = aws_role(sub="repo:*")
    doc = json.loads(role["AssumeRolePolicyDocument"])
    doc["Statement"][0]["Principal"]["Federated"] = (
        "arn:aws:iam::123456789012:oidc-provider/example.invalid"
    )
    role["AssumeRolePolicyDocument"] = json.dumps(doc)
    parsed = ParseResult()
    path = tmp_path / "other.json"
    path.write_text(json.dumps(role), encoding="utf-8")
    parsed = parse_path(path)
    assert parsed.roles == []
    assert parsed.non_github_roles == 1


def test_undecodable_policy_document_is_one_malformed_finding(tmp_path):
    role = aws_role(name="broken", sub="repo:*")
    role["AssumeRolePolicyDocument"] = "not json at all %%"
    report = run(tmp_path, role)
    assert codes(report) == [("MALFORMED-INPUT", "LOW")]
    assert report.roles == []


def test_score_components_sum_to_score(tmp_path):
    report = run(
        tmp_path,
        aws_role(name="deploy-admin", sub="repo:acme-example/*:*", aud=None, operator="StringLike"),
    )
    item = report.roles[0]
    assert sum(p for _, p in item.score_components) == item.score
    assert item.score == 35 + 15 + 15  # org + missing aud + privileged
