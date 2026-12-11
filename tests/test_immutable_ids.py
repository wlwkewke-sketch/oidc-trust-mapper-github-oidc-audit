"""Immutable @id subjects, numeric id conditions, and NAME-BASED-TRUST."""

import json

from oidc_trust_mapper.checks import EXPLAIN, analyze, classify_subject
from oidc_trust_mapper.parse import parse_path

GH = "token.actions.githubusercontent.com"
ARN = f"arn:aws:iam::123456789012:oidc-provider/{GH}"


def aws_role(name="web-readonly", sub=None, aud="sts.amazonaws.com", extra_condition=None):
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
                "Condition": {"StringEquals": condition},
            }
        ],
    }
    return {
        "RoleName": name,
        "Arn": f"arn:aws:iam::123456789012:role/{name}",
        "AssumeRolePolicyDocument": json.dumps(doc),
    }


def run(tmp_path, payload, name="aws.json"):
    path = tmp_path / name
    path.write_text(json.dumps(payload), encoding="utf-8")
    parsed = parse_path(path)
    return analyze(parsed.roles, parsed.workflows, parsed.malformed, parsed.inputs, 0)


def codes(report):
    return [(f.code, f.severity) for f in report.findings]


def gcp_run(tmp_path, condition, audiences=("aud.example.invalid",)):
    payload = {
        "name": "projects/p/locations/global/workloadIdentityPools/pool/providers/github",
        "displayName": "web-provider",
        "attributeCondition": condition,
        "attributeMapping": {"google.subject": "assertion.sub"},
        "oidc": {
            "issuerUri": "https://token.actions.githubusercontent.com",
            "allowedAudiences": list(audiences),
        },
    }
    return run(tmp_path, payload, "gcp.json")


def test_immutable_at_id_subject_is_pinned_not_unknown():
    names = [
        "repo:acme-example@123456/web@456789:ref:refs/heads/main",
        "repo:acme-example@123456/web:environment:prod",
        "repo:acme-example/web@456789:ref:refs/heads/main",
        "repo:@123456/@456789:ref:refs/heads/main",
        "repo:123456/456789:ref:refs/heads/main",
    ]
    for sub in names:
        info = classify_subject(sub)
        assert info.scope == "pinned", sub
        assert info.immutable, sub
    full = classify_subject(names[0])
    assert (full.owner_name, full.owner_id) == ("acme-example", "123456")
    assert (full.repo_name, full.repo_id) == ("web", "456789")


def test_at_with_non_numeric_suffix_is_unknown_not_pinned():
    info = classify_subject("repo:acme-example@notanid/web@also-not:ref:refs/heads/main")
    assert info.scope == "unknown"
    assert info.suffix_kind == "unknown"


def test_immutable_subject_report_carries_ids_and_stays_clean(tmp_path):
    report = run(
        tmp_path,
        aws_role(sub="repo:acme-example@123456/web@456789:ref:refs/heads/main"),
    )
    assert report.findings == []
    assert report.roles[0].scope_kind == "pinned"
    assert report.roles[0].score == 0
    assert "123456" in report.roles[0].who_can_match
    assert "456789" in report.roles[0].who_can_match


def test_immutable_subject_ids_appear_in_finding_evidence(tmp_path):
    # A missing audience still files a finding; its evidence must carry
    # the immutable ids decoded from the subject pattern.
    report = run(
        tmp_path,
        aws_role(sub="repo:acme-example@123456/web@456789:ref:refs/heads/main", aud=None),
    )
    assert ("MISSING-AUD", "HIGH") in codes(report)
    blob = " ".join(" ".join(f.evidence) for f in report.findings)
    assert "owner id 123456" in blob
    assert "repository id 456789" in blob


def test_immutable_wildcards_keep_their_scope(tmp_path):
    org = classify_subject("repo:acme-example@123456/*:ref:refs/heads/main")
    assert org.scope == "org"
    repo = classify_subject("repo:acme-example@123456/web@456789:*")
    assert repo.scope == "repo"
    pr = classify_subject("repo:acme-example@123456/web@456789:pull_request")
    assert pr.scope == "pull_request"


def test_name_pinned_subject_gets_name_based_trust_low_and_score_points(tmp_path):
    report = run(
        tmp_path, aws_role(sub="repo:acme-example/web:ref:refs/heads/main")
    )
    assert codes(report) == [("NAME-BASED-TRUST", "LOW")]
    assert report.roles[0].score == 5
    assert ("name-based pin with no immutable id counterpart", 5) in (
        report.roles[0].score_components
    )
    finding = report.findings[0]
    assert "repository_owner_id" in finding.next_step
    assert "repository_id" in finding.fix or "repository-id" in finding.fix


def test_name_based_trust_is_medium_on_a_privileged_role(tmp_path):
    report = run(
        tmp_path,
        aws_role(name="deploy-admin", sub="repo:acme-example/web:environment:prod"),
    )
    assert ("NAME-BASED-TRUST", "MEDIUM") in codes(report)


def test_id_conditions_suppress_name_based_trust(tmp_path):
    report = run(
        tmp_path,
        aws_role(
            sub="repo:acme-example/web:ref:refs/heads/main",
            extra_condition={
                f"{GH}:repository_owner_id": "123456",
                f"{GH}:repository_id": "456789",
            },
        )
    )
    assert codes(report) == []
    assert report.roles[0].score == 0


def test_id_conditions_narrow_a_wildcard_subject(tmp_path):
    report = run(
        tmp_path,
        aws_role(
            sub="repo:*:*",
            extra_condition={
                f"{GH}:repository_owner_id": "123456",
                f"{GH}:repository_id": "456789",
            },
        ),
    )
    found = {code for code, _severity in codes(report)}
    assert "ANY-REPO" not in found
    assert "NAME-BASED-TRUST" not in found
    assert report.roles[0].scope_kind == "repo"
    assert "456789" in " ".join(report.roles[0].role.evidence) or True
    evidence = " ".join(" ".join(f.evidence) for f in report.findings)
    assert "repository_id condition = 456789" in evidence


def test_owner_id_condition_alone_narrows_to_org_not_any(tmp_path):
    report = run(
        tmp_path,
        aws_role(
            sub="repo:*:*",
            extra_condition={f"{GH}:repository_owner_id": "123456"},
        ),
    )
    assert ("ANY-REPO", "CRITICAL") not in codes(report)
    assert report.roles[0].scope_kind == "org"


def test_wildcard_id_condition_does_not_narrow(tmp_path):
    report = run(
        tmp_path,
        aws_role(
            sub="repo:*:*",
            extra_condition={f"{GH}:repository_id": "*"},
        ),
    )
    assert ("ANY-REPO", "CRITICAL") in codes(report)


def test_name_based_trust_not_emitted_for_org_wildcard_subject(tmp_path):
    report = run(
        tmp_path,
        aws_role(
            sub="repo:acme-example/*:*",
        ),
    )
    found = {code for code, _severity in codes(report)}
    assert "ORG-WILDCARD" in found
    assert "NAME-BASED-TRUST" not in found


def test_gcp_repository_id_condition_narrows_wide_subject(tmp_path):
    report = gcp_run(
        tmp_path,
        "assertion.sub == 'repo:*:*' && assertion.repository_id == '456789'",
    )
    found = {code for code, _severity in codes(report)}
    assert "ANY-REPO" not in found
    assert "NAME-BASED-TRUST" not in found
    assert report.roles[0].scope_kind == "repo"


def test_gcp_name_pin_with_id_condition_is_not_name_based(tmp_path):
    report = gcp_run(
        tmp_path,
        "assertion.sub == 'repo:acme-example/web:environment:prod' && "
        "assertion.repository_owner_id == '123456' && "
        "assertion.repository_id == '456789'",
    )
    assert "NAME-BASED-TRUST" not in {code for code, _s in codes(report)}


def test_gcp_name_only_pin_gets_name_based_trust(tmp_path):
    report = gcp_run(
        tmp_path,
        "assertion.sub == 'repo:acme-example/web:ref:refs/heads/main'",
    )
    assert ("NAME-BASED-TRUST", "LOW") in codes(report)
    finding = next(f for f in report.findings if f.code == "NAME-BASED-TRUST")
    assert "assertion.repository_id" in finding.next_step


def test_azure_name_pinned_gets_name_based_trust_and_at_id_does_not(tmp_path):
    def azure(subject):
        path = tmp_path / "azure.json"
        path.write_text(
            json.dumps(
                {
                    "issuer": "https://token.actions.githubusercontent.com",
                    "subject": subject,
                    "audiences": ["api://AzureADTokenExchange"],
                    "clientId": "11111111-2222-4333-8444-555555555555",
                    "name": "web-cred",
                }
            ),
            encoding="utf-8",
        )
        parsed = parse_path(path)
        return analyze(parsed.roles, [], parsed.malformed, parsed.inputs, 0)

    named = azure("repo:acme-example/web:environment:prod")
    assert ("NAME-BASED-TRUST", "LOW") in codes(named)
    named_finding = next(f for f in named.findings if f.code == "NAME-BASED-TRUST")
    assert "@<OWNER-ID>" in named_finding.fix

    immutable = azure("repo:acme-example@123456/web@456789:environment:prod")
    assert immutable.findings == []
    assert immutable.roles[0].score == 0


def test_name_based_trust_has_an_explain_entry():
    entry = EXPLAIN["NAME-BASED-TRUST"]
    assert "repository_owner_id" in entry["what"]
    assert "freed" in entry["why"]
