"""GCP workload identity and Azure federated credential checks."""

import json

from oidc_trust_mapper.checks import analyze
from oidc_trust_mapper.parse import parse_path


def run(tmp_path, payload, name="in.json"):
    path = tmp_path / name
    path.write_text(json.dumps(payload), encoding="utf-8")
    parsed = parse_path(path)
    return analyze(parsed.roles, parsed.workflows, parsed.malformed, parsed.inputs, 0)


def codes(report):
    return [(f.code, f.severity) for f in report.findings]


def gcp(condition="", audiences=("aud.example.invalid",), name="github-ci"):
    mapping = {
        "google.subject": "assertion.sub",
        "attribute.repository": "assertion.repository",
        "attribute.repository_owner": "assertion.repository_owner",
    }
    return {
        "name": (
            f"projects/123456789012/locations/global/workloadIdentityPools/pool/providers/{name}"
        ),
        "displayName": name,
        "attributeCondition": condition,
        "attributeMapping": mapping,
        "oidc": {
            "issuerUri": "https://token.actions.githubusercontent.com",
            "allowedAudiences": list(audiences),
        },
    }


def test_gcp_no_condition_is_critical(tmp_path):
    report = run(tmp_path, gcp(condition=""))
    assert ("MISSING-SUB", "CRITICAL") in codes(report)
    assert report.roles[0].who_can_match.startswith("Anyone")


def test_gcp_owner_only_condition_is_org_wildcard(tmp_path):
    report = run(tmp_path, gcp(condition="assertion.repository_owner == 'acme-example'"))
    assert ("ORG-WILDCARD", "MEDIUM") in codes(report)
    assert ("MISSING-SUB", "CRITICAL") not in codes(report)


def test_gcp_privileged_provider_name_raises_org_wildcard(tmp_path):
    report = run(
        tmp_path,
        gcp(condition="assertion.repository_owner == 'acme-example'", name="deploy-gcp"),
    )
    assert ("ORG-WILDCARD", "HIGH") in codes(report)


def test_gcp_repository_only_is_repo_wildcard(tmp_path):
    report = run(tmp_path, gcp(condition="assertion.repository == 'acme-example/web'"))
    assert ("REPO-WILDCARD", "MEDIUM") in codes(report)


def test_gcp_pinned_sub_condition_is_clean(tmp_path):
    condition = (
        "assertion.repository_owner == 'acme-example' && "
        "assertion.repository_owner_id == '123456' && "
        "assertion.repository_id == '456789' && "
        "assertion.sub == 'repo:acme-example/web:environment:prod'"
    )
    report = run(tmp_path, gcp(condition=condition))
    assert report.findings == []
    assert "environment:prod" in report.roles[0].who_can_match


def test_gcp_startswith_pinned_ref_is_clean(tmp_path):
    condition = "startsWith(assertion.sub, 'repo:acme-example/web:ref:refs/heads/main')"
    report = run(tmp_path, gcp(condition=condition))
    # startsWith adds a trailing * in our model; the ref value itself has no
    # wildcard segment, so this must not be reported as a repo wildcard.
    assert ("REPO-WILDCARD", "MEDIUM") not in codes(report)


def test_gcp_missing_audiences_is_medium(tmp_path):
    report = run(
        tmp_path,
        gcp(condition="assertion.sub == 'repo:acme-example/web:environment:prod'", audiences=()),
    )
    assert ("MISSING-AUD", "MEDIUM") in codes(report)


def test_gcp_wildcard_audience_is_high(tmp_path):
    report = run(
        tmp_path,
        gcp(
            condition="assertion.sub == 'repo:acme-example/web:environment:prod'", audiences=("*",)
        ),
    )
    assert ("AUD-WILDCARD", "HIGH") in codes(report)


def azure(
    subject="repo:acme-example/web:environment:prod",
    audiences=None,
    name="web-ci",
    client="22222222-3333-4444-8555-666666666666",
):
    return {
        "id": "00000000-0000-4000-8000-0000000000bb",
        "name": name,
        "clientId": client,
        "issuer": "https://token.actions.githubusercontent.com",
        "subject": subject,
        "audiences": ["api://AzureADTokenExchange"] if audiences is None else audiences,
    }


def test_azure_pinned_environment_is_clean(tmp_path):
    report = run(tmp_path, azure(subject="repo:acme-example@123456/web@456789:environment:prod"))
    assert report.findings == []
    assert report.roles[0].score == 0


def test_azure_wildcard_subject_is_critical(tmp_path):
    report = run(tmp_path, azure(subject="*"))
    assert ("ANY-REPO", "CRITICAL") in codes(report)


def test_azure_missing_subject_is_critical(tmp_path):
    payload = azure()
    del payload["subject"]
    report = run(tmp_path, payload)
    assert ("MISSING-SUB", "CRITICAL") in codes(report)


def test_azure_pull_request_subject(tmp_path):
    report = run(tmp_path, azure(subject="repo:acme-example/web:pull_request", name="prod-deploy"))
    assert ("PULL-REQUEST-SUBJECT", "HIGH") in codes(report)


def test_azure_wrong_and_missing_audience(tmp_path):
    wrong = run(tmp_path, azure(audiences=["api://something-else.invalid"]))
    assert ("WRONG-AUD", "HIGH") in codes(wrong)
    missing = run(tmp_path, azure(audiences=[]))
    assert ("MISSING-AUD", "HIGH") in codes(missing)


def test_azure_credential_list_and_non_github_issuer(tmp_path):
    payload = [
        azure(subject="repo:acme-example@123456/web@456789:environment:prod"),
        {**azure(name="other"), "issuer": "https://example.invalid"},
    ]
    report = run(tmp_path, payload)
    assert len(report.roles) == 1
    assert report.findings == []


def test_gcp_negated_parenthesised_sub_is_not_pinned(tmp_path):
    condition = "!(assertion.sub == 'repo:acme-example/web:environment:prod')"
    report = run(tmp_path, gcp(condition=condition))
    assert ("MISSING-SUB", "CRITICAL") in codes(report)
    assert report.roles[0].scope_kind == "any"


def test_gcp_pinned_sub_with_negated_other_sub_stays_pinned(tmp_path):
    condition = (
        "assertion.sub == 'repo:acme-example/web:environment:prod' && "
        "!(assertion.sub == 'repo:evil/bad:ref:refs/heads/main')"
    )
    report = run(tmp_path, gcp(condition=condition))
    assert report.roles[0].scope_kind == "pinned"
    assert codes(report) == [("NAME-BASED-TRUST", "LOW")]


def test_gcp_repo_owner_startswith_is_unknown_not_missing(tmp_path):
    for condition in (
        "assertion.repository_owner.startsWith('acme-example')",
        "assertion.repository.startsWith('acme-example/web')",
        "startsWith(assertion.repository, 'acme-example/web')",
        "startsWith(assertion.repository_owner_id, '12345')",
    ):
        report = run(tmp_path, gcp(condition=condition))
        assert ("UNKNOWN-SUBJECT", "LOW") in codes(report), condition
        assert ("MISSING-SUB", "CRITICAL") not in codes(report), condition
        assert report.roles[0].scope_kind == "unknown", condition


def test_gcp_negated_repo_startswith_is_not_unknown(tmp_path):
    # The negated group contains a call, so a removal pattern that cannot
    # cross parentheses leaves it behind and the repository startsWith is
    # then read as a positive restriction (UNKNOWN-SUBJECT LOW).
    condition = "!(assertion.repository.startsWith('acme-example/web'))"
    report = run(tmp_path, gcp(condition=condition))
    assert ("MISSING-SUB", "CRITICAL") in codes(report)
    assert ("UNKNOWN-SUBJECT", "LOW") not in codes(report)
    assert report.roles[0].scope_kind == "any"


def test_gcp_nested_negated_sub_is_not_pinned(tmp_path):
    condition = "!((assertion.sub == 'repo:acme-example/web:environment:prod'))"
    report = run(tmp_path, gcp(condition=condition))
    assert ("MISSING-SUB", "CRITICAL") in codes(report)
    assert report.roles[0].scope_kind == "any"


def test_gcp_negated_startswith_branch_stays_widest(tmp_path):
    condition = (
        "assertion.sub == 'repo:acme-example/web:environment:prod' || "
        "!(assertion.sub.startsWith('repo:'))"
    )
    report = run(tmp_path, gcp(condition=condition))
    assert ("ANY-REPO", "CRITICAL") in codes(report)
    assert report.roles[0].scope_kind == "any"


def test_gcp_repo_owner_startswith_wording_names_repository(tmp_path):
    condition = "assertion.repository_owner.startsWith('acme-example')"
    report = run(tmp_path, gcp(condition=condition))
    unknown = [f for f in report.findings if f.code == "UNKNOWN-SUBJECT"]
    assert len(unknown) == 1
    assert "repository or owner" in unknown[0].what
    assert "repository or owner condition" in report.roles[0].who_can_match


def test_json_bom_encodings_are_parsed(tmp_path):
    payload = azure(subject="repo:acme-example@123456/web@456789:environment:prod")
    text = json.dumps(payload)
    variants = [
        ("in.json", b"\xef\xbb\xbf" + text.encode("utf-8")),
        ("utf16le.json", b"\xff\xfe" + text.encode("utf-16le")),
        ("utf16be.json", b"\xfe\xff" + text.encode("utf-16be")),
        ("no-suffix", b"\xff\xfe" + text.encode("utf-16le")),
        ("no-suffix-utf8", b"\xef\xbb\xbf" + text.encode("utf-8")),
    ]
    for name, data in variants:
        path = tmp_path / name
        path.write_bytes(data)
        parsed = parse_path(path)
        report = analyze(parsed.roles, parsed.workflows, parsed.malformed, parsed.inputs, 0)
        assert len(report.roles) == 1, name
        assert report.findings == [], name
