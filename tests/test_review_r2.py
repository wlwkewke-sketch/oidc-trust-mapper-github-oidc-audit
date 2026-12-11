"""Reviewer #2 regressions: AND narrowing, OR branches, anchoring, scanner scope."""

import json

from test_aws import ARN, GH, aws_role, run
from test_clouds import azure, gcp
from test_clouds import run as run_cloud

from oidc_trust_mapper.checks import analyze, classify_subject, role_matches_workflow
from oidc_trust_mapper.cli import main
from oidc_trust_mapper.model import WorkflowUse
from oidc_trust_mapper.parse import parse_path, parse_workflow_text


def codes(report):
    return [(f.code, f.severity) for f in report.findings]


def aws_doc_role(statements, name="web-reader"):
    doc = {"Version": "2012-10-17", "Statement": statements}
    return {
        "RoleName": name,
        "Arn": f"arn:aws:iam::123456789012:role/{name}",
        "AssumeRolePolicyDocument": json.dumps(doc),
        "AttachedManagedPolicies": [],
    }


def stmt(condition, action="sts:AssumeRoleWithWebIdentity"):
    return {
        "Effect": "Allow",
        "Principal": {"Federated": ARN},
        "Action": action,
        "Condition": condition,
    }


def use(kind, ref, action):
    return WorkflowUse(
        path="wf.yml",
        kind=kind,
        action=action,
        role_ref=ref,
        line_no=1,
        id_token_write=True,
    )


# --- workflow/role anchoring -------------------------------------------------


def test_aws_arn_from_other_account_does_not_join(tmp_path):
    report = run(
        tmp_path, aws_role(name="deploy-admin", sub="repo:acme-example/*:*", operator="StringLike")
    )
    role = report.roles[0].role
    other = use(
        "aws",
        "arn:aws:iam::999999999999:role/deploy-admin",
        "aws-actions/configure-aws-credentials@v4",
    )
    assert not role_matches_workflow(role, other)


def test_gcp_provider_from_other_project_does_not_join(tmp_path):
    report = run_cloud(
        tmp_path, gcp(condition="assertion.repository_owner == 'acme-example'", name="github-ci")
    )
    role = report.roles[0].role
    other = use(
        "gcp",
        "projects/999/locations/global/workloadIdentityPools/other/providers/github-ci",
        "google-github-actions/auth@v2",
    )
    assert not role_matches_workflow(role, other)


def test_cross_kind_ref_does_not_join(tmp_path):
    report = run(tmp_path, aws_role(sub="repo:acme-example/web:ref:refs/heads/main"))
    role = report.roles[0].role
    assert not role_matches_workflow(
        role, use("azure", role.name, "azure/login@v2")
    )


def test_azure_appid_field_matches_workflow_client_id(tmp_path):
    payload = azure(subject="repo:acme-example@123456/web@456789:environment:prod")
    app_id = payload.pop("clientId")
    payload["appId"] = app_id
    path = tmp_path / "azure.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    parsed = parse_path(path)
    assert len(parsed.roles) == 1
    assert parsed.roles[0].identifier == app_id
    joined = use("azure", app_id, "azure/login@v2")
    report = analyze(parsed.roles, [joined], [], parsed.inputs, 1)
    assert report.roles[0].role.used_by
    assert report.findings == []


# --- subject classification --------------------------------------------------


def test_empty_owner_or_extra_repo_segment_is_unknown_not_pinned():
    assert classify_subject("repo:/web:environment:prod").scope == "unknown"
    assert classify_subject("repo:acme-example/web/extra:ref:refs/heads/main").scope == "unknown"
    info = classify_subject("repo:acme-example/we?:ref:refs/heads/main")
    assert info.scope == "org"
    assert classify_subject("repo:acme?example/web:ref:refs/heads/main").scope == "any"
    suffix = classify_subject("repo:acme-example/web:ref:refs/heads/m?in")
    assert suffix.suffix_kind == "wildcard"
    assert suffix.scope == "repo"


def test_empty_owner_subject_is_unknown_finding(tmp_path):
    report = run(tmp_path, aws_role(sub="repo:/web:environment:prod"))
    assert ("UNKNOWN-SUBJECT", "LOW") in codes(report)


def test_string_equals_ignore_case_sub_is_a_pin(tmp_path):
    role = aws_doc_role(
        [
            stmt(
                {
                    "StringEquals": {f"{GH}:aud": "sts.amazonaws.com"},
                    "StringEqualsIgnoreCase": {
                        f"{GH}:sub": "repo:Acme-Example@123456/Web@456789:ref:refs/heads/main"
                    },
                }
            )
        ]
    )
    report = run(tmp_path, role)
    assert report.findings == []


# --- AWS AND narrowing within one statement ----------------------------------


def test_repository_pin_narrows_any_repo_sub_to_repo_scope(tmp_path):
    report = run(
        tmp_path,
        aws_role(
            sub="repo:*",
            extra_condition={f"{GH}:repository": "acme-example/web"},
        ),
    )
    # The name repository pin narrows the scope and is itself name-based.
    assert codes(report) == [("REPO-WILDCARD", "MEDIUM"), ("NAME-BASED-TRUST", "LOW")]
    assert report.roles[0].scope_kind == "repo"
    assert report.roles[0].who_can_match.startswith("Only acme-example/web")
    assert report.roles[0].score == 30


def test_repository_pin_narrows_org_pinned_suffix_to_pinned(tmp_path):
    report = run(
        tmp_path,
        aws_role(
            sub="repo:acme-example/*:ref:refs/heads/main",
            operator="StringLike",
            extra_condition={f"{GH}:repository": "acme-example/web"},
        ),
    )
    # Scope is pinned by the repository condition; that condition is
    # name-based, so the hygiene finding remains.
    assert codes(report) == [("NAME-BASED-TRUST", "LOW")]
    assert report.roles[0].scope_kind == "pinned"
    assert "acme-example/web:ref:refs/heads/main" in report.roles[0].who_can_match


def test_owner_pin_narrows_any_repo_sub_to_org_scope(tmp_path):
    report = run(
        tmp_path,
        aws_role(
            sub="repo:*",
            extra_condition={f"{GH}:repository_owner": "acme-example"},
        ),
    )
    assert ("ORG-WILDCARD", "MEDIUM") in codes(report)
    assert ("ANY-REPO", "CRITICAL") not in codes(report)
    assert report.roles[0].scope_kind == "org"
    assert report.roles[0].who_can_match.startswith("Any repository in acme-example")


def test_job_workflow_ref_pin_narrows_any_repo_sub(tmp_path):
    report = run(
        tmp_path,
        aws_role(
            sub="repo:*",
            extra_condition={
                f"{GH}:job_workflow_ref": (
                    "acme-example/web/.github/workflows/ci.yml@refs/heads/main"
                )
            },
        ),
    )
    assert report.findings == []
    assert report.roles[0].scope_kind == "pinned"
    assert "job_workflow_ref" in report.roles[0].who_can_match


def test_wildcard_repository_condition_does_not_narrow(tmp_path):
    report = run(
        tmp_path,
        aws_role(
            sub="repo:*",
            operator="StringLike",
            extra_condition={f"{GH}:repository": "acme-example/*"},
        ),
    )
    assert ("ANY-REPO", "CRITICAL") in codes(report)


def test_narrowing_must_hold_in_every_statement(tmp_path):
    role = aws_doc_role(
        [
            stmt(
                {
                    "StringEquals": {
                        f"{GH}:aud": "sts.amazonaws.com",
                        f"{GH}:sub": "repo:*",
                        f"{GH}:repository": "acme-example/web",
                    }
                }
            ),
            stmt(
                {
                    "StringEquals": {
                        f"{GH}:aud": "sts.amazonaws.com",
                        f"{GH}:sub": "repo:*",
                    }
                }
            ),
        ]
    )
    report = run(tmp_path, role)
    assert ("ANY-REPO", "CRITICAL") in codes(report)
    assert report.roles[0].scope_kind == "any"


# --- GCP scope consistency and top-level OR ----------------------------------


def test_gcp_unrelated_condition_scope_is_any(tmp_path):
    report = run_cloud(tmp_path, gcp(condition="assertion.email == 'bot@example.invalid'"))
    assert ("MISSING-SUB", "CRITICAL") in codes(report)
    assert report.roles[0].scope_kind == "any"
    assert report.roles[0].score == 50


def test_gcp_wildcard_repository_condition_scope_is_any(tmp_path):
    report = run_cloud(tmp_path, gcp(condition="assertion.repository == '*'"))
    assert ("MISSING-SUB", "CRITICAL") in codes(report)
    assert report.roles[0].scope_kind == "any"


def test_gcp_top_level_or_owner_branch_is_org_wide(tmp_path):
    condition = (
        "assertion.repository_owner == 'acme-example' || "
        "assertion.sub == 'repo:acme-example/web:ref:refs/heads/main'"
    )
    report = run_cloud(tmp_path, gcp(condition=condition))
    assert ("ORG-WILDCARD", "MEDIUM") in codes(report)
    assert report.roles[0].scope_kind == "org"


def test_gcp_top_level_or_repo_branch_is_repo_wide(tmp_path):
    condition = (
        "assertion.repository == 'acme-example/web' || "
        "assertion.sub == 'repo:acme-example/web:ref:refs/heads/main'"
    )
    report = run_cloud(tmp_path, gcp(condition=condition))
    assert ("REPO-WILDCARD", "MEDIUM") in codes(report)
    assert report.roles[0].scope_kind == "repo"


def test_gcp_parenthesized_sub_or_list_stays_pinned(tmp_path):
    condition = (
        "assertion.repository_owner == 'acme-example' && "
        "assertion.repository_owner_id == '123456' && "
        "assertion.repository_id == '456789' && "
        "(assertion.sub == 'repo:acme-example/web:ref:refs/heads/main' || "
        "assertion.sub == 'repo:acme-example/web:environment:prod')"
    )
    report = run_cloud(tmp_path, gcp(condition=condition))
    assert report.findings == []


# --- workflow scanner scope --------------------------------------------------


def test_environments_are_scoped_to_their_job():
    text = """\
name: multi
jobs:
  first:
    runs-on: ubuntu-latest
    environment: prod
    steps:
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: arn:aws:iam::123456789012:role/web-readonly
  second:
    runs-on: ubuntu-latest
    steps:
      - uses: azure/login@v2
        with:
          client-id: 22222222-3333-4444-8555-666666666666
"""
    uses = parse_workflow_text(text, "multi.yml")
    assert uses[0].environments == ["prod"]
    assert uses[1].environments == []


def test_workflow_level_permissions_after_jobs_are_honoured():
    text = """\
name: late-perms
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - uses: azure/login@v2
        with:
          client-id: 22222222-3333-4444-8555-666666666666
permissions:
  id-token: write
"""
    uses = parse_workflow_text(text, "late.yml")
    assert uses[0].id_token_write is True


# --- input handling ----------------------------------------------------------


def test_extensionless_json_file_is_detected(tmp_path):
    path = tmp_path / "export"
    path.write_text(
        json.dumps(aws_role(sub="repo:acme-example/web:ref:refs/heads/main")),
        encoding="utf-8",
    )
    parsed = parse_path(path)
    assert len(parsed.roles) == 1
    assert "AWS trust JSON" in parsed.inputs[0].detected


def test_job_workflow_ref_alone_pins_without_sub(tmp_path):
    report = run(
        tmp_path,
        aws_role(
            sub=None,
            extra_condition={
                f"{GH}:job_workflow_ref": (
                    "acme-example/web/.github/workflows/ci.yml@refs/heads/main"
                )
            },
        ),
    )
    assert report.findings == []
    assert report.roles[0].scope_kind == "pinned"
    assert "job_workflow_ref" in report.roles[0].who_can_match


def test_owner_pin_narrows_org_pinned_suffix_to_pinned(tmp_path):
    report = run(
        tmp_path,
        aws_role(
            sub="repo:acme-example/*:ref:refs/heads/main",
            operator="StringLike",
            extra_condition={f"{GH}:repository_owner": "acme-example"},
        ),
    )
    # Scope is pinned by the owner condition; that condition is
    # name-based, so the hygiene finding remains.
    assert codes(report) == [("NAME-BASED-TRUST", "LOW")]
    assert report.roles[0].scope_kind == "pinned"


def test_gcp_or_negated_sub_branch_is_any_repo(tmp_path):
    condition = (
        "assertion.sub != 'repo:evil/bad:ref:refs/heads/main' || "
        "assertion.sub == 'repo:acme-example/web:environment:prod'"
    )
    report = run_cloud(tmp_path, gcp(condition=condition))
    assert ("ANY-REPO", "CRITICAL") in codes(report)


def test_empty_folder_is_exit2_without_traceback(tmp_path, capsys):
    folder = tmp_path / "empty"
    folder.mkdir()
    assert main([str(folder)]) == 2
    captured = capsys.readouterr()
    assert "Traceback" not in captured.out + captured.err
    assert "could not recognise" in captured.err


def test_html_report_to_a_directory_is_exit2(tmp_path, capsys):
    path = tmp_path / "aws.json"
    path.write_text(
        json.dumps(aws_role(sub="repo:acme-example/web:ref:refs/heads/main")),
        encoding="utf-8",
    )
    assert main(["--html", str(tmp_path), str(path)]) == 2
    captured = capsys.readouterr()
    assert "Traceback" not in captured.out + captured.err


def test_demo_out_that_is_a_file_is_exit2(tmp_path, capsys):
    target = tmp_path / "afile"
    target.write_text("x", encoding="utf-8")
    assert main(["demo", "--out", str(target)]) == 2
    assert "Traceback" not in capsys.readouterr().out


def test_same_workflow_file_twice_counts_once(tmp_path, capsys):
    wf = tmp_path / "ci.yml"
    wf.write_text(
        "name: ci\njobs:\n  j:\n    runs-on: ubuntu-latest\n"
        "    permissions:\n      id-token: write\n"
        "    steps:\n      - uses: azure/login@v2\n"
        "        with:\n          client-id: 22222222-3333-4444-8555-666666666666\n",
        encoding="utf-8",
    )
    code = main(["--json", str(wf), str(wf)])
    payload = json.loads(capsys.readouterr().out)
    assert code == 0  # only an INFO unverified note: no trust exports were supplied
    assert payload["workflow_files"] == 1
    assert len(payload["inputs"]) == 1
