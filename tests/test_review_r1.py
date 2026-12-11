"""Reviewer regressions: partial wildcards, operators, CEL forms, duplicates."""

import json

from test_aws import ARN, GH, aws_role, run
from test_clouds import azure, gcp

from oidc_trust_mapper.checks import analyze, classify_subject
from oidc_trust_mapper.cli import main
from oidc_trust_mapper.output import format_html, format_human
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


def stmt(condition, effect="Allow", action="sts:AssumeRoleWithWebIdentity"):
    return {
        "Effect": effect,
        "Principal": {"Federated": ARN},
        "Action": action,
        "Condition": condition,
    }


def test_partial_wildcard_owner_is_any_repo(tmp_path):
    report = run(
        tmp_path,
        aws_role(
            sub="repo:acme*/web:ref:refs/heads/main", operator="StringLike"
        ),
    )
    assert ("ANY-REPO", "CRITICAL") in codes(report)


def test_partial_wildcard_repo_is_org_wildcard_and_fix_is_pinned(tmp_path):
    report = run(
        tmp_path,
        aws_role(
            sub="repo:acme-example/web*:ref:refs/heads/main", operator="StringLike"
        ),
    )
    assert ("ORG-WILDCARD", "MEDIUM") in codes(report)
    org = next(f for f in report.findings if f.code == "ORG-WILDCARD")
    assert "web*" not in org.fix
    assert classify_subject("repo:acme-example/web*:ref:refs/heads/main").scope == "org"


def test_negated_sub_operator_is_not_a_pinned_subject(tmp_path):
    role = aws_doc_role(
        [
            stmt(
                {
                    "StringEquals": {f"{GH}:aud": "sts.amazonaws.com"},
                    "StringNotEquals": {
                        f"{GH}:sub": "repo:acme-example/good:ref:refs/heads/main"
                    },
                }
            )
        ]
    )
    report = run(tmp_path, role)
    assert ("MISSING-SUB", "CRITICAL") in codes(report)


def test_deny_statement_wide_subject_is_ignored(tmp_path):
    role = aws_doc_role(
        [
            stmt(
                {
                    "StringLike": {
                        f"{GH}:aud": "*",
                        f"{GH}:sub": "repo:*",
                    }
                },
                effect="Deny",
            )
        ]
    )
    report = run(tmp_path, role)
    assert report.roles == []
    assert report.findings == []


def test_action_wildcard_sts_star_is_recognised(tmp_path):
    role = aws_doc_role(
        [
            stmt(
                {
                    "StringEquals": {
                        f"{GH}:aud": "sts.amazonaws.com",
                        f"{GH}:sub": "repo:acme-example@123456/web@456789:ref:refs/heads/main",
                    }
                },
                action="sts:*",
            )
        ]
    )
    report = run(tmp_path, role)
    assert len(report.roles) == 1
    assert report.findings == []


def test_non_github_condition_key_is_not_a_subject(tmp_path):
    role = aws_doc_role(
        [
            stmt(
                {
                    "StringEquals": {
                        f"{GH}:aud": "sts.amazonaws.com",
                        "example.invalid:sub": "repo:acme-example/web:ref:refs/heads/main",
                    }
                }
            )
        ]
    )
    report = run(tmp_path, role)
    assert ("MISSING-SUB", "CRITICAL") in codes(report)


def test_unknown_subject_is_low_manual_review(tmp_path):
    report = run(tmp_path, aws_role(sub="not-a-github-subject"))
    assert ("UNKNOWN-SUBJECT", "LOW") in codes(report)
    assert classify_subject("not-a-github-subject").scope == "unknown"


def test_duplicate_role_inputs_are_deduped(tmp_path):
    path = tmp_path / "aws.json"
    path.write_text(json.dumps(aws_role(sub="repo:*")), encoding="utf-8")
    parsed = parse_path(path)
    report = analyze(
        parsed.roles + parsed.roles, [], parsed.malformed, parsed.inputs, 0
    )
    assert len(report.roles) == 1
    assert [c for c, _ in codes(report)].count("ANY-REPO") == 1


def test_multi_statement_role_merges_subjects(tmp_path):
    role = aws_doc_role(
        [
            stmt(
                {
                    "StringEquals": {
                        f"{GH}:aud": "sts.amazonaws.com",
                        f"{GH}:sub": "repo:acme-example/web:ref:refs/heads/main",
                    }
                }
            ),
            stmt(
                {
                    "StringLike": {
                        f"{GH}:aud": "sts.amazonaws.com",
                        f"{GH}:sub": "repo:acme-example/*:*",
                    }
                }
            ),
        ]
    )
    report = run(tmp_path, role)
    assert len(report.roles) == 1
    assert ("ORG-WILDCARD", "MEDIUM") in codes(report)


def run_cloud(tmp_path, payload):
    path = tmp_path / "in.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    parsed = parse_path(path)
    return analyze(parsed.roles, parsed.workflows, parsed.malformed, parsed.inputs, 0)


def test_gcp_second_sub_equality_is_seen(tmp_path):
    condition = (
        "assertion.sub == 'repo:acme-example/web:ref:refs/heads/main' || "
        "assertion.sub == 'repo:*'"
    )
    report = run_cloud(tmp_path, gcp(condition=condition))
    assert ("ANY-REPO", "CRITICAL") in codes(report)


def test_gcp_method_startswith_pinned_is_clean(tmp_path):
    condition = (
        "assertion.sub.startsWith('repo:acme-example/web:ref:refs/heads/main') && "
        "assertion.repository_owner_id == '123456' && "
        "assertion.repository_id == '456789'"
    )
    report = run_cloud(tmp_path, gcp(condition=condition))
    assert report.findings == []


def test_gcp_sub_in_list_is_clean_when_pinned(tmp_path):
    condition = (
        "assertion.sub in ['repo:acme-example/web:ref:refs/heads/main'] && "
        "assertion.repository_owner_id == '123456' && "
        "assertion.repository_id == '456789'"
    )
    report = run_cloud(tmp_path, gcp(condition=condition))
    assert report.findings == []


def test_gcp_unparsed_sub_form_is_unknown_not_missing(tmp_path):
    condition = "assertion.sub.matches('repo:acme-example/web:.*')"
    report = run_cloud(tmp_path, gcp(condition=condition))
    assert ("UNKNOWN-SUBJECT", "LOW") in codes(report)
    assert ("MISSING-SUB", "CRITICAL") not in codes(report)


def test_gcp_negated_sub_stays_critical_missing(tmp_path):
    condition = "assertion.sub != 'repo:evil/bad:ref:refs/heads/main'"
    report = run_cloud(tmp_path, gcp(condition=condition))
    assert ("MISSING-SUB", "CRITICAL") in codes(report)


def test_azure_evil_suffix_issuer_is_not_github(tmp_path):
    payload = azure()
    payload["issuer"] = "https://token.actions.githubusercontent.com.evil.example"
    report = run_cloud(tmp_path, payload)
    assert report.roles == []


MULTI_JOB = """\
name: multi
jobs:
  first:
    runs-on: ubuntu-latest
    permissions:
      id-token: write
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


def test_id_token_write_is_not_shared_across_jobs():
    uses = parse_workflow_text(MULTI_JOB, "multi.yml")
    assert [u.id_token_write for u in uses] == [True, False]


def test_evil_action_suffix_is_not_an_oidc_login():
    text = MULTI_JOB.replace(
        "aws-actions/configure-aws-credentials@v4",
        "aws-actions/configure-aws-credentials-evil@v4",
    )
    uses = parse_workflow_text(text, "multi.yml")
    assert [u.kind for u in uses] == ["azure"]


def test_html_escapes_hostile_values_and_score_components(tmp_path):
    report = run(
        tmp_path,
        aws_role(
            name="<script>alert(1)</script>", sub="repo:*", aud=None, operator="StringLike"
        ),
    )
    page = format_html(report)
    assert "<script>alert(1)" not in page
    assert "&lt;script&gt;" in page
    assert "&lt;br&gt;" not in page


def test_ansi_escape_in_role_name_is_stripped_from_human(tmp_path):
    report = run(
        tmp_path,
        aws_role(
            name="bad\x1b[31mEVIL",
            sub="repo:acme-example/web:ref:refs/heads/main",
        ),
    )
    assert "\x1b" not in format_human(report, use_color=False)


def test_demo_flag_with_extra_input_is_error(capsys):
    assert main(["--demo", "some.json"]) == 2
    assert "demo" in capsys.readouterr().err


def test_same_file_twice_counts_role_once(tmp_path, capsys):
    path = tmp_path / "aws.json"
    path.write_text(json.dumps(aws_role(sub="repo:*")), encoding="utf-8")
    code = main(["--json", str(path), str(path)])
    payload = json.loads(capsys.readouterr().out)
    assert code == 1
    assert len(payload["roles"]) == 1
    assert [f["code"] for f in payload["findings"]].count("ANY-REPO") == 1


def test_deeply_nested_json_in_folder_is_one_malformed_finding(tmp_path, capsys):
    folder = tmp_path / "in"
    folder.mkdir()
    (folder / "deep.json").write_text("[" * 5000 + "]" * 5000, encoding="utf-8")
    (folder / "ci.yml").write_text(
        "name: ci\njobs:\n  j:\n    steps:\n      - run: echo ok\n", encoding="utf-8"
    )
    code = main([str(folder)])
    captured = capsys.readouterr()
    assert code == 1
    assert captured.out.count("MALFORMED-INPUT") == 1
    assert "Traceback" not in captured.out + captured.err


def test_binary_workflow_is_a_malformed_finding(tmp_path, capsys):
    folder = tmp_path / "in"
    folder.mkdir()
    (folder / "bin.yml").write_bytes(b"\x00\x01\x02 binary")
    (folder / "ci.yml").write_text(
        "name: ci\njobs:\n  j:\n    steps:\n      - run: echo ok\n", encoding="utf-8"
    )
    code = main([str(folder)])
    captured = capsys.readouterr()
    assert code == 1
    assert "MALFORMED-INPUT" in captured.out
    assert "Traceback" not in captured.out + captured.err


def test_lone_surrogate_in_role_name_does_not_break_outputs(tmp_path):
    report = run(
        tmp_path,
        aws_role(
            name="bad\ud800name",
            sub="repo:acme-example/web:ref:refs/heads/main",
        ),
    )
    assert "\ud800" not in format_human(report, use_color=False)
    assert "\ud800" not in format_html(report)


def test_crlf_inputs_and_large_truncated_workflows(tmp_path):
    workflow = MULTI_JOB.replace("\n", "\r\n")
    uses = parse_workflow_text(workflow, "multi.yml")
    assert uses[0].role_ref.endswith("role/web-readonly")
    assert "\r" not in uses[0].role_ref

    big = "name: big\njobs:\n  j:\n    steps:\n" + "".join(
        f"      - run: echo {i}\n" for i in range(3000)
    )
    big += (
        "      - uses: azure/login@v2\n"
        "        with:\n"
        "          client-id: 22222222-3333-4444-8555-666666666666\n"
    )
    big_uses = parse_workflow_text(big, "big.yml")
    assert len(big_uses) == 1

    truncated = MULTI_JOB[:120]
    truncated_uses = parse_workflow_text(truncated, "cut.yml")
    assert isinstance(truncated_uses, list)

    path = tmp_path / "aws.json"
    path.write_bytes(
        json.dumps(aws_role(sub="repo:acme-example/web:ref:refs/heads/main")).replace(
            "\n", "\r\n"
        ).encode()
    )
    parsed = parse_path(path)
    assert len(parsed.roles) == 1


def test_empty_json_file_alone_is_exit2_without_traceback(tmp_path, capsys):
    path = tmp_path / "empty.json"
    path.write_text("", encoding="utf-8")
    assert main([str(path)]) == 2
    captured = capsys.readouterr()
    assert "Traceback" not in captured.out + captured.err


def test_info_finding_in_human_output_includes_why(tmp_path):
    wf_dir = tmp_path / "workflows"
    wf_dir.mkdir()
    (wf_dir / "deploy.yml").write_text(
        MULTI_JOB.split("  second:")[0].replace(
            "arn:aws:iam::123456789012:role/web-readonly",
            "${{ secrets.ROLE_ARN }}",
        ),
        encoding="utf-8",
    )
    parsed = parse_path(wf_dir)
    report = analyze([], parsed.workflows, [], parsed.inputs, parsed.workflow_files)
    human = format_human(report, use_color=False)
    assert "WORKFLOW-ROLE-UNVERIFIED" in human
    assert "Why:" in human
