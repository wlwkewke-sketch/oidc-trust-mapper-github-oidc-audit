"""Workflow YAML line scanner and workflow/trust cross-join."""

import json

from test_aws import aws_role

from oidc_trust_mapper.checks import analyze
from oidc_trust_mapper.parse import parse_path, parse_workflow_text

_GCP_PROVIDER = (
    "projects/123456789012/locations/global/workloadIdentityPools/pool/providers/github-ci"
)

AWS_USE = """\
name: deploy
jobs:
  deploy:
    runs-on: ubuntu-latest
    environment: prod
    permissions:
      id-token: write
      contents: read
    steps:
      - uses: actions/checkout@v4
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: arn:aws:iam::123456789012:role/deploy-admin
          aws-region: us-east-1
"""

GCP_USE = f"""\
name: gcp
jobs:
  job:
    runs-on: ubuntu-latest
    permissions:
      id-token: write
    steps:
      - uses: google-github-actions/auth@v2
        with:
          workload_identity_provider: {_GCP_PROVIDER}
"""

AZURE_USE = """\
name: azure
jobs:
  job:
    runs-on: ubuntu-latest
    steps:
      - uses: azure/login@v2
        with:
          client-id: 22222222-3333-4444-8555-666666666666
"""


def test_scanner_extracts_all_three_login_kinds():
    aws = parse_workflow_text(AWS_USE, "deploy.yml")
    assert len(aws) == 1
    assert aws[0].kind == "aws"
    assert aws[0].role_ref == "arn:aws:iam::123456789012:role/deploy-admin"
    assert aws[0].id_token_write is True
    assert aws[0].environments == ["prod"]

    gcp = parse_workflow_text(GCP_USE, "gcp.yml")
    assert gcp[0].kind == "gcp"
    assert gcp[0].role_ref.endswith("/providers/github-ci")

    azure = parse_workflow_text(AZURE_USE, "azure.yml")
    assert azure[0].kind == "azure"
    assert azure[0].role_ref == "22222222-3333-4444-8555-666666666666"
    assert azure[0].id_token_write is False


def test_scanner_keeps_two_oidc_steps_in_one_workflow():
    text = f"""\
name: both
jobs:
  job:
    runs-on: ubuntu-latest
    permissions:
      id-token: write
    steps:
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: arn:aws:iam::123456789012:role/web-readonly
      - uses: google-github-actions/auth@v2
        with:
          workload_identity_provider: {_GCP_PROVIDER}
"""
    uses = parse_workflow_text(text, "both.yml")
    assert [u.kind for u in uses] == ["aws", "gcp"]


def test_scanner_ignores_commented_uses_and_other_actions():
    text = "# - uses: aws-actions/configure-aws-credentials@v4\n" + AWS_USE
    uses = parse_workflow_text(text, "x.yml")
    assert len(uses) == 1
    plain = parse_workflow_text("name: x\njobs:\n  j:\n    steps:\n      - run: echo hi\n", "x.yml")
    assert plain == []


def test_workflow_using_wide_role_joins(tmp_path):
    wf_dir = tmp_path / "workflows"
    wf_dir.mkdir()
    (wf_dir / "deploy.yml").write_text(AWS_USE, encoding="utf-8")
    trust = tmp_path / "aws.json"
    trust.write_text(
        json.dumps(
            aws_role(name="deploy-admin", sub="repo:acme-example/*:*", operator="StringLike")
        ),
        encoding="utf-8",
    )
    parsed_trust = parse_path(trust)
    parsed_wf = parse_path(wf_dir)
    report = analyze(
        parsed_trust.roles + parsed_wf.roles,
        parsed_wf.workflows,
        [],
        parsed_trust.inputs + parsed_wf.inputs,
        parsed_wf.workflow_files,
    )
    joined = [f for f in report.findings if f.code == "WORKFLOW-USES-WIDE-ROLE"]
    assert len(joined) == 1
    assert joined[0].severity == "HIGH"  # deploy-admin is privileged, so org-wide is HIGH
    assert "deploy.yml" in " ".join(joined[0].evidence)
    assert report.roles[0].role.used_by
    assert report.roles[0].score == 35 + 15 + 5  # org-wide + privileged + used by workflow


def test_workflow_using_pinned_role_has_no_join_finding(tmp_path):
    wf_dir = tmp_path / "workflows"
    wf_dir.mkdir()
    role_arn = "arn:aws:iam::123456789012:role/web-readonly"
    (wf_dir / "ci.yml").write_text(
        AWS_USE.replace("role/deploy-admin", "role/web-readonly"), encoding="utf-8"
    )
    assert role_arn.endswith("web-readonly")
    trust = tmp_path / "aws.json"
    trust.write_text(
        json.dumps(aws_role(sub="repo:acme-example@123456/web@456789:ref:refs/heads/main")),
        encoding="utf-8",
    )
    parsed_trust = parse_path(trust)
    parsed_wf = parse_path(wf_dir)
    report = analyze(parsed_trust.roles, parsed_wf.workflows, [], [], parsed_wf.workflow_files)
    assert report.findings == []
    assert report.roles[0].role.used_by


def test_missing_id_token_and_unverified_role(tmp_path):
    wf_dir = tmp_path / "workflows"
    wf_dir.mkdir()
    (wf_dir / "azure.yml").write_text(AZURE_USE, encoding="utf-8")
    parsed_wf = parse_path(wf_dir)
    report = analyze([], parsed_wf.workflows, [], [], parsed_wf.workflow_files)
    codes = [(f.code, f.severity) for f in report.findings]
    assert ("WORKFLOW-IDTOKEN-MISSING", "MEDIUM") in codes
    assert ("WORKFLOW-ROLE-UNVERIFIED", "INFO") in codes  # no trusts supplied


def test_write_all_permissions_satisfy_id_token(tmp_path):
    wf_dir = tmp_path / "workflows"
    wf_dir.mkdir()
    text = AZURE_USE.replace(
        "    steps:", "    permissions: write-all\n    steps:")
    (wf_dir / "azure.yml").write_text(text, encoding="utf-8")
    parsed_wf = parse_path(wf_dir)
    assert parsed_wf.workflows and parsed_wf.workflows[0].write_all is True
    report = analyze([], parsed_wf.workflows, [], [], parsed_wf.workflow_files)
    codes = [(f.code, f.severity) for f in report.findings]
    assert ("WORKFLOW-IDTOKEN-MISSING", "MEDIUM") not in codes


def test_expression_role_reference_is_info_not_low(tmp_path):
    wf_dir = tmp_path / "workflows"
    wf_dir.mkdir()
    text = AWS_USE.replace(
        "arn:aws:iam::123456789012:role/deploy-admin",
        "${{ secrets.DEPLOY_ROLE_ARN }}",
    )
    (wf_dir / "deploy.yml").write_text(text, encoding="utf-8")
    trust = tmp_path / "aws.json"
    trust.write_text(
        json.dumps(aws_role(sub="repo:acme-example/web:ref:refs/heads/main")),
        encoding="utf-8",
    )
    parsed_trust = parse_path(trust)
    parsed_wf = parse_path(wf_dir)
    report = analyze(parsed_trust.roles, parsed_wf.workflows, [], [], parsed_wf.workflow_files)
    unverified = [f for f in report.findings if f.code == "WORKFLOW-ROLE-UNVERIFIED"]
    assert len(unverified) == 1
    assert unverified[0].severity == "INFO"
    assert "${{" not in " ".join(f.code for f in report.findings if f.severity != "INFO")
