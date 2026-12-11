"""Output safety regressions: escapes in parsed fields and console encodings."""

import io
import json
import sys

from test_aws import aws_role, run

from oidc_trust_mapper.checks import analyze
from oidc_trust_mapper.cli import main
from oidc_trust_mapper.output import format_html, format_human, format_json
from oidc_trust_mapper.parse import parse_path

ESC = "\x1b"


def _all_strings(node):
    if isinstance(node, str):
        yield node
    elif isinstance(node, dict):
        for key, value in node.items():
            yield from _all_strings(key)
            yield from _all_strings(value)
    elif isinstance(node, list):
        for item in node:
            yield from _all_strings(item)


def test_escape_in_subject_and_policy_name_stripped_from_all_formats(tmp_path):
    report = run(
        tmp_path,
        aws_role(
            name="deploy-admin",
            sub=f"repo:acme{ESC}[31mINJECTED\nFAKE-LINE/*:*",
            aud=None,
            operator="StringLike",
            attached=[f"AdministratorAccess{ESC}[31mINJECTED"],
        ),
    )
    human = format_human(report, use_color=False)
    assert ESC not in human
    assert "\nFAKE-LINE" not in human
    rendered_json = format_json(report)
    assert "\\u001b" not in rendered_json
    assert all(ESC not in text for text in _all_strings(json.loads(rendered_json)))
    assert ESC not in format_html(report)


def test_unicode_workflow_does_not_crash_on_cp1252_console(tmp_path, monkeypatch):
    workflow = tmp_path / "uni.yml"
    workflow.write_text(
        "name: uni\n"
        "on: [push]\n"
        "jobs:\n"
        "  j:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - uses: azure/login@v2\n"
        "        with:\n"
        "          client-id: abc-\u2603\n",
        encoding="utf-8",
    )
    buffer = io.BytesIO()
    wrapper = io.TextIOWrapper(buffer, encoding="cp1252", errors="strict")
    monkeypatch.setattr(sys, "stdout", wrapper)
    try:
        code = main([str(workflow)])
        wrapper.flush()
    finally:
        text = buffer.getvalue().decode("cp1252")
        wrapper.detach()
    assert code == 1
    assert "WORKFLOW-ROLE-UNVERIFIED" in text
    assert "Traceback" not in text


def test_json_output_is_ascii_safe_for_unicode_evidence(tmp_path):
    workflow = tmp_path / "uni.yml"
    workflow.write_text(
        "name: uni\n"
        "on: [push]\n"
        "jobs:\n"
        "  j:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - uses: azure/login@v2\n"
        "        with:\n"
        "          client-id: abc-\u2603\n",
        encoding="utf-8",
    )
    parsed = parse_path(workflow)
    report = analyze(parsed.roles, parsed.workflows, parsed.malformed, parsed.inputs, 0)
    rendered = format_json(report)
    rendered.encode("ascii")
    assert json.loads(rendered)["findings"]
