"""CLI behaviour: demo, formats, exit codes, explain, garbage input."""

import json

import pytest

from oidc_trust_mapper.cli import main
from oidc_trust_mapper.output import format_html, format_human, format_json


def test_version_and_help(capsys):
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    assert "oidc-trust-mapper" in capsys.readouterr().out
    with pytest.raises(SystemExit) as exc:
        main(["--help"])
    assert exc.value.code == 0
    out = capsys.readouterr().out
    for flag in ("--demo", "--json", "--html", "--explain", "--no-color", "--workflows"):
        assert flag in out


def test_no_input_is_usage_error(capsys):
    assert main([]) == 2
    assert "error" in capsys.readouterr().err.lower()


def test_missing_path_is_usage_error(capsys):
    assert main(["does-not-exist-oidc.json"]) == 2
    assert "does not exist" in capsys.readouterr().err


def test_garbage_file_exit2_no_traceback(tmp_path, capsys):
    junk = tmp_path / "junk.txt"
    junk.write_text("this is not json or yaml {{{", encoding="utf-8")
    code = main([str(junk)])
    captured = capsys.readouterr()
    assert code == 2
    assert "Traceback" not in captured.out + captured.err
    assert "could not recognise" in captured.err


def test_malformed_json_in_folder_is_one_finding_not_crash(tmp_path, capsys):
    folder = tmp_path / "in"
    folder.mkdir()
    (folder / "broken.json").write_text("{not json", encoding="utf-8")
    (folder / "ci.yml").write_text(
        "name: ci\njobs:\n  j:\n    steps:\n      - run: echo ok\n", encoding="utf-8"
    )
    code = main([str(folder)])
    captured = capsys.readouterr()
    assert code == 1
    assert "MALFORMED-INPUT" in captured.out
    assert captured.out.count("MALFORMED-INPUT") == 1
    assert "Traceback" not in captured.out + captured.err


def test_clean_pinned_input_exit0(tmp_path, capsys):
    from test_aws import aws_role

    path = tmp_path / "aws.json"
    path.write_text(
        json.dumps(aws_role(sub="repo:acme-example@123456/web@456789:ref:refs/heads/main")),
        encoding="utf-8",
    )
    code = main([str(path)])
    captured = capsys.readouterr()
    assert code == 0
    assert "No issues need your attention" in captured.out
    assert "Detected inputs" in captured.out
    assert "AWS trust JSON" in captured.out
    assert "No cloud calls" in captured.err


def test_json_output_is_clean_and_parseable(tmp_path, capsys):
    from test_aws import aws_role

    path = tmp_path / "aws.json"
    path.write_text(json.dumps(aws_role(sub="repo:*")), encoding="utf-8")
    code = main(["--json", str(path)])
    captured = capsys.readouterr()
    assert code == 1
    payload = json.loads(captured.out)
    assert payload["tool"] == "oidc-trust-mapper"
    assert payload["attention"] == 1
    assert payload["findings"][0]["code"] == "ANY-REPO"
    assert payload["roles"][0]["score"] == 50
    assert sum(payload["roles"][0]["score_components"][0]["points"] for _ in [0]) == 50


def test_html_output_written_and_self_contained(tmp_path, capsys):
    from test_aws import aws_role

    path = tmp_path / "aws.json"
    path.write_text(json.dumps(aws_role(sub="repo:*")), encoding="utf-8")
    html_path = tmp_path / "report.html"
    code = main(["--html", str(html_path), str(path)])
    assert code == 1
    text = html_path.read_text(encoding="utf-8")
    assert "<table" in text
    assert "ANY-REPO" in text
    assert "http://" not in text and "https://" not in text
    assert "cdn" not in text.lower()
    assert "data-sort" in text


def test_explain_known_and_unknown(capsys):
    assert main(["--explain", "ANY-REPO"]) == 0
    out = capsys.readouterr().out
    assert "ANY-REPO" in out
    assert "False positives" in out
    assert main(["--explain", "NOPE-CODE"]) == 2
    assert "unknown finding code" in capsys.readouterr().err


def test_demo_generates_dataset_and_finds_issues(tmp_path, capsys):
    out_dir = tmp_path / "demo"
    code = main(["demo", "--out", str(out_dir)])
    captured = capsys.readouterr()
    assert code == 1  # demo contains intentional findings
    assert "need your attention" in captured.out
    assert "CRITICAL" in captured.out
    assert (out_dir / "aws-roles.json").is_file()
    assert (out_dir / "workflows" / "deploy.yml").is_file()
    first_lines = captured.out.splitlines()[:5]
    assert first_lines[0].endswith("need your attention.") or "attention" in first_lines[0]


def test_demo_flag_form(tmp_path, capsys):
    out_dir = tmp_path / "demo2"
    code = main(["--demo", "--out", str(out_dir), "--json"])
    captured = capsys.readouterr()
    assert code == 1
    payload = json.loads(captured.out)
    assert payload["attention"] >= 5
    role_names = {r["name"] for r in payload["roles"]}
    assert {"breakglass", "deploy-admin", "web-readonly", "deploy-gcp"} <= role_names
    codes = {f["code"] for f in payload["findings"]}
    assert {
        "ANY-REPO",
        "ORG-WILDCARD",
        "PULL-REQUEST-SUBJECT",
        "WORKFLOW-USES-WIDE-ROLE",
        "WORKFLOW-IDTOKEN-MISSING",
    } <= codes


def test_out_without_demo_is_error(capsys):
    assert main(["--out", "somewhere", "x.json"]) == 2
    assert "--out" in capsys.readouterr().err


def test_output_formatters_directly(tmp_path):
    from test_aws import aws_role

    from oidc_trust_mapper.checks import analyze
    from oidc_trust_mapper.parse import parse_path

    path = tmp_path / "aws.json"
    path.write_text(json.dumps(aws_role(sub="repo:*")), encoding="utf-8")
    parsed = parse_path(path)
    report = analyze(parsed.roles, [], parsed.malformed, parsed.inputs, 0)
    human = format_human(report, use_color=True)
    assert "\033[" in human  # explicit use_color=True colours even off-TTY in the formatter
    plain = format_human(report, use_color=False)
    assert "\033[" not in plain
    assert json.loads(format_json(report))["findings"][0]["code"] == "ANY-REPO"
    assert "<!DOCTYPE html>" in format_html(report)
