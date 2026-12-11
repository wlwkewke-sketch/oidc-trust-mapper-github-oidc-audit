# oidc-trust-mapper

[![CI](https://github.com/kayal-cyber/oidc-trust-mapper-github-oidc-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/kayal-cyber/oidc-trust-mapper-github-oidc-audit/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
[![Made by KAYAL](https://img.shields.io/badge/made%20by-KAYAL-0b7285)](https://github.com/kayal-cyber)
[![GitHub stars](https://img.shields.io/github/stars/kayal-cyber/oidc-trust-mapper-github-oidc-audit?style=social)](https://github.com/kayal-cyber/oidc-trust-mapper-github-oidc-audit)

> Map who can assume each cloud role through GitHub OIDC: every repo, branch
> and environment your trust policy quietly allows, with the evidence and a
> fixed trust policy you can paste in.

`oidc-trust-mapper` reads exported AWS, GCP and Azure GitHub OIDC trust
policies plus a folder of GitHub workflow YAML, then joins them. For every
role it states exactly which subjects can assume it, who outside the org
could match, whether fork-triggerable `pull_request` jobs match, which
scanned workflows actually use the role, and an explainable exposure score
whose inputs are printed next to the number. Each finding ends with a fixed
trust-policy starting point.

Analysis is static and offline. No cloud calls are made, nothing is
validated against a live provider, and roles that were not exported cannot
be assessed. Every report says so in its Limits section.

## Why another tool?

OpenSSF Scorecard and `zizmor` check workflow-side permissions; they do not
decode the cloud-side trust that decides whether a token is accepted.
`oidc-trust-mapper` joins both sides across all three clouds: it decodes
`StringLike`/`StringEquals` subject and audience conditions, GCP
`attributeCondition`/`attributeMapping`, and Azure federated subjects, then
matches the roles your actual workflows reference (`role-to-assume`,
`workload_identity_provider`, `client-id`) so a wide trust that a real
workflow uses ranks above a wide trust nothing calls.

## Features

- Zero-config first run: point it at a file or folder and it auto-detects
  AWS IAM role JSON, a GCP workload identity pool provider, Azure federated
  credentials, or workflow YAML, and prints what it detected.
- `oidc-trust-mapper demo` writes a realistic synthetic dataset (6 roles,
  3 workflows) to a temp folder (or `--out DIR`) and analyses it, so you can
  see the output in seconds with no data of your own.
- One-glance human report: verdict line first, role map with
  "can be assumed by" per role, then findings ranked by severity with what,
  why, evidence (the exact condition lines) and a next step. Colour only on
  a TTY; `--no-color` turns it off.
- `--html FILE` writes one self-contained report (inline CSS/JS, no CDN):
  summary, role map, sortable findings table and full evidence.
- `--json` for pipelines. `--explain <CODE>` prints what any check looks
  for, why it matters, false-positive notes and references.
- Every finding carries a fixed trust-policy starting point (AWS statement,
  GCP provider fragment or Azure credential), clearly labelled to adapt and
  test in staging first. Reports also include a CloudTrail detection query
  starting point.
- Honest scoring: each role score lists its inputs inline, for example
  "org-wide subject (35) + missing or wildcard audience (15) + privileged
  role (role name contains 'admin') (15) = 65/100".
  Branch/environment-pinned subjects score 0 for scope.
- Immutable ids decoded: `repo:kayal-cyber@123/myrepo@456:...` subjects (and the
  id-only form) read as the pinned subject they are, with the ids carried
  into the evidence and the role map. AWS `repository_id` /
  `repository_owner_id` conditions and GCP `assertion.repository_id` /
  `assertion.repository_owner_id` checks narrow a wider subject the same
  way their name counterparts do. A pin that exists only by mutable
  owner/repository name gets a `NAME-BASED-TRUST` finding (LOW, MEDIUM on
  a privileged role) with an id-aware fixed starting point.
- Calm on garbage: unparseable files become one `MALFORMED-INPUT` finding
  (in a folder) or a clear exit-2 error (as the only input). No tracebacks.

## Installation

```bash
pip install .
oidc-trust-mapper demo
```

Or from a clone:

```bash
git clone https://github.com/kayal-cyber/oidc-trust-mapper-github-oidc-audit
cd oidc-trust-mapper-github-oidc-audit
pip install .
oidc-trust-mapper demo
```

Runtime dependencies: none. Pure Python 3.11+ standard library.

## Usage

Export the trust policies first (commands vary by cloud; examples):

```bash
# AWS: one role, or every role in the account
aws iam get-role --role-name deploy-admin > aws-roles.json
aws iam get-account-authorization-details > aws-roles.json

# GCP: workload identity pool provider JSON (gcloud iam workload-identity-pools describe ...)
# Azure: the app's federated identity credentials JSON (az ad app federated-credential list ...)
```

Then map them, optionally with the workflows that use them:

```bash
oidc-trust-mapper aws-roles.json
oidc-trust-mapper aws-roles.json gcp-provider.json azure-credentials.json .github/workflows
oidc-trust-mapper --workflows .github/workflows aws-roles.json

# Machine-readable and report forms
oidc-trust-mapper --json aws-roles.json .github/workflows
oidc-trust-mapper --html report.html aws-roles.json .github/workflows

# Explain a check in detail
oidc-trust-mapper --explain ORG-WILDCARD
oidc-trust-mapper --help
```

Exit codes: `0` when no finding needs attention, `1` when at least one
does, `2` on input or usage errors. The demo exits `1` because its dataset
contains intentional findings.

## Example output

```bash
oidc-trust-mapper tests/fixtures/aws.json
```

```text
2 things need your attention (2 high).

Detected inputs:
  tests\fixtures\aws.json: AWS trust JSON (1 GitHub OIDC role)
Roles mapped: 1 (1 AWS)   Workflows scanned: 0 (0 OIDC login use(s))

== Role map (who can assume what) ==
[65/100] AWS deploy-admin  (arn:aws:iam::123456789012:role/deploy-admin)
  Source: tests\fixtures\aws.json
  Can be assumed by: Any repository in acme-example
  Subject(s): repo:acme-example/*:*
  Audience(s): (none in export)
  Score: org-wide subject (35) + missing or wildcard audience (15) + privileged role (role name contains 'admin') (15) = 65/100
  Privileged because: role name contains 'admin'
  Used by: (no scanned workflow references it)

== Findings (ranked by severity) ==
[HIGH] MISSING-AUD - aws deploy-admin
  What: deploy-admin has no audience (aud) restriction in the export.
  Why: Without an audience pin the trust is not bound to the intended cloud token exchange. Privileged because: role name contains 'admin'.
  Evidence:
    - Principal.Federated = arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com
    - Action = sts:AssumeRoleWithWebIdentity
    - Condition StringLike: token.actions.githubusercontent.com:sub = repo:acme-example/*:*
    - audience(s) = (none in export)
  Next step: Add an audience condition (sts.amazonaws.com) for aws.
  Fixed starting point:
    Fixed trust policy starting point (replace <ACCOUNT-ID> and confirm the environment/ref; test in staging first):
    {
      "Effect": "Allow",
      "Principal": {
        "Federated": "arn:aws:iam::<ACCOUNT-ID>:oidc-provider/token.actions.githubusercontent.com"
      },
      "Action": "sts:AssumeRoleWithWebIdentity",
      "Condition": {
        "StringEquals": {
          "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
          "token.actions.githubusercontent.com:sub": "repo:acme-example/YOUR-REPO:environment:prod"
        }
      }
    }

[HIGH] ORG-WILDCARD - aws deploy-admin
  What: deploy-admin accepts any repository in one GitHub owner.
  Why: Every repository in the owner (including a compromised or newly created one) can assume this role, not just the intended repo. Privileged because: role name contains 'admin'.
  Evidence:
    - Principal.Federated = arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com
    - Action = sts:AssumeRoleWithWebIdentity
    - Condition StringLike: token.actions.githubusercontent.com:sub = repo:acme-example/*:*
    - subject pattern(s): repo:acme-example/*:*
  Next step: Pin the subject to acme-example/YOUR-REPO plus an environment or ref (repo:acme-example/YOUR-REPO:environment:prod) instead of a repo wildcard.
  Fixed starting point:
    Fixed trust policy starting point (replace <ACCOUNT-ID> and confirm the environment/ref; test in staging first):
    {
      "Effect": "Allow",
      "Principal": {
        "Federated": "arn:aws:iam::<ACCOUNT-ID>:oidc-provider/token.actions.githubusercontent.com"
      },
      "Action": "sts:AssumeRoleWithWebIdentity",
      "Condition": {
        "StringEquals": {
          "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
          "token.actions.githubusercontent.com:sub": "repo:acme-example/YOUR-REPO:environment:prod"
        }
      }
    }

== Detection starting point (adapt to your SIEM) ==
  Splunk (CloudTrail, starting point): index=aws_cloudtrail eventName="AssumeRoleWithWebIdentity" | stats count by userIdentity.arn, sourceIPAddress | sort -count | head 50
  Alert on AssumeRoleWithWebIdentity for the roles listed above coming from repository or ref values outside the pinned subject. Adapt field names to your SIEM before relying on it.

Limits:
  - Workflow YAML is read with a line scanner, not a full YAML parser: anchors, reusable workflows and role ARNs built by expressions at runtime can be missed.
  - Cloud trust must be exported locally. Roles that are not in the inputs cannot be assessed; workflows pointing at them are reported as unverified.
  - GCP attributeCondition checks beyond extracted assertion.sub / assertion.repository / assertion.repository_owner equality, in-list and startsWith checks need manual review.
  - No cloud calls are made and nothing is validated against a live provider.
```

## How each check works

Subjects are the GitHub OIDC `sub` claim: `repo:kayal-cyber/REPO` plus a suffix
such as `ref:refs/heads/main`, `environment:prod`, `pull_request`, or
`workflow_ref:...`. `oidc-trust-mapper` decodes the suffix and the wildcard
position in every pattern, so `repo:acme-example/web:ref:refs/heads/main`
(pinned, no finding) is told apart from `repo:acme-example/*:*` (any repo
in the owner) and from `repo:acme-example/web:*` (one repo, any job).

Conditions inside one AWS statement are ANDed, so an exact `repository`,
`repository_owner` or `job_workflow_ref` value in the same statement narrows
a wider `sub` pattern far enough to change the finding and the score (for
example `repo:*` plus a repository pin is a repo-wide finding, not an
any-repo one). Across statements the widest statement governs, so the
narrowing only counts when every Allow statement carries it. In a GCP
`attributeCondition`, top-level `||` branches are alternatives and the
widest branch governs.

Subjects and conditions can also pin by immutable numeric id.
`repo:acme-example@123456/web@456789:ref:refs/heads/main` is a pinned
subject with owner id 123456 and repository id 456789 (both ids are
shown in the evidence and the role map); mixed name/id segments and the
id-only form decode the same way, while an `@` that does not introduce a
numeric id is unrecognisable rather than a pin. AWS `repository_id` and
`repository_owner_id` condition keys, and GCP
`assertion.repository_id` / `assertion.repository_owner_id` checks in a
single (non-`||`) condition, narrow a wider subject exactly like the
name conditions. When the deciding pin is name-only, `NAME-BASED-TRUST`
says so: a rename or transfer silently stops matching, and a freed name
can be re-registered by someone else.

| Code | Severity | Catches |
| --- | --- | --- |
| `ANY-REPO` | critical | Subject matches any owner/repo (`*`, `repo:*`, `repo:*:*`, `repo:*/web:...`, partial owner wildcards such as `repo:acme*/web:...`) |
| `MISSING-SUB` | critical | GitHub provider trusted with no subject condition and no narrower repo/owner condition |
| `MISSING-AUD` | high (medium on GCP) | No audience restriction (`sts.amazonaws.com` on AWS, `api://AzureADTokenExchange` on Azure) |
| `AUD-WILDCARD` | high | Audience condition contains a wildcard |
| `WRONG-AUD` | high | Audience pinned, but not the audience GitHub mints for that cloud |
| `ORG-WILDCARD` | high if privileged, else medium | `repo:kayal-cyber/*:...` or a partial repo wildcard such as `repo:kayal-cyber/web*:...`, or an owner-only condition (AWS `repository_owner` alone, GCP `assertion.repository_owner` alone) with no subject pin |
| `REPO-WILDCARD` | high if privileged, else medium | One repo pinned but any ref/environment/pull_request allowed, including a repository-only condition with no `sub` limit |
| `PULL-REQUEST-SUBJECT` | high if privileged, else medium | Subject is exactly `repo:kayal-cyber/REPO:pull_request`; fork PRs can trigger these jobs and the claim names the base repo, not the fork head |
| `UNKNOWN-SUBJECT` | low | Subject is not a recognisable GitHub `sub` claim, or a GCP subject condition uses a form the extractor cannot decode; review it by hand instead of treating it as pinned |
| `WORKFLOW-USES-WIDE-ROLE` | matches the role's worst scope finding | A scanned workflow references a role whose trust is wider than a pinned subject |
| `WORKFLOW-IDTOKEN-MISSING` | medium | Workflow uses an OIDC login action with no `id-token: write` found |
| `WORKFLOW-ROLE-UNVERIFIED` | low (info when no trusts were supplied or the ref is an expression) | Workflow role reference matches no supplied trust export |
| `NAME-BASED-TRUST` | low (medium if privileged) | The deciding owner/repository pin is by mutable name only, with no numeric id counterpart (no `repository_owner_id`/`repository_id` condition, no `name@id` subject segment); scoped to pinned, single-repo and pull_request subjects and to repository/owner conditions that narrow a wider subject |
| `MALFORMED-INPUT` | low | A file in a folder could not be parsed; one finding per file, no cascade |

A role counts as privileged for severity and scoring when its name tokens
include `admin`, `prod`, `production`, `deploy`, `root`, `superuser`,
`privileged` or `owner`, when an attached AWS policy is an administrator or
full-access policy, or when an exported policy allows `Action: *`. The
reasons are printed in the role map.

Scores are additive and printed with their inputs: any-repo subject 50,
org-wide 35, single-repo-any-ref 25, pull_request subject 20, missing or
wildcard audience 15 (unexpected audience 10), name-based pin with no
immutable id counterpart 5, privileged bonus 15 (only when the subject
is broader than pinned), used-by-scanned-workflow 5, capped at 100. A
branch- or environment-pinned subject contributes 0 for scope, so a
name-pinned role scores 5 where the same pin in immutable id form
scores 0.

Inputs accepted: AWS `get-role` and `get-account-authorization-details`
JSON (including URL-encoded `AssumeRolePolicyDocument`) and bare trust
policies; GCP workload identity pool provider JSON with
`attributeCondition`, `attributeMapping` and `oidc.allowedAudiences`; Azure
federated identity credential JSON (`issuer`, `subject`, `audiences`);
workflow folders or files. Mixed folders are walked recursively; detections
are printed per file. Condition keys interpreted are the real GitHub OIDC
ones: `token.actions.githubusercontent.com:sub`, `:aud`, `:repository`,
`:repository_owner`, `:repository_id`, `:repository_owner_id` and
`:job_workflow_ref` (the last is reported as evidence, not decoded).
Anything else is listed under "not a subject/audience condition" for
manual review.

## Limits

- Workflow YAML is read with a line scanner, not a full YAML parser.
  Anchors, reusable workflows and role ARNs built from expressions at
  runtime can be missed; such references surface as
  `WORKFLOW-ROLE-UNVERIFIED` (info) instead of being silently matched.
- The tool cannot see cloud-side trust that was not exported. Pass the
  exports; unverified workflows are flagged, never guessed at.
- GCP CEL beyond the extracted `assertion.sub` / `assertion.repository` /
  `assertion.repository_owner` equality, `in`-list and `startsWith` checks
  is reported as `UNKNOWN-SUBJECT` for manual review instead of being
  treated as either pinned or missing. `assertion.repository_id` /
  `assertion.repository_owner_id` equality checks are extracted too and
  narrow a wider subject in a single ANDed condition. Top-level `||` branches are
  alternatives: the widest branch governs, and a branch gated only by
  `assertion.repository` or `assertion.repository_owner` contributes a
  derived subject pattern at that scope (shown in the evidence); a
  branch gated only by a repository id has no subject pattern to
  derive, so it is reported at widest scope instead of pinned. AWS
  negated conditions such as `StringNotEquals` on `sub`/`aud` are never
  read as allow lists: they appear as evidence only, so a trust with no
  positive pin is reported as missing one.
- Azure workflow matching needs the client-id in the export (`clientId`,
  or `appId` as in `az ad app show` output merged with the credential). A
  bare `az ad app federated-credential list` export has no client-id
  field, so those roles are still assessed but workflow uses of them
  report as unverified.
- AWS roles with several Allow statements are assessed on merged
  conditions: subject scope is widest-wins across statements, but an
  audience condition present in only one statement reads as present for
  the role. Review multi-statement roles statement by statement.
- JSON trust exports and workflow files are loaded whole (they are
  normally small); workflow scanning itself is line-based. Very large
  exports are the slow path.
- Fixed policies are starting points with placeholders (`<ACCOUNT-ID>`,
  `YOUR-ORG/YOUR-REPO`, `<audience-for-this-provider>`). Confirm the pinned
  environment or ref and test in staging before applying.

## Development

```bash
pip install -e ".[dev]"
ruff check .
python -m pytest -q
```

Tests are offline and use synthetic fixtures only: fictional
`acme-example` owners/repos, `.invalid` audiences and documentation example
account numbers. No real secrets, no token-shaped literals, no network.

## Legal & ethical use

Use this tool only on trust exports and repositories you own or are
explicitly authorized to assess. Unauthorized testing may be illegal in
your jurisdiction and can cause harm. When in doubt, ask the asset owner
first and document the authorization and scope before running anything.

## Disclaimer

This software is provided as is, for authorized security assessment and
education. Use it only on exports and repositories you own or are permitted
to assess. The author takes no responsibility for misuse or damage.

## License

MIT. See [LICENSE](LICENSE).

---

If oidc-trust-mapper helped you, please give it a star on GitHub to support the project: https://github.com/kayal-cyber/oidc-trust-mapper-github-oidc-audit

Made by [KAYAL](https://github.com/kayal-cyber)
