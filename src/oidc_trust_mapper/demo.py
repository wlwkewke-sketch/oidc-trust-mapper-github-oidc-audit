"""Synthetic demo dataset: realistic, entirely fictional, safe to share."""

from __future__ import annotations

import json
from pathlib import Path

_GH_PROVIDER = "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"
_GCP_NAME = (
    "projects/123456789012/locations/global/workloadIdentityPools/"
    "github-acme/providers/github-deploy"
)

_AWS_BREAKGLASS = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Federated": _GH_PROVIDER},
            "Action": "sts:AssumeRoleWithWebIdentity",
            "Condition": {
                "StringEquals": {
                    "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
                    "token.actions.githubusercontent.com:sub": "repo:*",
                }
            },
        }
    ],
}

_AWS_DEPLOY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Federated": _GH_PROVIDER},
            "Action": "sts:AssumeRoleWithWebIdentity",
            "Condition": {
                "StringLike": {"token.actions.githubusercontent.com:sub": "repo:acme-example/*:*"}
            },
        }
    ],
}

_AWS_READONLY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Federated": _GH_PROVIDER},
            "Action": "sts:AssumeRoleWithWebIdentity",
            "Condition": {
                "StringEquals": {
                    "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
                    "token.actions.githubusercontent.com:sub": (
                        "repo:acme-example/web:ref:refs/heads/main"
                    ),
                    "token.actions.githubusercontent.com:repository": "acme-example/web",
                }
            },
        }
    ],
}

AWS_ROLES = {
    "RoleDetailList": [
        {
            "RoleName": "breakglass",
            "Arn": "arn:aws:iam::123456789012:role/breakglass",
            "AssumeRolePolicyDocument": json.dumps(_AWS_BREAKGLASS),
            "AttachedManagedPolicies": [{"PolicyName": "AdministratorAccess"}],
        },
        {
            "RoleName": "deploy-admin",
            "Arn": "arn:aws:iam::123456789012:role/deploy-admin",
            "AssumeRolePolicyDocument": json.dumps(_AWS_DEPLOY),
            "AttachedManagedPolicies": [{"PolicyName": "ReadOnlyAccess"}],
        },
        {
            "RoleName": "web-readonly",
            "Arn": "arn:aws:iam::123456789012:role/web-readonly",
            "AssumeRolePolicyDocument": json.dumps(_AWS_READONLY),
            "AttachedManagedPolicies": [{"PolicyName": "ReadOnlyAccess"}],
        },
    ]
}

GCP_PROVIDER = {
    "name": _GCP_NAME,
    "displayName": "deploy-gcp",
    "state": "ENABLED",
    "attributeCondition": "assertion.repository_owner == 'acme-example'",
    "attributeMapping": {
        "google.subject": "assertion.sub",
        "attribute.repository": "assertion.repository",
        "attribute.repository_owner": "assertion.repository_owner",
    },
    "oidc": {
        "issuerUri": "https://token.actions.githubusercontent.com",
        "allowedAudiences": [
            "https://iam.googleapis.com/projects/123456789012/locations/global/"
            "workloadIdentityPools/github-acme/providers/github-deploy"
        ],
    },
}

AZURE_CREDENTIALS = [
    {
        "id": "00000000-0000-4000-8000-0000000000aa",
        "name": "prod-deploy-pr",
        "clientId": "11111111-2222-4333-8444-555555555555",
        "issuer": "https://token.actions.githubusercontent.com",
        "subject": "repo:acme-example/web:pull_request",
        "audiences": ["api://AzureADTokenExchange"],
    },
    {
        "id": "00000000-0000-4000-8000-0000000000bb",
        "name": "web-readonly-azure",
        "clientId": "22222222-3333-4444-8555-666666666666",
        "issuer": "https://token.actions.githubusercontent.com",
        "subject": "repo:acme-example/web:environment:prod",
        "audiences": ["api://AzureADTokenExchange"],
    },
]

DEPLOY_YML = """\
name: deploy
on:
  push:
    branches: [main]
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

PREVIEW_YML = """\
name: preview
on:
  pull_request:
jobs:
  preview:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: azure/login@v2
        with:
          client-id: 11111111-2222-4333-8444-555555555555
          tenant-id: 33333333-4444-4555-8666-777777777777
"""

CI_YML = f"""\
name: ci
on:
  push:
jobs:
  check:
    runs-on: ubuntu-latest
    permissions:
      id-token: write
      contents: read
    steps:
      - uses: actions/checkout@v4
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: arn:aws:iam::123456789012:role/web-readonly
          aws-region: us-east-1
      - uses: google-github-actions/auth@v2
        with:
          workload_identity_provider: {_GCP_NAME}
"""


def write_demo(out_dir: Path) -> list[Path]:
    workflows = out_dir / "workflows"
    workflows.mkdir(parents=True, exist_ok=True)
    files = {
        out_dir / "aws-roles.json": json.dumps(AWS_ROLES, indent=2) + "\n",
        out_dir / "gcp-provider.json": json.dumps(GCP_PROVIDER, indent=2) + "\n",
        out_dir / "azure-credentials.json": json.dumps(AZURE_CREDENTIALS, indent=2) + "\n",
        workflows / "deploy.yml": DEPLOY_YML,
        workflows / "preview.yml": PREVIEW_YML,
        workflows / "ci.yml": CI_YML,
    }
    written: list[Path] = []
    for path, content in files.items():
        path.write_text(content, encoding="utf-8")
        written.append(path)
    return written
