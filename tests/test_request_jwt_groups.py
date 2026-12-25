# kiro-classification: public
"""Tenant and egress-group resolution under a JWT (Cognito) authorizer (security fix).

The control plane must not take the tenant isolation boundary from a user-writable claim. Under a
JWT authorizer the Tenant and the egress policy group come from admin-controlled Cognito groups
(`tenant:<id>` / `egress:<group>`), which a user cannot self-assign. The raw `custom:tenantId` /
`custom:egress_policy` claims are trusted only under the opt-in TRUST_JWT_TENANT_CLAIM flag.

These are pure event-parsing assertions — the same no-deploy reproduction the advisory describes —
so they validate the fix without a Cognito deployment.
"""

from __future__ import annotations

import pytest

from control_plane.api.request import (
    TRUST_JWT_CLAIM_VAR,
    extract_policy_group,
    verified_caller_identity,
)


def _jwt_event(claims: dict) -> dict:
    """A payload-format-2.0 invocation carrying a Cognito JWT authorizer's claims."""
    return {
        "version": "2.0",
        "rawPath": "/sessions",
        "requestContext": {
            "http": {"method": "GET"},
            "authorizer": {"jwt": {"claims": claims}},
        },
    }


@pytest.fixture(autouse=True)
def _flag_off_by_default(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(TRUST_JWT_CLAIM_VAR, raising=False)


# --- The exploit: a user-set claim must not become the Tenant ----------------------------------


@pytest.mark.parametrize("victim", ["acme-corp", "globex", "operator"])
def test_a_forged_custom_tenant_claim_is_not_trusted_by_default(victim: str) -> None:
    """The reported attack: a self-set custom:tenantId with no backing group resolves to no Tenant."""
    identity = verified_caller_identity(
        _jwt_event({"sub": "attacker", "custom:tenantId": victim})
    )
    assert identity.caller_identity == "attacker"
    assert identity.tenant_id is None


def test_a_tenant_group_wins_over_a_conflicting_forged_claim() -> None:
    identity = verified_caller_identity(
        _jwt_event(
            {
                "sub": "u1",
                "cognito:groups": ["tenant:acme-corp"],
                "custom:tenantId": "globex",
            }
        )
    )
    assert identity.tenant_id == "acme-corp"


# --- The admin-controlled group is the source of truth -----------------------------------------


def test_tenant_comes_from_the_tenant_group() -> None:
    identity = verified_caller_identity(
        _jwt_event({"sub": "u1", "cognito:groups": ["tenant:acme-corp", "staff"]})
    )
    assert identity.tenant_id == "acme-corp"


def test_multiple_tenant_groups_deny_rather_than_pick_one() -> None:
    identity = verified_caller_identity(
        _jwt_event(
            {"sub": "u1", "cognito:groups": ["tenant:acme-corp", "tenant:globex"]}
        )
    )
    assert identity.tenant_id is None


def test_no_groups_and_no_flag_yields_no_tenant() -> None:
    assert verified_caller_identity(_jwt_event({"sub": "u1"})).tenant_id is None


# --- Egress policy group, same rules -----------------------------------------------------------


def test_egress_group_resolves_and_raw_claim_is_ignored_by_default() -> None:
    event = _jwt_event(
        {
            "sub": "u1",
            "cognito:groups": ["tenant:acme-corp", "egress:developer"],
            "custom:egress_policy": "admin",
        }
    )
    assert extract_policy_group(event) == "developer"


def test_egress_raw_claim_alone_is_ignored_by_default() -> None:
    event = _jwt_event({"sub": "u1", "custom:egress_policy": "admin"})
    assert extract_policy_group(event) == ""


# --- The groups claim arrives in two shapes ----------------------------------------------------


def test_groups_claim_parses_the_stringified_array_form() -> None:
    event = _jwt_event(
        {"sub": "u1", "cognito:groups": "[tenant:acme-corp egress:developer]"}
    )
    assert verified_caller_identity(event).tenant_id == "acme-corp"
    assert extract_policy_group(event) == "developer"


def test_groups_claim_parses_the_comma_separated_string_form() -> None:
    event = _jwt_event(
        {"sub": "u1", "cognito:groups": "tenant:acme-corp,egress:analyst"}
    )
    assert verified_caller_identity(event).tenant_id == "acme-corp"
    assert extract_policy_group(event) == "analyst"


# --- The opt-in escape hatch -------------------------------------------------------------------


def test_opt_in_flag_restores_trust_in_the_raw_claims(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """For deployments whose IdP stamps the claim from a trusted, admin-only source."""
    monkeypatch.setenv(TRUST_JWT_CLAIM_VAR, "true")
    event = _jwt_event(
        {"sub": "u1", "custom:tenantId": "acme-corp", "custom:egress_policy": "admin"}
    )
    assert verified_caller_identity(event).tenant_id == "acme-corp"
    assert extract_policy_group(event) == "admin"


# --- No regression on the other two auth paths -------------------------------------------------


def test_lambda_authorizer_path_is_unchanged() -> None:
    event = {
        "version": "2.0",
        "rawPath": "/sessions",
        "requestContext": {
            "http": {"method": "GET"},
            "authorizer": {
                "lambda": {
                    "principalId": "p1",
                    "tenantId": "acme-corp",
                    "policyGroup": "developer",
                }
            },
        },
    }
    identity = verified_caller_identity(event)
    assert identity.caller_identity == "p1"
    assert identity.tenant_id == "acme-corp"
    assert extract_policy_group(event) == "developer"


def test_iam_sigv4_path_is_unchanged() -> None:
    arn = "arn:aws:sts::123456789012:assumed-role/Caller/session"
    event = {
        "version": "2.0",
        "rawPath": "/sessions",
        "requestContext": {
            "http": {"method": "GET"},
            "authorizer": {"iam": {"userArn": arn}},
        },
    }
    identity = verified_caller_identity(event)
    assert identity.caller_identity == arn
    # single-tenant FixedTenantResolver ignores this; extraction simply carries no tenant attribute
    assert identity.tenant_id is None
