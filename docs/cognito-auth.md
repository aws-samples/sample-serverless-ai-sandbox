> **⚠️ SECURITY (fixed December 2026, PR #33).**
> Under a Cognito JWT authorizer the control plane resolves the tenant and egress policy group from
> **admin-controlled Cognito groups** — `tenant:<id>` and `egress:<group>` (the `cognito:groups`
> claim), which a user cannot self-assign. The user-writable `custom:tenantId` / `custom:egress_policy`
> claims are **ignored** unless you set `TRUST_JWT_TENANT_CLAIM=true` (safe only when your IdP stamps
> them from a trusted, admin-only source). Follow this guide as written: assign tenants via groups,
> keep self sign-up disabled (`AllowAdminCreateUserOnly=true`), and restrict the app client's write
> attributes (`--write-attributes email`).
>
> **If you deployed a multi-tenant Cognito setup from a commit before PR #33, you were affected** —
> earlier versions trusted the user-writable `custom:tenantId` claim, so a user could place
> themselves in another tenant. Update the control plane, move tenant/egress assignment to Cognito
> groups, and audit existing users. See this repository's Security Advisory.


# Cognito Integration Guide

The sandbox ships with a **Lambda authorizer** using bearer tokens for multi-tenant
authentication. For production deployments, replace it with a **Cognito JWT authorizer**
for native JWT validation, user management, federation, and MFA.

## What changes

| Component | Current (Lambda authorizer) | Target (Cognito JWT) |
|-----------|---------------------------|---------------------|
| Auth type | Bearer token → Lambda function → tenantId | JWT → API Gateway JWT authorizer → tenantId |
| Token source | Hardcoded in authorizer code | Cognito User Pool issues JWTs |
| Tenant mapping | Token lookup table in Lambda | JWT `custom:tenantId` claim or `sub` |
| User management | Manual (add tokens to Lambda) | Cognito hosted UI, federation, MFA |
| Token refresh | None (static tokens) | Cognito refresh tokens (automatic) |
| Per-request cost | Lambda invocation (~$0.20/1M) | Zero (API Gateway validates JWT natively) |

## How to migrate

### 1. Create a Cognito User Pool

```bash
# Basic (tenant isolation only):
# AllowAdminCreateUserOnly=true disables self sign-up: only admins create users and set tenantId.
aws cognito-idp create-user-pool \
  --pool-name sandbox-users \
  --schema Name=tenantId,AttributeDataType=String,Mutable=true \
  --auto-verified-attributes email \
  --admin-create-user-config AllowAdminCreateUserOnly=true \
  --policies 'PasswordPolicy={MinimumLength=12}'

# With per-group egress (tenant isolation + per-user egress policies):
# See "Per-group egress" section below for the full command.
```


> **Per-group egress**: To enable per-user egress policies with Cognito, add the
> `custom:egress_policy` attribute to the user pool schema. This attribute controls
> which egress policy group applies to a user's sessions (e.g., `developer`, `analyst`).
> Users without this attribute get the tenant default or global default policy.

```bash
# AllowAdminCreateUserOnly=true disables self sign-up: only admins create users and set the
# tenantId / egress_policy attributes.
aws cognito-idp create-user-pool \
  --pool-name sandbox-users \
  --schema \
    Name=tenantId,AttributeDataType=String,Mutable=true \
    Name=egress_policy,AttributeDataType=String,Mutable=true \
  --auto-verified-attributes email \
  --admin-create-user-config AllowAdminCreateUserOnly=true \
  --policies 'PasswordPolicy={MinimumLength=12,RequireUppercase=true,RequireLowercase=true,RequireNumbers=true,RequireSymbols=true}'
```

Assign each user's tenant and egress group through **admin-controlled Cognito groups**. A user
cannot self-assign a group, so this is what the control plane trusts by default. Create the groups
once, create the user, then add the user to a `tenant:<id>` group (and optionally an
`egress:<group>` group):

```bash
# Groups (create once per tenant / per egress policy)
aws cognito-idp create-group --user-pool-id <pool-id> --group-name tenant:acme-corp
aws cognito-idp create-group --user-pool-id <pool-id> --group-name egress:developer

# User, then membership
aws cognito-idp admin-create-user --user-pool-id <pool-id> --username developer@example.com
aws cognito-idp admin-add-user-to-group --user-pool-id <pool-id> \
  --username developer@example.com --group-name tenant:acme-corp
aws cognito-idp admin-add-user-to-group --user-pool-id <pool-id> \
  --username developer@example.com --group-name egress:developer
```

The control plane reads the tenant from the single `tenant:<id>` group and the egress policy from
the single `egress:<group>` group (the `cognito:groups` claim). A user in two `tenant:` groups is
refused rather than placed in either. A user with no `egress:` group gets the tenant default or
global default policy.

> The `custom:tenantId` / `custom:egress_policy` **attributes are ignored by default** — reading a
> user-settable claim as the tenant boundary was the cause of the tenant-isolation advisory. To
> trust those claims anyway (only if your IdP stamps them from a trusted, admin-only source such as
> a Cognito pre-token-generation Lambda), set the control plane env var `TRUST_JWT_TENANT_CLAIM=true`.

### Policy resolution chain

For every session, the API handler resolves the egress policy group:

```
1. Cognito group egress:<group> (JWT)            → e.g., "developer"
   OR Lambda authorizer context policyGroup      → e.g., "developer"
   OR IAM tag SandboxEgressPolicy (SigV4)        → e.g., "developer"
2. If none → "default"
   (the custom:egress_policy claim is read only when TRUST_JWT_TENANT_CLAIM=true)
```

The proxy then applies the matching policy:

```
EGRESS_POLICY#GROUP#developer    → group-specific rules (if exists)
EGRESS_POLICY#TENANT#acme-corp   → tenant default (if exists)
EGRESS_POLICY                    → global default (fallback)
```

### 2. Create an App Client

```bash
# --write-attributes deliberately OMITS custom:tenantId and custom:egress_policy so a signed-in
# user cannot change their own tenant/egress via UpdateUserAttributes. --read-attributes still
# includes them so they appear in the issued JWT for the authorizer. Admins set them with the
# admin-* APIs (e.g. admin-create-user / admin-update-user-attributes), which bypass these limits.
# WARNING: if you omit --write-attributes entirely, the client defaults to writing ALL attributes,
# which re-opens the tenant-forgery issue.
aws cognito-idp create-user-pool-client \
  --user-pool-id <pool-id> \
  --client-name sandbox-client \
  --no-generate-secret \
  --explicit-auth-flows ALLOW_USER_SRP_AUTH ALLOW_REFRESH_TOKEN_AUTH \
  --supported-identity-providers COGNITO \
  --read-attributes email custom:tenantId custom:egress_policy \
  --write-attributes email
```

### 3. Replace the Lambda authorizer in ControlPlaneStack

In the CDK code, replace the Lambda authorizer with a JWT authorizer:

```python
from aws_cdk import aws_apigatewayv2 as apigwv2

jwt_authorizer = apigwv2.HttpJwtAuthorizer(
    "CognitoAuth",
    jwt_issuer=f"https://cognito-idp.{region}.amazonaws.com/{user_pool_id}",
    jwt_audience=[app_client_id],
)

# Apply to the HTTP API
api.add_routes(
    path="/sessions",
    methods=[apigwv2.HttpMethod.POST],
    authorizer=jwt_authorizer,
    integration=api_handler_integration,
)
```

### 4. Tenant resolution (no code change needed)

You do **not** edit `tenant_of()`. Under a JWT authorizer the control plane already resolves the
tenant from the admin-controlled `tenant:<id>` Cognito group (the `cognito:groups` claim) — create
the group and add users to it as shown in step 1. A user-settable `custom:tenantId` claim is
deliberately **not** trusted by default; that was the cause of the tenant-isolation advisory.

Opt back into reading the raw claim only if your identity provider stamps `custom:tenantId` from a
trusted, admin-only source (e.g. a Cognito pre-token-generation Lambda), by setting the control
plane environment variable `TRUST_JWT_TENANT_CLAIM=true`.

### 5. Update SDK auth

Replace `BearerAuth` with Cognito token acquisition:

```python
from agent_sandbox import SandboxClient

# Before: static bearer token
client = SandboxClient(api_url="...", token="demo-token-tenant-a")

# After: Cognito JWT (use boto3 cognito-idp or any OIDC library)
import boto3

cognito = boto3.client("cognito-idp")
auth = cognito.initiate_auth(
    ClientId="<app-client-id>",
    AuthFlow="USER_SRP_AUTH",
    AuthParameters={"USERNAME": "user@example.com", "SRP_A": "..."},
)
id_token = auth["AuthenticationResult"]["IdToken"]
client = SandboxClient(api_url="...", token=id_token)
```

## Coexistence

The Lambda authorizer and Cognito JWT authorizer can coexist:
- Use Cognito JWT on production routes
- Keep the Lambda authorizer on development/testing routes
- The `tenant_of()` function handles both (see step 4 above)

## When to migrate

- **Development/demo**: Lambda authorizer is fine. Zero setup, hardcoded tokens.
- **Production with < 10 users**: Lambda authorizer still works. Add tokens manually.
- **Production with user management needs**: Migrate to Cognito. You get: admin-managed users,
  password reset, MFA, social federation (Google, SAML), and zero per-request Lambda cost.
  Note: keep self sign-up **disabled** (see the security banner) so tenant assignment stays
  administrator-controlled; if you enable self sign-up, users must not be able to set their own
  `custom:tenantId` / `custom:egress_policy`.
