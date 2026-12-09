# Demo: leaver reconcile

Shows that deactivating a user through a `UserLifecycle` shuts the user out everywhere, while a second user
(the control) is untouched. Two disposable users, a target and a control, are created, each gets one Keycloak
session and one RoleBinding; the leaver step is applied to the target only; an in-cluster Job then checks both.
Everything is fake data, in-cluster, and removed by `./run.sh cleanup`.

Written for, and rehearsed in CI (`.github/workflows/demo-leaver.yaml`, `ci/rehearse.sh`) against:

| component | version |
|---|---|
| identity-lifecycle | 0.6.3 |
| keycloak-config-kog | 0.16.0 (oasgen-provider / rest-dynamic-controller 0.98.0) |
| Keycloak | 26.6.3 |
| keycloak-config-kog (next installer tag) | 0.17.2 with oasgen-provider still 0.98.0; rehearsed as its own arm (it requires firstName, lastName and email on users, which are set; CRs measured about 2.5 minutes un-Ready per edit, so CI waits 12 minutes) |
| krateo-keycloak-realm | 0.7.2 (demo's version; realm `krateo`, `identityLifecycle.enabled`); also rehearsed at 0.7.5 |

The version actually running in an environment is the deployed release's chart version: read it with
`helm list -n krateo-system` (identity-lifecycle and its CRDs release), not from this table or from a pins file.

The newer stack is rehearsed as its own arms (base shape and the conflict arm):

| component | version |
|---|---|
| identity-lifecycle (chart and crds chart) | 0.7.2 |
| keycloak-config-kog | 0.17.2 |
| oasgen-provider (crds, rest-dynamic-controller) | 1.11.0 (CR edits settle in about 7 seconds, against about 2.5 minutes on 0.98.0; CI still waits 12 minutes) |
| krateo-keycloak-realm | 0.7.5 |
| Keycloak | 26.6.3 (keycloak chart 0.4.2 default) |

Changes in identity-lifecycle 0.7.x that were checked against this runbook: `accessRequest.deciders` now defaults to the
realm baseline's `admins` group, the AgentClientRequest feature (off by default; its render refuses without the
KeycloakClientEnablement CRD from keycloak-config-kog 0.17.0 or later) and chart RBAC additions for the deciders Role
only. The leaver controller's reading of `spec.identityProvider` and the Role `identity-lifecycle-idp-secrets` are
unchanged, so the runbook needs no change on 0.7.2.

Not part of any release. It is read by hand and run by `run.sh`; nothing in it is installed by a chart.

## What gets created (all labelled `app.kubernetes.io/part-of=leaver-demo`)

| object | where |
|---|---|
| Namespace `leaver-test` (the only namespace the UserLifecycle scans) | cluster |
| Role + RoleBinding `leaver-check` (read RoleBindings of the test namespace) | `leaver-test` |
| RoleBindings `leaver-target`, `leaver-control` (built-in `view`, `User` subject) | `leaver-test` |
| KeycloakUser `leaver-target`, `leaver-control` (default deletion policy) | `krateo-system` |
| KeycloakClient `leaver-test` (public, password grant only; never `portal`) | `krateo-system` |
| KeycloakClient `leaver-reader` (confidential, service account only) and KeycloakServiceAccountRoleMapping `leaver-reader-roles` (exactly realm-management `view-users`) | `krateo-system` |
| Secrets `leaver-target-user`, `leaver-control-user` (key `password`), `leaver-reader-client` (key `secret`), all generated in-cluster | `krateo-system` |
| ConfigMap `leaver-scripts`, ConfigMap `leaver-run` (holds `t0`) | `krateo-system` |
| ServiceAccounts `leaver-seed`, `leaver-session`, `leaver-check`; Role + RoleBinding `leaver-seed` | `krateo-system` |
| ClusterRole + ClusterRoleBinding `leaver-check` (get the one UserLifecycle `leaver-target`) | cluster |
| Role + RoleBinding `leaver-check-events` (list Events) | `default` |
| Jobs `leaver-seed`, `leaver-session`, `leaver-check-before`, `leaver-check-after` | `krateo-system` |
| UserLifecycle `leaver-target` (target only) | cluster |

The users are KeycloakUser CRs through `configurationRef` `krateo-system/keycloak-admin`. Nothing here calls the
Keycloak admin API to create or change anything. Passwords come from the Secrets through the CR's
`credentials[].valueSecretRef` (supported by keycloak-config-kog 0.16.0): the CR holds a Secret name, never a value.

## Inputs

Explicit, none secret, all printed by `./run.sh params` (set from your local copy of `demo.env.template`):

| input | example | meaning |
|---|---|---|
| `IL_IDP_BASE_URL` | `https://<keycloak-host>` | the UserLifecycle's `spec.identityProvider.baseURL` |
| `IL_IDP_REALM` | `krateo` | `spec.identityProvider.realm` |
| `IL_IDP_CLIENT_ID` | `identity-lifecycle` | `spec.identityProvider.clientID` |
| `IL_IDP_SECRET_NAME` / `_KEY` | `identity-lifecycle-idp` / `clientSecret` | `spec.identityProvider.clientSecretRef` (namespace `krateo-system`) |
| `KC_ISSUER` | `https://<keycloak-host>/realms/<realm>` | the issuer exactly as set; printed, never rebuilt from host and path (the discovery document is the authority) |
| `KC_INTERNAL_URL` | the public URL, or the in-cluster Service URL | Keycloak as the Jobs reach it |
| `IDENTITY_RESOURCE` | unset | optional `<group>/<version>/<resource>` listed in the UserLifecycle |

Where these come from: copy `demo.env.template` to `demo.local.env` (untracked, listed in `.gitignore`) and fill it in from the target environment's Installer CR (`componentValues.identity-lifecycle.accessRequest.keycloak`); `run.sh` refuses to run while a `<placeholder>` is left. The chart values hold the Keycloak connection under `accessRequest.keycloak` (`url`,
`realm`, `issuer`, `clientId`, `clientSecretRef`); `identityProvider` holds only `secretNamespaces` and `secretRefs`.
The leaver controller (0.6.3 and 0.7.2) does NOT read `accessRequest.keycloak`: it reads the UserLifecycle's own
`spec.identityProvider` (`internal/controllers/userlifecycle/userlifecycle.go` lines 130 to 137, the secret at line
132). Your local env file copies the target environment's `accessRequest.keycloak` values into that block. The realm of the demo's own CRs
(users, clients) is fixed `krateo` in the manifests.

## Precondition on demo (checked, not assumed)

The controller reads the UserLifecycle's client Secret directly, so a Role in `krateo-system` must allow `get` on
secrets with no `resourceNames` or with `identity-lifecycle-idp` in them. `./run.sh precheck` (run first by `apply` and
`leave`, and stopping before anything is created if it fails) reads only the Roles' rules, never the Secret. Demo's
values: `identityProvider.secretNamespaces=[krateo-system]` and `secretRefs=[]`, which at 0.6.3 renders Role
`krateo-system/identity-lifecycle-idp-secrets` with `get` on secrets and no `resourceNames`, so every Secret in
`krateo-system` (including `identity-lifecycle-idp`) is readable and the check passes. A later roll narrows it to `secretRefs: [identity-lifecycle-idp]`, which renders Role
`identity-lifecycle-idp-secret-refs` with `resourceNames: [identity-lifecycle-idp]`; the check passes for that shape too. It needs `jq` and read access
to Roles in `krateo-system`.

## Apply order and what each step prints

There is no implicit cluster. `run.sh` requires a kubeconfig file (`--kubeconfig`, or `KUBECONFIG`) and a context
(`--context`, or `CONTEXT`), passes both to every kubectl call, and before `apply`, `session`, `leave` and `cleanup`
prints the kubeconfig, context and API server URL and asks you to type the context name (`--yes` skips the question; CI
only). Every kind is fully qualified (`keycloakusers.keycloak.ogen.krateo.io`, `jobs.batch`, ...). Credentials are never
printed.

```
set -a; . ./demo.local.env; set +a
R="./run.sh --kubeconfig <file> --context <name>"
$R apply          # 1
$R session        # 2
$R check-before   # 3
$R leave          # 4
$R check-after    # 5
$R params         # 6
$R cleanup        # 7
```

1. `apply`: the precheck, then namespace, scripts and RBAC, the seed Job (prints `created secret/<name> (key: password)`), the test
   client, the two users (waits for Ready), the RoleBindings. Ends by listing the CRs.
2. `session`: prints `session opened for leaver-target` and `session opened for leaver-control`.
3. `check-before`: baseline, `PASS`/`FAIL` lines of booleans and counts, then `RESULT n/n checks passed (before)`.
4. `leave`: prints `t0=<UTC time>` (`date -u +%Y-%m-%dT%H:%M:%SZ`, taken immediately before anything is applied; also
   stored in ConfigMap `leaver-run` with the inputs), applies the
   UserLifecycle, prints `ul_uid=<metadata.uid>` (read with `kubectl get ... -o jsonpath='{.metadata.uid}'` right
   after creation), waits for `PHASE Deprovisioned`.
5. `check-after`: prints `RESULT n/n checks passed (after)`.
6. `params`: prints the audit-store parameters (below).
7. `cleanup`: removes exactly the objects in the table above (below).

### Pass conditions

`check-before` (all must be true): target and control `enabled=True`, `sessions=1` each, both RoleBindings
present, no UserLifecycle events for either.

`check-after` (all must be true; the Job prints which expectation applied):

* target: `enabled=False`, `sessions=0`, RoleBinding gone, Events `IdentityProviderUserDisabled`,
  `BackChannelLogoutFired`, `GrantRevoked` once each; `IdentityDeprovisioned` 0 times (see "Which grants"
  below); UserLifecycle `phase=Deprovisioned`, `sessionsRevocation=Revoked`;
* control: `enabled=True`, `sessions=1`, RoleBinding present, no Events.

## Keycloak users managed by keycloak-config-kog

keycloak-config-kog and identity-lifecycle would both write a user's `enabled`. A user identity-lifecycle may
deactivate must NOT keep declaring `enabled` in its KeycloakUser: `UserRepresentation.enabled` is optional in
keycloak-config-kog 0.16.0, and Keycloak's user update leaves `enabled` unchanged when the body omits it. A CR that kept
`enabled: true` would be reverted to enabled by keycloak-config-kog at its next poll. But a user created WITHOUT
`enabled` is created disabled by Keycloak (measured in CI: the password grant answers `invalid_grant`). So `apply`
creates both users with `enabled: true`, waits for Ready, then re-applies the CRs without `enabled`: from then on
keycloak-config-kog does not own the field, and the leaver step needs no pause. CI measures both sides: the main arms
show the target still disabled 7 minutes after the leaver (at least two poll intervals, the observed interval printed
from the controller's log), and a conflict arm keeps `enabled: true` declared on the target and asserts it is
re-enabled. Never set `DECLARE_ENABLED=1` on demo; it exists only for that arm.

Current stopgap and the real fix: the two-step above (create with `enabled: true`, then re-apply without it) works around
keycloak-config-kog treating `enabled` as an always-reconciled field. The fix is a create-only `enabled`, tracked in
krateo-blueprints/keycloak-provider-kog#111; when it ships, the two-step goes.

## What the run protects

* **Label guard.** Everything the run creates carries `app.kubernetes.io/part-of=leaver-demo`. `apply` REFUSES, creating
  nothing, if any object it would create (namespace, ServiceAccounts, Roles, Secrets, Jobs, KeycloakUsers, KeycloakClients,
  the role mapping, the UserLifecycle, ...) already exists without that label.
* **uid record.** `apply` records the uid of each object it creates in ConfigMap `leaver-run`; `cleanup` deletes an object
  only if it still carries the label AND has the recorded uid, never by bare name.
* **Protected objects.** At `apply`, the uid of every KeycloakUser and KeycloakUserConfiguration in `krateo-system` that
  does NOT carry the label (the personas and the shared Configuration) is recorded; the count and object names are
  printed, never their spec. `cleanup` asserts each still exists with the same uid and fails otherwise. `leave` refuses
  if the UserLifecycle's username is the username of any such user.
* The CI rehearsal plants a persona-like KeycloakUser without the label next to the realm chart's `keycloak-admin`
  Configuration and asserts, after the leaver and after cleanup, that their uid and generation are unchanged (the
  resourceVersion is printed too; controllers may move it with status writes) and that the persona is still enabled in
  Keycloak. It also asserts that `apply` refuses when an own-named object lacks the label, and that `run.sh` refuses
  without a kubeconfig or a context.

## Failure and recovery

| where it fails | state | recover |
|---|---|---|
| `precheck` / label guard | nothing created | fix the cause, re-run |
| `apply` between the two user applies | users exist with `enabled: true` declared | re-run `apply` (idempotent; it re-applies without `enabled`) |
| `apply` elsewhere | the objects recorded so far exist | re-run `apply`, or `cleanup` |
| `session` | Jobs only | read the Job log (`error=` code), fix, re-run `session` |
| `leave` (phase not Deprovisioned in 5 minutes; it exits non-zero and prints the conditions) | UserLifecycle exists, partially applied | read the conditions and the controller log; re-run `leave` is safe (the controller is idempotent); `cleanup` removes it |
| `cleanup` partly fails | what could not be deleted is named | fix (for example an uid or label mismatch is NOT deleted: investigate), re-run `cleanup` |

## Which grants identity-lifecycle 0.6.3 revokes

From the 0.6.3 source and chart:

* always: RoleBindings in `spec.targetNamespaces` with an RBAC `User` subject named `spec.username` (or labelled
  `identity.krateo.io/user=<username>`); ClusterRoleBindings with such a subject or label; the user's Keycloak
  client consents and offline sessions;
* only what `spec.identityResources` lists, and only for kinds the chart's `identityResources` value granted the
  controller `delete` on (default `[]`). `groupmemberships` is always granted to the controller but a
  UserLifecycle must still list it.

This demo uses RoleBindings only, so a leaver produces 3 Events and 3 audit records
(`deactivate.user`, `session.logout`, `revoke.binding`), and demo's values have no `identityResources` key (chart
default `[]`), so 3 is the expected demo shape. A fourth Event (`IdentityDeprovisioned`) and a fourth
audit record (`revoke.identity`), as in `hack/e2e-kind.sh`, appear only if the UserLifecycle lists an identity
resource that exists for the user: set `IDENTITY_RESOURCE=<group>/<version>/<resource>` for `run.sh`; the
UserLifecycle then lists it and the check Job expects 4 Events (the expectation is derived from that one input; CI
rehearses both). The e2e test CRD `grants.e2e.krateo.io` does not exist on demo and is not used.

## Audit-store parameters (for the audit-store queries on `krateo_audit`)

`./run.sh params` prints all four, none of them secret:

| parameter | value | read with |
|---|---|---|
| `{user}` | `leaver-target` | fixed |
| `{control}` | `leaver-control` | fixed |
| `{ul_uid}` | the UserLifecycle's `metadata.uid`; equals `krateo.audit.cause_ref.uid` on every record | `kubectl get userlifecycles.identity.krateo.io leaver-target -o jsonpath='{.metadata.uid}'` |
| `{t0}` | UTC time taken immediately before the leaver step (`date -u +%Y-%m-%dT%H:%M:%SZ`) | `kubectl -n krateo-system get configmaps leaver-run -o jsonpath='{.data.t0}'` |

`params` also prints the identityProvider fields and Keycloak base URL used, and the issuer, as evidence. Read
`{ul_uid}` before `cleanup`: deleting the UserLifecycle removes it.

## Notes

* **https is not rehearsed.** The template points the Jobs and the UserLifecycle at the public https Keycloak URL; CI uses
  the in-cluster http Service. `session` therefore stops, prints the URL and asks for confirmation before any Job runs.
* **Secrets never printed.** The check Job reads its client secret from a mounted file and sends it in one request body;
  no path prints a request, a response body or the secret (errors print an exception type or Keycloak's `error` code).
* **Events access is scoped.** The check Job lists Events only in the `default` namespace (where Events of the
  cluster-scoped UserLifecycle are recorded) and may `get` only the UserLifecycle named `leaver-target`.

## Side effects: none on tenants

The session Job talks to Keycloak directly through the test client and never signs in through authn. So no
`*-clientconfig` Secret is created, and neither tenant onboarding nor the legacy tenant-namespace policy fires.

## Cleanup

`./run.sh cleanup` deletes, in reverse creation order, ONLY the objects recorded in ConfigMap `leaver-run` that still carry
the label and the recorded uid (nothing is deleted by bare name or by a label sweep):

1. UserLifecycle `leaver-target`;
2. Jobs `leaver-seed`, `leaver-session`, `leaver-check-before`, `leaver-check-after`;
3. KeycloakUsers `leaver-target`, `leaver-control` (the default deletion policy deletes the realm users), then
   KeycloakServiceAccountRoleMapping `leaver-reader-roles`, then KeycloakClients `leaver-reader` and `leaver-test`;
4. Secrets `leaver-target-user`, `leaver-control-user`, `leaver-reader-client`;
5. Role and RoleBinding `leaver-check-events` (namespace `default`), ConfigMap `leaver-scripts`, ClusterRole and
   ClusterRoleBinding `leaver-check`, Role and RoleBinding `leaver-seed`, the three ServiceAccounts;
6. Namespace `leaver-test` (with its RoleBindings and Role).

It then checks that both KeycloakUser CRs are gone (`not found`; their finalizer deleted the realm users), asserts the
protected objects are unchanged (count and names printed), deletes ConfigMap `leaver-run`, and lists the labelled objects
still present, which should be empty. The CI rehearsal additionally asks Keycloak itself that both users and both
clients are gone.

The audit records written by the leaver stay in `krateo_audit` by design.

## Open questions for the owner

1. **Keycloak read path (resolved).** The check Job signs in as its own client `leaver-reader` (GET only), whose
   service account holds only realm-management `view-users`. It never mounts the controller's secret. It needs a
   `KeycloakServiceAccountRoleMappingConfiguration` named `keycloak-admin` in `krateo-system`, which
   krateo-keycloak-realm renders when `identityLifecycle.enabled` is true.
2. **Which grant kinds demo revokes.** Confirmed absent on demo (no `identityResources` key, chart default `[]`), so RoleBindings only: 3 Events, 3 audit
   records.
3. **Secret read.** Resolved by the precheck above (demo's `secretNamespaces` Role covers the Secret).
4. **Realm side effects.** The test client needs the password grant; the realm's user profile and any realm-wide
   required actions must allow a user with first name, last name and a verified `@example.invalid` email to sign in
   without prompts. CI covers the realm chart's defaults.
5. **keycloak-config-kog 0.17.x** requires the same fields (firstName, lastName) that are set here; it was not
   rehearsed.
