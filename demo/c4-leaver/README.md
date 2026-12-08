# C4 demo: JML leaver reconcile

Shows that deactivating a user through a `UserLifecycle` shuts the user out everywhere, while a second user
(the control) is untouched. Two disposable users, a target and a control, are created, each gets one Keycloak
session and one RoleBinding; the leaver step is applied to the target only; an in-cluster Job then checks both.
Everything is fake data, in-cluster, and removed by `./run.sh cleanup`.

Written for, and rehearsed in CI (`.github/workflows/demo-c4-leaver.yaml`, `ci/rehearse.sh`) against:

| component | version |
|---|---|
| identity-lifecycle | 0.6.3 |
| keycloak-config-kog | 0.16.0 (oasgen-provider / rest-dynamic-controller 0.98.0) |
| Keycloak | 26.6.3 |
| krateo-keycloak-realm | 0.7.5 (realm `krateo`, with `identityLifecycle.enabled`) |

Not part of any release. It is read by hand and run by `run.sh`; nothing in it is installed by a chart.

## What gets created (all labelled `app.kubernetes.io/part-of=c4-leaver-demo`)

| object | where |
|---|---|
| Namespace `c4-leaver-test` (the only namespace the UserLifecycle scans) | cluster |
| Role + RoleBinding `c4-leaver-check` (read RoleBindings of the test namespace) | `c4-leaver-test` |
| RoleBindings `c4-leaver-target`, `c4-leaver-control` (built-in `view`, `User` subject) | `c4-leaver-test` |
| KeycloakUser `c4-leaver-target`, `c4-leaver-control` (default deletion policy) | `krateo-system` |
| KeycloakClient `c4-leaver-test` (public, password grant only; never `portal`) | `krateo-system` |
| Secrets `c4-leaver-target-user`, `c4-leaver-control-user` (key `password`, generated in-cluster) | `krateo-system` |
| ConfigMap `c4-leaver-scripts`, ConfigMap `c4-leaver-run` (holds `t0`) | `krateo-system` |
| ServiceAccounts `c4-leaver-seed`, `c4-leaver-session`, `c4-leaver-check`; Role + RoleBinding `c4-leaver-seed` | `krateo-system` |
| ClusterRole + ClusterRoleBinding `c4-leaver-check` (get/list events and userlifecycles) | cluster |
| Jobs `c4-leaver-seed`, `c4-leaver-session`, `c4-leaver-check-before`, `c4-leaver-check-after` | `krateo-system` |
| UserLifecycle `c4-leaver-target` (target only) | cluster |

The users are KeycloakUser CRs through `configurationRef` `krateo-system/keycloak-admin`. Nothing here calls the
Keycloak admin API to create or change anything. Passwords come from the Secrets through the CR's
`credentials[].valueSecretRef` (supported by keycloak-config-kog 0.16.0): the CR holds a Secret name, never a value.

## Inputs

* `KC_INTERNAL_URL`: Keycloak as demo's pods reach it, no trailing slash (the Service URL).
* `IL_IDP_BASE_URL` (optional, default `KC_INTERNAL_URL`): demo's own `identityProvider.baseURL` for
  identity-lifecycle. The UserLifecycle copies it; use demo's value.

Both are required values to confirm against the demo cluster. The realm (`krateo`), client (`identity-lifecycle`)
and Secret (`krateo-system/identity-lifecycle-idp`, key `clientSecret`) are the krateo-keycloak-realm chart's names.

## Apply order and what each step prints

Run from this directory with `KUBECONFIG` pointing at the demo cluster. Credentials are never printed.

```
export KC_INTERNAL_URL=http://keycloak-service.keycloak-system.svc.cluster.local:8080   # confirm on demo
./run.sh apply          # 1
./run.sh session        # 2
./run.sh check-before   # 3
./run.sh leave          # 4
./run.sh check-after    # 5
./run.sh params         # 6
./run.sh cleanup        # 7
```

1. `apply`: namespace, scripts and RBAC, the seed Job (prints `created secret/<name> (key: password)`), the test
   client, the two users (waits for Ready), the RoleBindings. Ends by listing the CRs.
2. `session`: prints `session opened for c4-leaver-target` and `session opened for c4-leaver-control`.
3. `check-before`: baseline, `PASS`/`FAIL` lines of booleans and counts, then `RESULT n/n checks passed (before)`.
4. `leave`: prints `t0=<UTC time>` (also stored in ConfigMap `c4-leaver-run`), pauses the target's KeycloakUser (see
   below), applies the UserLifecycle, waits for `PHASE Deprovisioned`.
5. `check-after`: prints `RESULT n/n checks passed (after)`.
6. `params`: prints the audit-store parameters (below).
7. `cleanup`: removes exactly the objects in the table above (below).

### Pass conditions

`check-before` (all must be true): target and control `enabled=True`, `sessions=1` each, both RoleBindings
present, no UserLifecycle events for either.

`check-after` (all must be true):

* target: `enabled=False`, `sessions=0`, RoleBinding gone, Events `IdentityProviderUserDisabled`,
  `BackChannelLogoutFired`, `GrantRevoked` once each; `IdentityDeprovisioned` 0 times (see "Which grants"
  below); UserLifecycle `phase=Deprovisioned`, `sessionsRevocation=Revoked`;
* control: `enabled=True`, `sessions=1`, RoleBinding present, no Events.

### The leaver step pauses the target's KeycloakUser

The KeycloakUser CR says `enabled: true`. keycloak-config-kog reconciles it and would set the disabled account back
to enabled at its next poll, undoing the leaver. `leave` therefore annotates the TARGET's KeycloakUser
`krateo.io/paused=true` before applying the UserLifecycle, so identity-lifecycle alone drives the account.
`cleanup` removes the annotation before it deletes the CR (a paused CR is not reconciled, so not deleted either).
CI proves the account stays disabled 200 s after the leaver.

## Which grants identity-lifecycle 0.6.3 revokes

From the 0.6.3 source and chart:

* always: RoleBindings in `spec.targetNamespaces` with an RBAC `User` subject named `spec.username` (or labelled
  `identity.krateo.io/user=<username>`); ClusterRoleBindings with such a subject or label; the user's Keycloak
  client consents and offline sessions;
* only what `spec.identityResources` lists, and only for kinds the chart's `identityResources` value granted the
  controller `delete` on (default `[]`). `groupmemberships` is always granted to the controller but a
  UserLifecycle must still list it.

This demo uses RoleBindings only, so a leaver produces 3 Events and 3 audit records
(`deactivate.user`, `session.logout`, `revoke.binding`). A fourth Event (`IdentityDeprovisioned`) and a fourth
audit record (`revoke.identity`), as in `hack/e2e-kind.sh`, appear only if the UserLifecycle lists an identity
resource that exists for the user: add it to `30-userlifecycle.yaml` and set `EXPECT_IDENTITY` to `"1"` in
`40-check-job.yaml`. The e2e test CRD `grants.e2e.krateo.io` does not exist on demo and is not used.

## Audit-store parameters for acmp (queries Q0 to Q3 on `krateo_audit`)

`./run.sh params` prints all four, none of them secret:

| parameter | value | read with |
|---|---|---|
| `{user}` | `c4-leaver-target` | fixed |
| `{control}` | `c4-leaver-control` | fixed |
| `{ul_uid}` | the UserLifecycle's `metadata.uid`; equals `krateo.audit.cause_ref.uid` on every record | `kubectl get userlifecycle c4-leaver-target -o jsonpath='{.metadata.uid}'` |
| `{t0}` | UTC time just before the leaver step (`date -u`, RFC 3339 with `Z`) | `kubectl -n krateo-system get configmap c4-leaver-run -o jsonpath='{.data.t0}'` |

Read `{ul_uid}` before `cleanup`: deleting the UserLifecycle removes it.

## Cleanup

`./run.sh cleanup` deletes, in this order, and nothing else:

1. Jobs `c4-leaver-seed`, `c4-leaver-session`, `c4-leaver-check-before`, `c4-leaver-check-after`;
2. UserLifecycle `c4-leaver-target`;
3. KeycloakUser `c4-leaver-target`, `c4-leaver-control` (the default deletion policy deletes the realm users;
   the pause annotation is removed first), then KeycloakClient `c4-leaver-test`;
4. Namespace `c4-leaver-test` (with its RoleBindings and Role);
5. Secrets `c4-leaver-target-user`, `c4-leaver-control-user`;
6. ConfigMap `c4-leaver-run`, then everything in `rbac.yaml` and ConfigMap `c4-leaver-scripts` (`kubectl delete -k .`).

It then checks that both KeycloakUser CRs are gone (`not found`; their finalizer deleted the realm users) and lists
the remaining objects carrying the label `app.kubernetes.io/part-of=c4-leaver-demo`; that list should be empty. It
selects by name, never by label sweep. The CI rehearsal additionally asks Keycloak itself that both users and the
test client are gone.

The audit records written by the leaver stay in `krateo_audit` by design.

## Open questions for the owner

1. **Keycloak read path.** The Job reads Keycloak state (enabled, session count) by signing in as
   identity-lifecycle's own realm client (`client_credentials`, the Secret `identity-lifecycle-idp` mounted
   read-only into the check Job) and issuing GET requests only. Its service account holds realm-management
   `manage-users` and `view-users`, so it is the controller's own identity (not the master-realm admin token and not
   the KOG's `keycloak-admin-token`) but it is not a read-only role. A read-only path (a dedicated client with
   `view-users` only, created as a KeycloakClient plus KeycloakServiceAccountRoleMapping) is possible if the owner
   does not want this Job to hold the controller's secret.
2. **Which grant kinds demo revokes.** Unknown from here: it depends on the `identityResources` in demo's
   identity-lifecycle values. Default here: RoleBindings only (3 Events, 3 audit records).
3. **Demo's `identityProvider` config.** The UserLifecycle's `identityProvider` block (baseURL, realm `krateo`,
   client `identity-lifecycle`, Secret `krateo-system/identity-lifecycle-idp`) must match what demo's
   identity-lifecycle can read: its chart value `identityProvider.secretRefs` must name that Secret. `IL_IDP_BASE_URL`
   must be demo's value.
4. **Realm side effects.** The test client needs the password grant; the realm's user profile and any realm-wide
   required actions must allow a user with first name, last name and a verified `@example.invalid` email to sign in
   without prompts. CI covers the realm chart's defaults.
5. **keycloak-config-kog 0.17.x** requires the same fields (firstName, lastName) that are set here; it was not
   rehearsed.
