# krateo-identity-lifecycle

Krateo identity lifecycle (JML) controller — downstream de-provisioning on deactivate.

A [provider-runtime](https://github.com/krateoplatformops/provider-runtime)-based
controller that reconciles the lifecycle state of platform users. When a user is
**deactivated** (leaver / mover), two layers kick in:

1. **Immediate** — identity-provider hook points: disable the user account and
   fire an **OIDC back-channel logout**, so every active session dies at once.
2. **Within the reconcile window** — the reconcile loop deletes every grant
   still bound to the user:
   - `RoleBinding`s and `ClusterRoleBinding`s whose subjects include the RBAC
     `User`, or labelled `identity.krateo.io/user=<username>`;
   - downstream **identity custom resources** (declared per-kind in the spec,
     matched by the `identity.krateo.io/user=<username>` label), so each
     service adapter de-provisions the native identity.

Every action emits a Kubernetes event (`IdentityProviderUserDisabled`,
`BackChannelLogoutFired`, `GrantRevoked`, `IdentityDeprovisioned`,
`UserDeprovisioned`), so the whole flow is audited end-to-end.

The poll interval (`-poll`, default `3m`) is the de-provisioning SLO window: a
deactivated user is fully de-provisioned within this interval.

## Custom resource

```yaml
apiVersion: identity.krateo.io/v1alpha1
kind: UserLifecycle
metadata:
  name: mario-rossi
spec:
  username: mario.rossi
  state: Deactivated            # Active | Deactivated
  identityResources:            # adapter identity CR kinds to delete
    - group: keystone.ogen.krateo.io
      version: v1alpha1
      resource: identitymappings
  identityProvider:             # optional hook points (Keycloak)
    type: keycloak
    baseURL: https://sso.example.com
    realm: my-org
    clientID: identity-lifecycle
    clientSecretRef:
      name: identity-lifecycle-idp
      namespace: krateo-system
      key: clientSecret
```

See [examples/userlifecycle.yaml](examples/userlifecycle.yaml). The CRD is in
[crds/](crds/).

Deleting a `UserLifecycle` CR does **not** touch downstream grants: the CR is a
lifecycle tracker, grants belong to the user.

## Identity provider hook points

The hooks are defined by the `idp.Gateway` interface
(`IsDisabled` / `Disable` / `Logout`). The shipped implementation targets the
Keycloak admin REST API (client-credentials service account):

- `Disable` → `PUT /admin/realms/{realm}/users/{id}` with `enabled=false`
- `Logout`  → `POST /admin/realms/{realm}/users/{id}/logout` (removes all user
  sessions and propagates the OIDC back-channel logout to registered clients)

When no `identityProvider` is configured, session revocation is assumed to be
handled out-of-band and the controller only performs the reconcile-window
de-provisioning.

## Development

```sh
make generate   # regenerate deepcopy + CRDs (controller-gen)
make build
make test
make run        # run locally against the current kubeconfig
```
