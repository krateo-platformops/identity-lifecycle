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

See [examples/userlifecycle.yaml](examples/userlifecycle.yaml). The CRD is
generated into [crds/](crds/) and shipped by the
[identity-lifecycle-crds](helm/identity-lifecycle-crds/) chart.

Deleting a `UserLifecycle` CR does **not** touch downstream grants: the CR is a
lifecycle tracker, grants belong to the user.

## Install

```sh
helm install identity-lifecycle-crds oci://ghcr.io/krateo-platformops/charts/identity-lifecycle-crds --version <x.y.z> -n krateo-system
helm install identity-lifecycle oci://ghcr.io/krateo-platformops/charts/identity-lifecycle --version <x.y.z> -n krateo-system
```

The `UserLifecycle` CRD ships in its own chart, **`identity-lifecycle-crds`**
(`helm/identity-lifecycle-crds/`), the platform's `<name>-crds` convention: the
CRD is a template there, so every release upgrades it (Helm installs a chart's
`crds/` directory once and never upgrades it). Install it **first, at the same
version** as `identity-lifecycle`: one release tag publishes both charts with
the same version (`release-tag.yaml` stamps every `helm/*/Chart.yaml` from the
tag). The `identity-lifecycle` chart ships no CRD since the CRD chart was
introduced (releases up to 0.1.3 carried it in `crds/`). The CRD carries
`helm.sh/resource-policy: keep`, so uninstalling `identity-lifecycle-crds` (by
helm, or by Krateo deleting its composition) leaves the CRD, and every
`UserLifecycle`, in place; delete the CRD by hand to remove them.

### Upgrading an install that has the CRD from `crds/`

A CRD that Helm installed from the old chart's `crds/` directory is not owned
by any release, so the first `helm install`/`upgrade` of
`identity-lifecycle-crds` over it fails with `CustomResourceDefinition
"userlifecycles.identity.krateo.io" ... exists and cannot be imported into the
current release`. Adopt it into the `identity-lifecycle-crds` release first (no
data loss, the CRD is not recreated):

```sh
kubectl label crd userlifecycles.identity.krateo.io app.kubernetes.io/managed-by=Helm --overwrite
kubectl annotate crd userlifecycles.identity.krateo.io \
  meta.helm.sh/release-name=identity-lifecycle-crds meta.helm.sh/release-namespace=krateo-system --overwrite
```

The release name and namespace must be the ones the `identity-lifecycle-crds`
release is installed with. Helm 3.17+ can do the same with
`helm install/upgrade --take-ownership`. Krateo's composition controller (the
installer path) upgrades component charts with Helm's take-ownership, so it
adopts the existing CRD on its own; the step above is for plain-helm installs.
No install needs it today: the component is new to the installer.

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
make generate   # regenerate deepcopy + CRDs (controller-gen; crds/, copied into helm/identity-lifecycle-crds/templates)
make build
make test
make lint-charts  # helm lint --strict + render of both charts
make run        # run locally against the current kubeconfig
```
