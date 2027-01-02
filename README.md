# krateo-identity-lifecycle

Krateo identity lifecycle (JML) controller — downstream de-provisioning on deactivate.

A [provider-runtime](https://github.com/krateoplatformops/provider-runtime)-based
controller that reconciles the lifecycle state of platform users, and their
identity-provider group memberships ([GroupMembership](#group-membership-joiner)). When a user is
**deactivated** (leaver / mover), two layers kick in:

1. **Immediate** — identity-provider hook points: disable the user account and
   fire an **OIDC back-channel logout**, so the identity provider refuses new sign-ins and
   step-ups and its own session ends, and revoke the clients the user consented to (agents).
   This does not end every session at once: see
   [What deactivating does and does not do](#what-deactivating-does-and-does-not-do).
2. **Within the reconcile window** — the reconcile loop deletes every grant
   still bound to the user:
   - `RoleBinding`s and `ClusterRoleBinding`s whose subjects include the RBAC
     `User`, or labelled `identity.krateo.io/user=<username>`;
   - downstream **identity custom resources** (declared per-kind in the spec,
     matched by the `identity.krateo.io/user=<username>` label), so each
     service adapter de-provisions the native identity.

Every action emits a Kubernetes event (`IdentityProviderUserDisabled`,
`BackChannelLogoutFired`, `ClientGrantRevoked`, `GrantRevoked`, `IdentityDeprovisioned`,
`UserDeprovisioned`), so the whole flow is audited end-to-end.

The poll interval (`-poll`, default `3m`) is the de-provisioning SLO window: a
deactivated user is looked at again within this interval, and what it still holds is removed (what is looked for is
said by the `GrantsChecked` condition, see "What is checked" below).

### What deactivating does and does not do

- **At once:** the identity provider refuses new sign-ins and step-ups, and its own session for the user ends. The grants
  this controller removes (RoleBindings and ClusterRoleBindings) stop counting in Kubernetes immediately.
- **Not at once:** the platform's own session token and the Kubernetes client certificate issued at the user's last
  sign-in keep working until they expire. That lifetime is authn's `AUTHN_KUBECONFIG_CRT_EXPIRES_IN` (24 hours by
  default); authn has no back-channel logout endpoint, and a certificate cannot be revoked. Applications that implement
  the back-channel logout do end their sessions.
- **So:** do not rely on a deactivation to cut off a person within seconds. Where that matters, set a short certificate
  and session lifetime in authn.

## People service (off by default)

`identity-lifecycle people` (chart: `people`) answers a page on which the members of one administrators group see the
accounts of the identity provider, end a person's access and let them come back. It does not remove anything itself: it
writes `UserLifecycle` objects, and the controller does the work described above. Every change needs a fresh second
factor and is audited. Routes, states, refusals and the rights it needs: [docs/people.md](docs/people.md).

To switch it on, set `people.enabled` with the portal's origin, the service's identity provider client, the provider
block that goes into the objects (also listed in `identityProvider.allowedAddresses`), the administrators group, the
protected accounts (or `people.protected.none: true`), and an OTLP endpoint in `extraEnv`. It needs authn 0.97.0 or
later, whose username lookup it asks before a change.

## Releases

Releases are done by the repository owner only; see [CONTRIBUTING.md](CONTRIBUTING.md#releases).

## Custom resource

```yaml
apiVersion: identity.krateo.io/v1alpha1
kind: UserLifecycle
metadata:
  name: mario-rossi
spec:
  username: mario.rossi
  state: Deactivated            # Active | Deactivated
  identityResources:            # identity CR kinds to delete
    - group: identity.krateo.io
      version: v1alpha1
      resource: groupmemberships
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

The listed objects are deleted; list only kinds whose deletion is meant to end the access.

See [examples/userlifecycle.yaml](examples/userlifecycle.yaml). The CRD is
generated into [crds/](crds/) and shipped, with the `GroupMembership` CRD, by
the [identity-lifecycle-crds](helm/identity-lifecycle-crds/) chart.

### Reactivating a user

Moving a `UserLifecycle` from `Deactivated` back to `Active` **enables the account at the identity provider again**, but
only an account this `UserLifecycle` disabled. When the controller disables the account (the write reaches the provider) it
records the time in `status.accountDisabledAt`. On the transition to `Active` with that record set it enables the account,
clears the record, sets the condition `AccountEnabled` (`True`), emits the event `IdentityProviderUserEnabled` and writes one
audit record, action `reactivate.user` (verb `put`, outcome `success` or `failure`, the same shape as `deactivate.user`).

- A `UserLifecycle` that is `Active` from creation, or that never disabled the account (it was already disabled by someone
  else when the lifecycle arrived), never touches the account: no record, so no enable.
- The audit record does not gate the enable: it is an un-revocation, and the sink being down must not keep a person locked
  out. The record is emitted at the same place as every other (fire and forget, retried by the exporter).
- A `UserLifecycle` deactivated by a release older than the one that introduced `status.accountDisabledAt` has no record, and
  nothing in its old status proves the controller sent the disable (`sessionsLoggedOutAt` and `deprovisionedAt` are written
  whether or not it did). It is therefore **not guessed**: set `Active`, it leaves the account as it is and reports
  `AccountEnabled=False`, reason `NoDisableRecord`. The same condition appears when the account was already disabled by
  someone else when the lifecycle arrived. To enable such an account, enable it at the identity provider.
- Repeated reconciles of `Active` do nothing more. A failed enable keeps the record and is retried on the next poll.
- If the account no longer exists at the provider, the record is dropped without retrying: a Warning event
  `IdentityProviderUserNotFound` and the condition `AccountEnabled=False`, reason `UserNotFound`.
- A new `UserLifecycle` in state `Active` enables nothing. On a disabled account it has `AccountEnabled=False`, reason
  `AccountDisabled` (`UserNotFound` where there is no account); the account is read again each pass until it is enabled.
- **Nothing the deactivation deleted is restored**: not RoleBindings or ClusterRoleBindings, not identity resources, not
  `GroupMembership`s, not client grants, and the ended sessions do not come back. Those come back declaratively from whoever
  owns them (for example a `GroupMembership` from the realm chart), not from this controller.

Deleting a `UserLifecycle` CR does **not** touch downstream grants: the CR is a
lifecycle tracker, grants belong to the user.

### Ending a person's access for good (off by default)

`userLifecycle.*` in the chart adds, each part on its own switch: a label on the person's namespaces before anything is deleted (the
access mark), a search of every binding in the cluster (`search: everywhere`), a choice to leave a binding that names others too to an
administrator (`sharedBindings: report`), a second look after the last deletion, and the condition `GrantsRemoved` with `status.left`,
`status.deactivatedAt` and `status.accessEndsBy`. `userLifecycle.providerGroups` also takes a Deactivated person out of their groups at
the identity provider, except the ones it is told to keep and the ones an object still declares; it notes them first in
`status.removedGroups`, so that they can be given back. `userLifecycle.accountMadeAgain` says what happens with an account that is made
again under the username of a deactivated person: `report` (the default) names it, `deactivate` deactivates it too. `deactivate` is recommended
for a new installation. See [docs/end-of-access.md](docs/end-of-access.md).

### Deleting the account after access ended (off by default)

`userLifecycle.accountDeletion.afterAccessEnded` (a Go duration of at least 24h; `""` is off) deletes the disabled account at the identity provider
that long after `GrantsRemoved` became True (and the longest session has ended). It needs `accessMark.enabled`, `search: everywhere`,
`sessionLifetimeSeconds` above zero and the audit plane, and the chart refuses it without them. The account is deleted **by its id**
(`status.accountID`, noted only when this lifecycle disabled it), never by name. The date is `status.accountDeletion.dueAt`; nothing is deleted
earlier than 24 hours after `status.accountDeletion.shownAt`. `spec.accountDeletionPaused: true` stops it at any time before the deletion is recorded.
The record that says the account is about to be deleted (`user.delete`, phase intent) must be [accepted](#what-accepted-by-the-audit-trail-means) by the audit trail first; the result
follows under the same request id. Nothing is deleted, and `status.accountDeletion` says why (`state: Blocked`, `reason`), while a declared account
object (`userLifecycle.accountDeletion.declaredUsers`: found by `status.id` or by the same realm and `spec.username`), an AccountInvitation (but see below) or an
approved AccessRequest would make the account again, when the account is linked to an outside identity provider (`LinkedToIdentityProvider`: deleted, the next sign-in there would make a new, enabled account; there is no switch around this), or when anything cannot be read. The account is read by id once more right before the call (enabled again = not deleted, gone = done), and the state is stored with the resource version before every attempt. `state: Deleting` is stored only when the call to the identity provider is the next step; while something is waited for the state is `Blocked` with its reason. A period that passes while access has not ended is shown as `AccessNotEnded`. When the person is set Active again after the deletion, the old account is forgotten, so that the next deactivation works in full for whatever account the name has then; while the object stays Deactivated, a new account with the name is said in Ready (`exists again`). After `state: Deleted` nothing is read or written for the person
again. Metrics: `krateo.identity.deletion.held` (kind, reason, class) and `krateo.identity.deletion.held.oldest_age_seconds` (kind, class; class is `fault` or `expected`, from one table in `internal/controllers/common/overdue`) report the deletions
that an object's status shows as held back and past their date, for every kind of deletion after a period, only with a period switched on and only from the leader.

`userLifecycle.accountDeletion.afterRequested` (at least 24h; `""` is off) is the deletion on request. With it, the account of a person with
`spec.accountDeletionRequested: true` is deleted that long after the request was seen on a person whose access has ended
(`status.accountDeletion.requestedAt`), with or without `afterAccessEnded`; the earlier date counts (`status.accountDeletion.countsFrom` says which:
`AccessEnded` or `Requested`), and everything said above holds for it too.
The request can be taken back until the deletion is recorded: then the date of the general period counts again, or none. The field
can be `true` only while the state is `Deactivated`: the API server refuses anything else, so a person is set `Active` again only when the request is
withdrawn before or in the same write, and a request never counts at a later end of access. A withdrawn request gives no access back: that stays ended
until the state is `Active`. The controller says when it saw the request, not who made it: that is in the record of whoever writes the object.

An invitation that made this very account (the same id) and was never used does not keep the account. Its object is deleted right before the
account, after the deletion is recorded and with a confirmed record of its own (`accountinvitation.retention_delete`); the invitation then ends with its
memberships and withdraws nothing. This needs `accountInvitation.enabled`; with it the controller's role also gets `delete` on `accountinvitations`. An invitation without an account, with another one, that is replacing the account, or that Helm, Argo CD, Flux or a
controlling object would make again keeps the account as before.

In the same way the approved AccessRequest that made this very account (the same id and username), whose person never signed in, does not keep it. Once the
deletion of the account is recorded, the request is cleaned up and deleted first, exactly as its retention would do it: the record of the decision,
the CRM copy as configured (with the CRM off nothing is called), the record of the deletion (`accessrequest.retention_delete`), then the object. This is so
also when `accessRequest.retention` is off or its window has not ended, because the deletion of the account was ordered. Until the request is gone,
`status.accountDeletion` says `AccessRequestEnding` and what the request waits for, for example a CRM that does not answer (then it is tried
again). No withdrawal starts, and neither authn nor the identity provider is called for the request. A request that is not decided, still being
provisioned, replacing the account, or that a tool would make again keeps the account as before.

For an installation that already has `accountDeletion` on, these two rights are the one change of the rendered objects: `delete` on `accountinvitations`
(with `accountInvitation.enabled`), and, with `accessRequest.enabled` and its retention off, `delete` on `accessrequests` and `patch` on their status in the
namespace of the requests.

Reading the records of a deletion:

- One record is one combination of `krateo.audit.request_id`, `krateo.audit.record_phase`, `krateo.action` and `krateo.audit.affected_user.uid`
  (the account's id). An attempt that was not confirmed in time can arrive later as one more line of the same record: count records, not lines.
- A result with outcome `success` and status code 404 means that the account was gone already when the deletion went on.
- An intent without a result means "announced, not reported as done". It is a finding only when the account is gone, no `user.delete` result
  with outcome `success` exists for the same account id under any request id, and the intent is older than the longest time a deletion takes.

### Making a user's namespaced objects go with the user

The controller deletes only what it finds bound to the user: RoleBindings and
ClusterRoleBindings (by `User` subject or by the `identity.krateo.io/user=<username>`
label) and the identity custom resources named in `spec.identityResources`. It is
granted `delete` on those, and on nothing else; it does not need `delete` on
ConfigMaps, Roles or any other kind to see them removed. An adapter that keeps
per-person objects (a ConfigMap of personal data, a Role) therefore:

1. puts the `identity.krateo.io/user=<username>` label on the person's
   RoleBinding, and
2. gives every other per-person object an `ownerReferences` entry to that
   RoleBinding with `blockOwnerDeletion: true` (same namespace; a namespaced
   owner cannot own objects elsewhere).

The controller deletes the RoleBinding and ClusterRoleBindings with
`propagationPolicy: Foreground`. A foreground delete leaves the binding in place,
with a `deletionTimestamp` and the `foregroundDeletion` finalizer, until
Kubernetes garbage collection has deleted every dependent that blocks it. So the
binding is still listed and still counted in `status.remainingGrants`, and the
phase stays `Deprovisioning`; it becomes `Deprovisioned` only once the binding,
and with it every dependent, is gone. A binding already being deleted is not
deleted again. The controller never removes a finalizer: a dependent that cannot
go (a finalizer of its own, say) holds the user in `Deprovisioning` until a
person looks.

What to read while it waits:

| Where | What |
| --- | --- |
| `status.pendingDependentDeletions` | how many of the remaining bindings are waiting on dependents |
| Ready condition, reason `WaitingForDependents` | the message names each such binding |
| Warning event `DependentDeletionStuck` | one per binding that waited longer than `controller.foregroundDeletionWarnAfter` |

`controller.foregroundDeletionWarnAfter` (a Go duration, default `10m`; env
`IDENTITY_LIFECYCLE_FOREGROUND_DELETION_WARN_AFTER`) sets that bound. The event is
emitted once per binding for the life of the controller process (a restart may
emit it again).

Foreground propagation needs no RBAC beyond `delete` on the bindings: the
apiserver adds the `foregroundDeletion` finalizer and garbage collection deletes
the dependents with its own identity. The controller's ClusterRole is unchanged.
(Setting `blockOwnerDeletion: true` on a dependent is the adapter's write, and, where the OwnerReferencesPermissionEnforcement admission plugin is on, is
checked against the adapter's permissions, not the controller's.)

#### The label and annotation contract

Adapters label what they create for a person with `identity.krateo.io/user` and
annotate it with `identity.krateo.io/username`:

- the **label** value is `usernames.Bounded(username, 56)` (plumbing's
  `usernames` package, release v1.58.0 or later), and only if that is a valid
  label value. For a username that is already a DNS-1123 label of at most 56
  characters without `--` it is the username itself; otherwise it is a hashed
  form (a sanitized prefix, `--` and 12 hex digits of the username's sha256).
  Objects labelled before this contract carry the plain username when it is a
  valid label value (letters, digits, `-`, `_`, `.`, at most 63 characters, starting
  and ending with a letter or digit); they keep working.
- the **annotation** is **always** the exact username.

The controller selects with `identity.krateo.io/user in (plain, bounded)`: the
username, if it is a valid label value, and its Bounded form, if that is one,
de-duplicated. The algorithm and the bound (56) are plumbing's and frozen: a
change would label one person's new objects differently from their old ones, so
it needs a versioned migration. IL calls `usernames.Bounded`; it has no copy.

**Collision guard.** The hashed form is 48 bits, so a label match on it does not
prove the person. An object (RoleBinding, ClusterRoleBinding or identity custom
resource) whose label is the hashed form is deleted **only if** its
`identity.krateo.io/username` annotation equals the exact username. Otherwise it
is skipped and never deleted: `status.skippedForeignMatches` counts it, the Ready
message names it, and one Warning event `ForeignLabelMatchSkipped` is emitted per
object. Skipped objects are not counted in `remainingGrants`, so they never hold a
user in `Deprovisioning`; they stay reported until someone looks. Objects matched
by the plain username, or by RBAC `User` subject, need no annotation, as before.

A binding is deleted as a whole. One that names several subjects takes the access of the others with it, so give each person a binding of
their own.

**When neither form is a valid label value** (for instance a username that starts
with `_` or a character outside `[A-Za-z0-9]`, such that its hashed form starts
with `-`), the Ready condition has the reason `UsernameNotLabelSafe` and a
message naming the username and its Bounded form; a Warning event
`UsernameNotLabelSafe` is emitted once. What the label would have found is not
processed (identity custom resources, labelled RoleBindings). RoleBindings and
ClusterRoleBindings bound by a `User` subject with that exact name are still found
and deleted (RoleBindings cluster-wide when `targetNamespaces` is empty, by listing
them all and matching client-side).

**What is checked.** The `GrantsChecked` condition, set on every observation of a deactivated user, says how far the
RoleBindings were looked for. ClusterRoleBindings are always looked for, by subject and by label. For RoleBindings there are three
cases:
- `spec.targetNamespaces` listed: `True`, reason `TargetNamespaces`. Every RoleBinding in those namespaces that names the user or
  carries the `identity.krateo.io/user` label is found. A RoleBinding in any other namespace is neither found nor deleted. Ready then
  says "account disabled and sessions revoked; no grants left in the n target namespace(s), RoleBindings in other namespaces are not
  checked".
- the list is empty and the username is not a valid label value: `True`, reason `Checked`. Every RoleBinding in the cluster is
  listed and matched by subject, and "user fully de-provisioned" is said.
- the list is empty and the username is a label value: `False`, reason `NoTargetNamespaces`. RoleBindings are listed cluster-wide by
  the label only, so one that names the user without the label is neither found nor deleted. Ready names that.

The phase, Ready's status and reason, the remaining grants and the audit records are the same in all three. List **all** namespaces in
which people are given access, or label every RoleBinding you create for a user. Access that comes through a group is not a
RoleBinding of the person: it ends with the membership and, for certificates issued before, when they expire.

## Group membership (joiner)

A namespaced `GroupMembership` makes a user a direct member of an
identity-provider (Keycloak) group while it exists, and removes the membership
when it is deleted (finalizer):

```yaml
apiVersion: identity.krateo.io/v1alpha1
kind: GroupMembership
metadata:
  name: alice-dev
  namespace: krateo-system
  labels:
    identity.krateo.io/user: alice   # binds it to the user, for the leaver path
spec:
  username: alice                    # exact Keycloak username, immutable
  group: /org-a/dev                  # the group's full path, immutable
  identityProvider:
    realm: my-org                    # the realm, immutable
```

**The controller writes no membership itself.** It creates one
`KeycloakUserGroupMembership` of [keycloak-config-kog](https://github.com/krateo-blueprints/keycloak-provider-kog)
(**>= 0.29.0**, the first release that has `spec.expectedUserId` for the id guard, see Upgrading) per `GroupMembership`, with the same name and namespace, owned by it
(`ownerReference` with `controller: true`), and derives the `GroupMembership`'s status from that
object's. The KOG is the only writer of memberships to Keycloak. Deleting the `GroupMembership`
deletes the object, which makes the KOG leave the group and verify it; the `GroupMembership`'s
finalizer is released only when the object is gone. The object is deleted only once the KOG has
reported on it (`status.member` is set): until then the leave is held (the finalizer stays, Ready
says the leave waits for the KOG's first report on the object, nothing is recorded), because an
object the KOG has not processed yet is removed at once without a leave reaching the identity
provider. This applies to every `GroupMembership`, including the `<request>-join` ones an AccessRequest creates and the ones adopted from the join group. The controller never updates or patches the
object (its `username`, `accountId`, `group` and `realm` are immutable there). Its one patch is the
annotation `krateo.io/deletion-policy: orphan`, set only right before the delete of the object while another
`GroupMembership` that is not being deleted declares the same membership (see "Two objects for one membership").

**Who may name which group** (`groupMemberships.writers`, off by default). Installations can limit who may add people to chosen groups.
RBAC says who may write a `GroupMembership` in a namespace; this setting says for which groups. The API server checks it (a
ValidatingAdmissionPolicy, Kubernetes 1.30 or later):

```yaml
groupMemberships:
  writers:
    mode: report                 # off, report (a warning and an audit entry), refuse
    protected: [/admins]         # with everything below; no prefix ever covers one
    allowed:
      - name: tenants-chart
        userPrefixes: ["system:serviceaccount:example-system:tenants-v"]
        membershipPrefixes: ["/tenants/"]
      - name: realm-chart
        users: ["system:serviceaccount:example-system:realm"]
        memberships: [/admins]   # exactly, as written in spec.group
```

- Only a listed writer may create a `GroupMembership`, and only for its groups. The controller of the release needs no entry for `accessRequest.group` and
  `accountInvitation.allowedGroups`. A change of `spec.group` (bare name to path and back) or `spec.identityProvider` is checked too; every other
  change and the deletion are not, and objects that exist stay valid.
- A writer is known by its username, the beginning of a ServiceAccount's username (for one whose name carries a version) or a group of the
  platform.
- Write groups as paths, and list the provider in `identityProvider.allowedAddresses`.
- Set the same `protected` groups in keycloak-config-kog (`admission.membershipWriters`), which checks the path a name was resolved to. This
  controller needs an entry there: `membershipPrefixes: ["/"]`, and in `memberships` the protected groups that a writer here may name.
- Start with `report`, and look at the writers' warnings, the API server's audit log or its metric
  `apiserver_validating_admission_policy_check_total`. Before `refuse`, list the memberships of protected groups that exist: they stay.

> **AccessRequest joins go through a GroupMembership too.** On an approval the AccessRequest controller creates a
> `GroupMembership` (named `<request>-join`, in the request's namespace, with NO ownerReference: deleting the request leaves the
> membership and the user in the group), so the KOG is the only writer of memberships to Keycloak. Its `membership.join` record is the
> `GroupMembership`'s (see the audit table). It needs `groupMemberships.enabled` and `accessRequest.namespace` admitted by the KOG's
> `admission.allowedNamespaces`; `accessRequest.group` is the group's **full path** (default `/tenants`), a bare name is refused.
>
> It names the request it was created for: annotation `access.krateo.io/access-request` (the name) and
> `access.krateo.io/access-request-uid` (the UID: a request made again under the same name is another request). Both are written
> once, when the membership is created; a membership that exists already is not patched. They are information, not a binding: a
> reader that decides something by them reads the request and compares the UID, the username and the group first.

> **Members of the join group are adopted.** A user joined before the join went through a `GroupMembership` was written to
> Keycloak directly and has no object, so the leaver (below) could never remove the membership. While `accessRequest.enabled`
> (which needs `groupMemberships.enabled`), the controller reads the current direct members of `accessRequest.group` from the
> realm, on startup and then on every `controller.pollInterval`, and creates a `GroupMembership` (in `accessRequest.namespace`) for each member that has none.
> **A member an administrator added to the group by hand is adopted too**: the group is the source, not who put the user there.
> There is no new chart value: the adoption is driven by `accessRequest.group` and the two switches above. A member "has one"
> when a `GroupMembership` of the same user, group and realm exists **in any namespace** (the realm chart's, a tenant's: a membership
> already asserted by any `GroupMembership` is not adopted, so two never own one membership), by whatever name and
> including one that is being deleted (the leaver at work), so it is never adopted twice, and a user the KOG has removed from
> the group is not a member any more and is not adopted again.
>
> An adopted `GroupMembership` is named `adopted-<the username, lower-cased and cut to 40 characters>-<10 hex of a hash of
> the exact username, group and realm>` (a valid DNS-1123 name for any username, the same on every pass), has no
> `ownerReference`, carries the leaver's label and exact-username annotation like a join's, and
> `access.krateo.io/adopted-from-group: <group>`. The user is **already** a member, so nothing joins: the
> object is created with its reconciliation paused (`krateo.io/paused`), its status set to `Member` (`status.member: true`,
> `phase: Member`), and resumed, so the `GroupMembership` controller treats it like a membership handed over by the previous
> release: creating its KOG object is counted `already_applied`, the KOG's first reconcile is the idempotent `PUT`, and
> **no `membership.join` audit record is written** for an adoption. The status is only ever set for a user read as a member in
> that same pass, and the user is read as a direct member of the group once more immediately before it is set; a user who left
> meanwhile is not adopted (the object is deleted while still paused, so the `GroupMembership` controller never creates a KOG
> object for it, and nothing is audited). A pass that stops between the steps is finished by the next, or, if the user is no
> longer a member, withdrawn the same way: an adoption never joins anyone. The one remaining window is between that last read and
> the KOG's first `PUT`: an administrator who removes the user in those milliseconds sees the KOG add them back. Each adoption is logged, is a Kubernetes Event
> on the `GroupMembership` (`GroupMembershipAdopted`), and is counted in `krateo_audit_writes_excluded_total{krateo_action="reconcile",reason="already_applied"}`.
> One user's failure is logged and does not stop the others; the next interval retries it. The controller makes **no membership
> write** itself: it reads the group by path and its members (`first`/`max`, until a short page) with the identity-provider
> client it already uses, which needs the realm-management `view-users` and `query-groups` the realm chart grants it.

Chart values (`helm/identity-lifecycle/values.yaml`):

```yaml
groupMemberships:
  enabled: true                 # default; false = no GroupMembership is reconciled (explicit, see below)
  kog:
    configurationRef:           # REQUIRED while enabled: the KeycloakUserGroupMembershipConfiguration
      name: keycloak-admin      # (bearer token of a realm admin) the objects name
      namespace: krateo-system
    # the kind the KOG serves, if its values changed it (resourceGroup, restDefinitions.usergroupmembership.kind)
    group: keycloak.ogen.krateo.io
    version: v1
    kind: KeycloakUserGroupMembership
```

**No silent stop.** `groupMemberships.enabled` is `true` by default and `configurationRef` has no
default (the configuration is the install's own), so a `helm install` or `helm upgrade` that does not set
`groupMemberships.kog.configurationRef.name` and `.namespace` **fails at render**, naming the key; the
release is untouched and keeps joining and removing. The controller itself refuses to start when it is
enabled without them. Only `groupMemberships.enabled: false` runs without GroupMembership
reconciliation (no join, no leave when a user is deactivated, and a deleted `GroupMembership` stays
pending on its finalizer): an explicit choice, logged at start. While the KOG kind is not served (keycloak-config-kog < 0.23.0, or
not installed) the controller waits and retries every 30 s without failing the rest of the
controller, and says so in its log. The ClusterRole grants exactly `get`, `list`, `watch`, `create`
and `delete` on that resource (no `update`, no `patch`).

**Namespaces.** keycloak-config-kog >= 0.22.0 renders a ValidatingAdmissionPolicy that admits the
creation of a KOG object only in its release namespace, in `admission.allowedNamespaces`, and in the
namespaces matching `admission.namespaceSelector`. The namespace of every `GroupMembership` must be
one of them, or the create is refused: the `GroupMembership` then reports phase `NotAdmitted` and
an `Admitted=False` condition (reason `NotAdmitted`; a type the runtime never overwrites, set `True` once the object is created) carrying the API server's refusal verbatim (plus a Warning event
`KOGObjectNotAdmitted`, and `Synced=False` from the failed create), and retries with backoff until the namespace is admitted.
The refusal can also be missing RBAC (Forbidden) or validation (Invalid); the verbatim message tells which.
An `AccessRequest` waiting on it says so: `Ready=False`, reason `GroupMembershipNotAdmitted`, naming the `GroupMembership`
and its message, and no set-password email is sent until the membership is in effect. The realm chart's `users[].groups`
`GroupMemberships` live in the realm release namespace. The policy acts on CREATE only, so a
`GroupMembership` that already has its object keeps it.

### `spec.group`: a path

`spec.group` is the group's **full path** (`/org-a/dev`): a group name is unique only among the
groups of one parent, so `/org-a/dev` and `/org-b/dev` are different groups and a membership in
one never touches the other. The path is passed verbatim to the KOG.

**Bare names (compatibility).** A value without a leading `/` is a legacy bare name, kept for the
objects that predate paths. The controller resolves it **once**, before it creates the object, to
the path of the one group that has that exact name, **top-level or not**, with one read-only lookup
(`GET /admin/realms/{realm}/groups?search={name}&exact=true&populateHierarchy=false`), and keeps
that path (`status.groupPath`; the object's `spec.group` holds it). Two groups with the name are
refused as ambiguous, as before; no group with the name is a wait (`WaitingForGroup`, no object is
created), as before. This is exactly what the exact-name lookup did, so **no existing object
changes meaning**. (A rule "a bare name means the top-level group `/<name>`" would have been a
behaviour change: the previous lookup found non-top-level groups too, as its unit tests show, so
an existing membership in a unique subgroup would have waited for a top-level group that does not
exist, and its leaver would have left nothing to remove.) Prefer the path for anything new.

The form of `spec.group` can be changed in both directions, in one update each. A bare name can be changed to the path: set `spec.group` to the
value of the same membership's `status.groupPath`, and remove `identityProvider.baseURL`, `clientID` and `clientSecretRef` in the same update if you
want (a path needs none of them). The path can be changed back to its last part (`/org-a/dev` to `dev`), as long as `status.groupPath` still holds
that path; the three connection fields must then be given again in the same update, as for any bare name. The API server accepts these two changes
and no other (see Immutability). The membership stays what it was: the provider's object already carries the path, so nothing is made, deleted,
joined or left, and `Ready` stays `Available`. The change in either direction needs the CRDs chart of 0.30.0 or later, so set a chart back to its
older form before you set the controller back.

### `spec.identityProvider`

Only `realm` is used for a path: it is the realm of the object the controller creates, and it is
immutable (it never could move a membership: editing it used to leave the old realm's membership in
place). `type`, `baseURL`, `clientID`, `clientSecretRef` and `insecure` are **deprecated**: the KOG
writes with its own configuration, so a path-valued `GroupMembership` reads no Secret and calls no
Keycloak API, and may omit them (they stay accepted, so existing manifests apply unchanged).
They are required, by the CRD, only while `spec.group` is a bare name, for the lookup above, which
needs the client's realm-management `view-users` and `query-groups`; `manage-users` is no longer
needed by this controller for memberships. `identityProvider.secretRefs` (below) is then only
needed for bare-name groups.

#### Listed identity provider addresses

With `identityProvider.ownNamespaceSecretOnly` on (off by default), a GroupMembership (bare group name) and an
AgentRegistrationCleanup use a client Secret of their own namespace only: one that names another namespace has Ready `False`,
reason `SecretNamespaceNotAllowed`, and nothing is read or carried out for it.

With `identityProvider.allowedAddresses` set, the controller uses only the listed identity provider addresses for a
`UserLifecycle`, a `GroupMembership` with a bare group name and an `AgentRegistrationCleanup`, each with the client
Secret its entry names. It is empty by default. It grants no right to read a Secret: that stays
`identityProvider.secretRefs`.

```yaml
identityProvider:
  allowedAddresses:
    - baseURL: https://sso.example.com
      realm: demo
      secretRef:
        namespace: krateo-system
        name: identity-lifecycle-idp
        key: clientSecret
```

`realm` is optional; name it in each entry, which limits the entry to this realm. `secretRef.key` is optional: when
set, only that key of the Secret may be used. `insecureAllowed: true` lets an object set `insecure: true`. `http` is
used only when the entry says `http`.

An object that asks for something not listed has `Ready` False with reason `IdentityProviderAddressNotAllowed`, and
nothing is carried out for it. **For a `Deactivated` `UserLifecycle` the end of access is not carried out** until the
address is listed or the object is changed, so list every address in use before setting this.
While an address is not listed the end of access is not finished; `deprovisionedAt` and the date of the account's
deletion are counted again from the time it is.

Before setting the value, list what the existing objects use, one command per kind, and add an entry for each different
address, realm and Secret (no Secret is read):

```sh
kubectl get userlifecycles.identity.krateo.io -o custom-columns=NAME:.metadata.name,ADDRESS:.spec.identityProvider.baseURL,REALM:.spec.identityProvider.realm,SECRET_NAMESPACE:.spec.identityProvider.clientSecretRef.namespace,SECRET:.spec.identityProvider.clientSecretRef.name,KEY:.spec.identityProvider.clientSecretRef.key,INSECURE:.spec.identityProvider.insecure
kubectl get groupmemberships.identity.krateo.io -A -o custom-columns=NAMESPACE:.metadata.namespace,NAME:.metadata.name,ADDRESS:.spec.identityProvider.baseURL,REALM:.spec.identityProvider.realm,SECRET_NAMESPACE:.spec.identityProvider.clientSecretRef.namespace,SECRET:.spec.identityProvider.clientSecretRef.name,KEY:.spec.identityProvider.clientSecretRef.key,INSECURE:.spec.identityProvider.insecure
kubectl get agentregistrationcleanups.identity.krateo.io -A -o custom-columns=NAMESPACE:.metadata.namespace,NAME:.metadata.name,ADDRESS:.spec.identityProvider.baseURL,REALM:.spec.identityProvider.realm,SECRET_NAMESPACE:.spec.identityProvider.clientSecretRef.namespace,SECRET:.spec.identityProvider.clientSecretRef.name,KEY:.spec.identityProvider.clientSecretRef.key,INSECURE:.spec.identityProvider.insecure
```

### Bound to an account id

Memberships can be bound to an account id. Instead of `spec.username`, give `spec.accountId`: the id of the
account at the identity provider. The person is found by this id, whatever the account is called, also after a
rename; no lookup by name happens.

```yaml
spec:
  accountId: 3f1c8a52-0a1e-4d3e-9a55-0d2f3c1b7e90
  group: /org-a/dev
  identityProvider:
    realm: my-org
```

- Exactly one of `username` and `accountId` (a rule in the CRD says so). `spec.expectedUserId` is allowed only
  with `username`, since an `accountId` already names the account. `accountId` is immutable, and none of
  `username`, `accountId` and `expectedUserId` can be added to or removed from an existing membership.
  A `GroupMembership` without `accountId` behaves exactly as before.
- It is passed on to the `KeycloakUserGroupMembership` as `spec.accountId` (needs a keycloak-provider-kog whose
  CRD has the field). With a provider that has not got it, the create is refused with an error that names
  `spec.accountId` (checked with a dry run), never made by a name instead.
- An id nobody has is like a user that does not exist yet: `WaitingForUser`, the reason says that no account has
  that id, and it converges when the account exists.
- `status.userId` is the id found; `status.username` (new) is what the account is called now, as the provider
  reports it: for a membership by name it is `spec.username`, for one by id it follows a rename and is empty
  until the provider has reported it (messages then name the account by its id and say that its name is not known
  yet; the audit record leaves out `affected_user.name`, never a placeholder, and carries the id as
  `affected_user.uid` from the join on). The `USERNAME` column shows it; `ACCOUNT-ID` shows with `-o wide`.
  The `identity.krateo.io/user` label (what the leaver selects by) is set from that name once known and follows
  a rename.
- Nothing else here starts using it yet: the AccessRequest and AccountInvitation controllers keep `username` and
  `expectedUserId`.

### Two objects for one membership

Deleting a `GroupMembership` does not take the person out of the group while **another** `GroupMembership` that
is not being deleted declares the same membership (same realm, same group path, same person, compared by
`status.userId`, so a membership by name and one by account id are the same person) and is a `Member`, in any
namespace. The object goes, the membership stays, the Ready condition, an Event (`IdentityProviderGroupKept`) and
the log say why, and **no** `membership.leave` audit record is written (the delete is counted in
`krateo.audit.writes.excluded`, reason `already_applied`). When both are being deleted, or the other one is not
yet a Member, is another person, group or realm, the person leaves as always.

How: deleting the `KeycloakUserGroupMembership` is what makes the provider leave the group, and the provider
honours `krateo.io/deletion-policy: orphan` on that delete. The controller sets that annotation on its own object
immediately before the delete, and the decision is made again on every attempt from uncached reads, with the
annotation brought to it (set when another object covers the membership, removed when none does). So a restart
between the annotation and the delete, or a failed delete, never leaves an annotation that would make the last
object keep the person in the group. Two objects deleted at the same moment cannot both stay: the one that reads
the other as not deleted did so before that one's deletion timestamp existed, so the other reads it as deleted.
If the answer cannot be told (a list that fails, the person's id not known yet) nothing is removed and nothing is
released; the pass is retried and the condition says so. The right it needs is `patch` on that one kind.
Only a deletion by the controller is covered: an object whose finalizer is removed by hand is garbage collected
without the decision.

To replace one object by another for the same person, wait until the new one is a `Member` before deleting the old one; versions
before the one that introduced this rule do not have the protection, and deleting the old object takes the person out of the group.
The rule can be read from the running controller: its Deployment carries the label `identity.krateo.io/shared-membership: "true"`
(only while `groupMemberships.enabled`; on the Deployment, not on the pods). It means: when two GroupMemberships declare the same
membership, deleting one of them leaves the person in the group. Check it together with a complete rollout, because the label
describes the Deployment, not a single pod.

Going back to a version that does not know `spec.accountId`, and what to do when the id is gone. There are two ways.

**Before going back (no one is taken out of a group).** (1) For each GroupMembership that has `spec.accountId`, create one by
`spec.username` for the same person, group and realm (the name is `status.username`) and wait until it is a `Member`; (2) delete the
one by account id: the person stays and no `membership.leave` record is written; (3) go back. Deleting the objects by account id
without step (1) takes those people out of their groups.

**When a membership by account id has no `spec.accountId` any more.** The GroupMembership keeps
its UID and stays a `Member`, the `KeycloakUserGroupMembership` it made is not touched and still binds the account (nothing is joined,
left or deleted because of it), and `status.userId` stays. Its Ready condition is False with the reason `AccountIDMissing`, and its
message says what is missing. Put the id back by setting `spec.accountId` to the value of `status.userId`, for example
`kubectl patch groupmembership NAME --type merge -p '{"spec":{"accountId":"<the value of status.userId>"}}'`; the Ready condition
returns to `Available` at the next pass. This needs the CRDs chart of this release (the rule is in the CRD). The API server accepts
this one change and no other: only for a membership that has neither `spec.username` nor `spec.accountId`, and only with the id that
its own `status.userId` holds. An id added to a membership by name, a different id, a membership whose status holds no id, and the
removal of an id are all refused. Until the id is back, a UserLifecycle that deactivates the person still finds the membership, by
`status.userId` (see the next section), with or without the label. The membership that is deleted while its id is missing is
deleted as any other: the provider's object goes with it, and the person leaves the group unless another Member GroupMembership of the same
person, group and realm covers it (found by `status.userId`).

This state needs CRD validation ratcheting in the API server: Kubernetes 1.30 or later (on by default from 1.30, stable from 1.33). On an
older cluster, or with the feature switched off, put the id back before you delete the membership.

A membership **by name** without `spec.expectedUserId` while the provider's object carries it is reported the same way (Ready False, reason
`ExpectedUserIDMissing`; the person stays and nothing is changed). That id cannot be put back (it can be given only when the membership is made):
create a second GroupMembership for the same person, group and realm with `spec.expectedUserId`, wait until it is a `Member`, then delete the
first; the person stays. Never delete the provider's object to "make it again": that takes the person out of the group.

### When the person leaves: memberships found by the account's id

A UserLifecycle that is `Deactivated` finds a person's `GroupMembership`s by the label as before AND by the id of
the account it is pinned to (`status.accountID`; nothing is asked of the identity provider or authn for this). It looks at the
`groupmemberships` kind when `spec.identityResources` lists it (in that namespace, if one is named), or when the search
is `everywhere`, and only for objects of the UserLifecycle's provider and realm. A declared id (`spec.accountId`, `spec.expectedUserId`) decides alone: the account's id is the person's, any
other id is somebody else's and is never deleted, also when its label or username say otherwise. Without a declared id,
`status.userId` is only an observation: equal, it is the person's; another id is somebody else's, unless the object
is linked to the person (found by the label, or its username is one of the person's names) and the id was not observed
later than five minutes after the account was disabled (`status.userIdObservedAt`): that one is undecided and is not
deleted, `GrantsRemoved` says `MembershipUndecided` and names the object, and it settles at the provider's next report.
An object that is linked to the person and whose realm cannot be told is undecided too; objects of other people are never. An
object that names no id is found by the label only. Not covered: `KeycloakUserGroupMembership` objects declared directly
without a `GroupMembership` are found only by their label, as before.

### Immutability

`spec.username`, `spec.accountId`, `spec.group` and `spec.identityProvider.realm` are immutable (CEL `self == oldSelf`
in the CRD; the two exceptions are putting back an `accountId` that is missing, described above, and changing the form of `spec.group`, a bare name to the path in the membership's own `status.groupPath` or that path back to its last part, described under Bare names), as `username` and `group` are on the KOG's kind: a change would join the new target
and leave the old membership in place. To move a user, delete the `GroupMembership` and create
another. `spec.group` and `status.groupPath` are limited to 1024 characters.

### Status

`status.phase`, `status.member`, `status.userId`, `status.groupId`, `status.groupPath` and the
conditions come from the KOG object's `status.member`, `userId`, `groupId` and `reason` (a missing
user or group is named in `reason`). A user or group that does **not exist yet** is a waiting
state, not an error: a user brokered from an external identity provider (e.g. GitHub) appears only
after the first login, and a group may be created by another component.

| `status.phase`    | Ready                     | Meaning                                                  |
| ----------------- | ------------------------- | -------------------------------------------------------- |
| `WaitingForUser`  | False, `UserNotFound`     | no user with this username (or no account with this `accountId`) yet; retried every poll |
| `WaitingForUser`  | False, `UserIDMismatch`   | an account holds the username, but not `spec.expectedUserId`; nothing is joined |
| (as the object reports) | False, `ExpectedUserIDMissing` | a membership by name has no `spec.expectedUserId` while the provider's object carries one; the phase and `status.member` stay as the provider reports them, nothing is changed; create a second membership with `spec.expectedUserId`, wait until it is a `Member`, then delete this one |
| (as the object reports) | False, `AccountIDMissing` | the membership has neither `spec.username` nor `spec.accountId`; the phase and `status.member` stay as the provider reports them, nothing is joined or left because of it; set `spec.accountId` to the value of `status.userId` |
| `WaitingForGroup` | False, `GroupNotFound`    | no group with this path (or bare name) yet; retried every poll |
| `Pending`         | False, `NotMember`        | the object is created, the KOG has not joined the user yet |
| `Member`          | True, `Available`         | the user is a direct member of the group                 |

The status follows the object at once (the controller watches the objects it owns), not only at
the poll.

**`spec.expectedUserId` (optional).** The user is found by name, and a name can later belong to somebody
else (the account was deleted and the name taken again). With the id set, an account under the name
with any other id is never joined and never touched: the membership says `UserIDMismatch` (no id in
the message) and, when it is deleted, nothing is removed from the other account. It is passed on to the
`KeycloakUserGroupMembership` (keycloak-provider-kog 0.29.0 or later). With an older provider, whose CRD
would drop the field, the create is refused with an error that says so (checked with a dry run) rather
than joining by name alone; an object that already exists without the id is an error too (the field is
immutable there: delete it to have it created again). Immutable once set, and it cannot be added to an
existing `GroupMembership`. The access request sets it from `status.keycloakUserId`.

### Upgrading to 0.31.0

After the upgrade look at `GrantsRemoved` of Deactivated people: `False` with reason `NamespaceOwnerUnproven` means a namespace
carries the person's name as its owner and has no access mark; the message says what to do.

### Upgrading to a release that sets `spec.expectedUserId`

An access request always sets `spec.expectedUserId` on the `GroupMembership` it makes, so the provider
must be upgraded **first**: keycloak-config-kog 0.29.0 is the first release that has the field, and with an older one
installed a new membership waits with an error that names `spec.expectedUserId` (nothing is joined by name alone). Then upgrade
identity-lifecycle. A `GroupMembership` made by an earlier release has no id and stays valid as it is, with the protection it
had: it is the same membership for the request that is waiting on it.

### Upgrading from a release that wrote the membership itself

An existing `GroupMembership` that is a `Member` stays `Member` through the upgrade: the first pass
creates its object (the KOG observes a new object first, and its kind never reports absent: for a user who is a member
it is up to date, so only reads reach Keycloak, no write and never a `DELETE`; the join `PUT` happens only for a user who is not a member),
and the controller keeps the last observed `Member` status until the KOG reports. That creation is
counted `already_applied` and not recorded as a join. Until the KOG has reported on the new
object, deleting the `GroupMembership` (a leaver, or a deleted user) is held, not carried out: the
leave waits for the KOG's first report (`status.member`), also while the KOG is not running, and
then proceeds as usual. A `GroupMembership` whose object does not exist has nothing to leave and is
released. Upgrade the KOG to >= 0.23.0 and set
`groupMemberships.kog.configurationRef` **before or with** the controller; add the `GroupMembership`
namespaces to the KOG's admission list first.

**Leaver.** Deactivating a user removes their memberships when the
`UserLifecycle` lists `groupmemberships` among its identity resources: the
`identity.krateo.io/user=<username>` label selects the user's
`GroupMembership`s, the lifecycle controller deletes them, and each one's
finalizer is released only once the KOG has removed the membership at
Keycloak. The user counts as de-provisioned only once they are gone.

The controller ensures that label on every `GroupMembership`, whoever created it (the realm chart, an
`AccessRequest`, another chart, `kubectl apply`): a `GroupMembership` created without it is labelled on its next
pass, and one whose label is not a value the leaver accepts for the user (the username itself, as the realm chart
stamps it, or its bounded form; a hand edit, since the username is immutable) is corrected, each with a
`UserLabelSet` Event. A label that is either accepted form is left alone. It is a metadata patch of the label (and of the `identity.krateo.io/username` annotation
when the bounded label differs from the username), never an update of the object, and it is skipped while the
`GroupMembership` is being deleted. Until that pass an unlabelled `GroupMembership` is invisible to the leaver, so
a user deactivated within that window keeps it until the leaver's next pass.

```yaml
  identityResources:
    - group: identity.krateo.io
      version: v1alpha1
      resource: groupmemberships   # all namespaces; set `namespace` to narrow
```

The chart always grants the controller `list`/`delete` on `groupmemberships`,
so no `identityResources` chart value is needed for it.

The leaver removes an **adopted** membership like any other (it carries the same label), including when the user was
already `Deactivated`, and even `Deprovisioned`, before it was adopted: while the state is `Deactivated` the lifecycle lists
the user's grants on every poll, finds the new `GroupMembership`, leaves `Deprovisioned` for `Deprovisioning`, deletes it, and
is `Deprovisioned` again once the KOG has removed the membership.

**Who may create one.** The controller creates the KOG object, which acts with the
KOG's admin configuration, so `create` on `groupmemberships` is a
privileged grant: keep it to platform administrators and the service accounts
that render blueprints, never to tenant users.

See [examples/groupmembership.yaml](examples/groupmembership.yaml).

### Upgrading from 0.12.0 or older

`accessRequest.group` was a bare group name up to 0.12.0 (default `tenants`) and is the group's **full path** since 0.13.0 (default
`/tenants`). An install made with 0.12.0 or older has the bare name stored in its values, and the upgrade is refused with
`accessRequest.group must be the group's full path in the realm ...`. Nothing is changed by the refusal. Before upgrading, set
`accessRequest.group` to the group's full path (for the old default, `/tenants`; check the path in the realm if the group is not at the top).
A bare name is never accepted or converted.

Install **keycloak-config-kog >= 0.32.0** first (the chart annotation `krateo.io/requires-keycloak-config-kog` says so): every
membership, including the ones the AccessRequest join and the adoption create, is written through its `KeycloakUserGroupMembership`
kind. Then:

- `accessRequest.group` must be the group's **full path** (`/tenants`, `/parent/child`); a bare name is refused.
- `accessRequest.namespace` must be a namespace the KOG admits (its release namespace, `admission.allowedNamespaces`, or a namespace
  matching `admission.namespaceSelector`), because the KOG object of the AccessRequest join lives there. Add it before the upgrade.
- **Adoption.** With the AccessRequest controller and `groupMemberships` enabled, the current direct members of `accessRequest.group`
  that no `GroupMembership` asserts are adopted (see "Members of the join group are adopted" above): no new value, and they now
  leave with the user.
- **Leave.** Deleting a `GroupMembership` (a leaver, or a deleted user) waits for the KOG's first report on its object before it
  asks the KOG to remove the membership, so a membership is never released while the user is still in the group (see "Upgrading from a
  release that wrote the membership itself").
- **The user label.** The controller sets `identity.krateo.io/user` on every `GroupMembership` that lacks it, whoever created it, so the
  leaver finds it (see "Leaver"). Expect one `UserLabelSet` Event per unlabelled `GroupMembership` after the upgrade, and none after.
- **render-values.** The chart ships `render-values.yaml` and names it in the `krateo.io/render-values` annotation, so that
  core-provider (>= 2.13.172) can render the chart without a caller's values and record the images of both pods (the controller and the
  intake). Nothing to set. It holds placeholders and is never applied to a cluster.

## Account requests (joiner, from a public form)

An `AccessRequest` (`accessrequests.identity.krateo.io`, namespaced, one namespace:
`accessRequest.namespace`) asks for a platform account. Nobody files one by hand, and nothing
is filed before the requester's email address is confirmed:

1. The **intake** (the portal's request form, or a HubSpot workflow webhook) files an
   `AccessRequestSubmission` (`sub-<hash of the email>`), and nothing else. Both forms carry
   the same fields, and **no username**: `firstName`, `lastName`, `email`, `company`,
   `country`, `phone` (optional), `useCase`, `consentProcessing` (required),
   `consentNewsletter` (optional).
2. The controller emails a one-time link to the address: `<confirmation.linkBaseUrl>#s=<submission>&t=<token>`
   (`linkBaseUrl` is the portal's page `<portal>/public/request-access-confirm`),
   a 256-bit token in the URL **fragment** (it reaches no server, access log or Referer). Only the
   token's SHA-256 is stored (`status.tokenHash`); the link expires after `confirmation.ttl` (24h) counted from the
   first **successful** send, as the mail says. If the mail server refuses, the send is retried with a stored, doubling delay
   (`status.emailAttempts`, `status.nextEmailAttemptAt`: 30 s up to 10 min), whatever wakes the controller; a submission whose
   mail never goes out is deleted `confirmation.ttl` after it was made.
3. On that page the requester **chooses a username**. The page checks a name
   (`POST /request-access/api/v1/username-checks`) and submits the chosen one
   (`POST /request-access/api/v1/confirmations`), both with `{submission, token, username}`:
   two routes, so that no flag can file a request by mistake. Each is an
   `AccessRequestConfirmation` the intake files under a random ticket (`c-<128 bits>`), holding
   the token's SHA-256 only. The intake **holds** the request until the controller has answered
   (re-reading its ticket by name, at most `intake.holdTimeout`, 5s), then answers it: one
   request, one answer.
4. The controller answers each ticket (`status.result`), and only for the holder of a live
   link: a token that matches no live submission (unknown, wrong, expired, used) is `Expired`,
   and nothing about the name is looked up. A name is `Available` only when it meets the
   platform's rules, no Keycloak user holds it, no request that is not rejected asks for it,
   and authn's `/usernames/check` answers it available; otherwise `Unavailable`, which never
   says why. A check that cannot be made (Keycloak or authn not answering) is `Retry`, never
   `Available`. A check spends one of the link's `confirmation.maxNameChecks` (10), persisted
   before any lookup; past them it is `Limit`. The confirmation controller runs one worker, so
   a link's answers never race on its budget.
5. The **final submit** runs the same check against a budget of its own,
   `confirmation.maxFinalSubmits` (3), persisted before any lookup like the checks': a link whose
   checks are spent can still file, and an `Unavailable` submit (an answer about a name too) is
   still bounded. `Available` files the `AccessRequest` (`spec.decision: Pending`) with that
   username and deletes the submission (`Filed`: the token is consumed); `Unavailable` spends one
   try, and another name can be submitted; past the tries a submit is `Limit`, and the address can
   request again once the link expires. A submit answered `Retry` (Keycloak or authn not
   answering, or the request quota full) gives its try back, since nothing about the name was
   learned: only taken names use up the tries. Two people
   can both be told a name is available before either submits ("available right now"): the
   second submit gets `Unavailable`. At approval the controller checks the name again (below).
6. A wrong token is counted (`status.failures`, a Warning Event `ConfirmationTokenMismatch`,
   `krateo_accessrequest_confirmation_mismatches_total`) and **never discards** the submission:
   its name derives from the address, so anyone knowing the address could otherwise discard
   it. A 256-bit token is not guessed; the intake's rate limits are the guard. Unconfirmed, a
   submission is deleted at its expiry. An address that already has a request gets no email.
   An answered ticket is deleted by the intake once it has served the answer (after a read whose
   token hash matches the ticket's). A hold that ends unanswered (the deadline, or the client
   gone) deletes the ticket it filed, pinned to its UID. The controller deletes whatever is
   left (a crashed intake pod's tickets) `confirmation.resultTtl` (1m) after the answer, or
   after creation if unanswered; the chart refuses a `confirmation.maxStoredConfirmations`
   below `intake.pageGlobalRatePerMinute × intake.replicas × resultTtl`.
7. An `expired` answer takes at least `intake.expiredFloor` (1s) from the request's start, and
   a wrong token is counted only after its answer is written, so the timing does not tell an
   unknown link from a wrong token. The confirmation email carries no text the requester
   typed (not even the first name): anyone can file a form for any address.
   It is `multipart/alternative`: the plain text, and a branded HTML part (light only,
   inline styles, tables) whose only variable content is the link and the validity period,
   HTML-escaped; the link is the button's `href` and is shown as text. The logo is a small PNG
   inside the message (`multipart/related`, `cid:`), so the email loads nothing remote and has
   no tracking; `hack/gen-email-logo.sh` regenerates it from a pinned source.

8. **Resend the confirmation mail.** A requester whose mail never arrived or whose link expired
   asks for another (`POST /request-access/api/v1/resend`, below). This is the confirmation link;
   the *set-password* email of an approved request has its own resend annotation (see the
   `access.krateo.io/resend` note under the approval flow). Anyone knowing a pending address can
   ask for a resend, so a resend **does not invalidate the link the requester already holds**: a
   submission has two token slots. `status.tokenHash` is the current link, with its own
   `status.expiresAt`, which a resend never extends. A resend writes only `status.nextTokenHash`
   and `status.nextExpiresAt` (valid for `confirmation.ttl` from the resend), replacing any earlier
   next token, and emails that link. Confirmation accepts either hash (constant time on both),
   so at most **two links are ever live**. The first use (a check or a submit) of the next link
   *promotes* it and the earlier link stops working; the first use of the current link *clears*
   the next one. The presented hash is checked again on the submission each budget write is applied
   to, so a promotion that lands between a read and the write is honoured. A resend whose mail
   fails leaves the requester's link working (the failed next token simply never arrived), the
   resend stays spent, and nothing is retried (a retry would mint another token and spend another
   resend); the condition `ConfirmationEmail` records it. The submission is kept until the last
   live link expires. Only a request still awaiting confirmation resends: first mail sent, a live
   link, no request filed for the address, not being deleted; anything else (an unknown address,
   a confirmed one, an expired one) is dropped silently, and the whole gate is re-evaluated on
   every conflict retry (including a fresh read of the address's request). The budget is the
   request's, persisted on the submission before anything is sent (a crash gives no free mail), and
   it is the only per-address gate: at most `confirmation.maxResends` (3) over its life
   (`status.resends`), at least `confirmation.resendInterval` (1m) apart (`status.lastResendAt`).
   It does **not** reset the link's name-check or final-submit budgets (a resend buys a link, not
   more tries at names). Each send is one `email.confirmation.resend` audit record.
   A resend never overwrites the only live link: with the current link expired and the next one
   live, the next one becomes the current one first, then the new next is written. A link retired
   by a promotion, a clearing or a newer resend (`status.supersededHash`, the last one) is answered
   `Expired` without counting as a wrong token. A resend keeps `status.emailSentAt` (the first
   send); `status.lastResendAt` records it. **Accepted trade-off:** a stranger who knows a pending
   address can spend its `maxResends` (3, at least `resendInterval` apart) and mail it that many
   times; the requester's own link keeps working until its expiry, but no further resend is
   possible for that request. The per-request budget bounds the mail, and the address's owner is
   the one mailed.

**Enumeration bound.** A username's availability is answered only to the holder of a live
link, so every answer costs a confirmed mailbox, and one link gets at most
`confirmation.maxNameChecks + confirmation.maxFinalSubmits` answers. One address has one submission (or one request) at a
time, the stored submissions are capped (`confirmation.maxStoredSubmissions`), and the intake's
per-client, per-token and global buckets bound the rate. A catch-all domain multiplies the
mailboxes an attacker controls, but not past the submissions cap: at most
`maxStoredSubmissions × (maxNameChecks + maxFinalSubmits)` answers (26 000 with the defaults) are outstanding at
any time, each paid for with a filed form and an opened email.

**A second submission for an address that already has a request** files nothing and is deleted.
With `accessRequest.repeatNotice.enabled` (default `true`), the controller also emails that
address once, so a person who already has access and forgot learns it. The web response to the
requester does not change (every submission gets the same answer, and the email goes to the
address, never to whoever typed it). What the email says follows the existing request's phase:

| Existing request | Email |
|---|---|
| `Approved`, `UserCreated`, `EmailQueued`, `Onboarded` (the user exists or is being created) | "You already have an account", with ONE link, the portal sign-in (the portal home, from `confirmation.linkBaseUrl`), and the hint to choose "Forgot password?" on the sign-in page (a proper login through the portal client; no direct Keycloak reset link) |
| `Pending`, `AwaitingPriorTrialChoice`, `Conflict` (no decision, or approved and not provisioned) | "Your request is already being reviewed", the portal home only |
| `Rejected` | none: this controller sends no rejection email, so a repeat is dropped as before |

It goes through the same mail sender (`accessRequest.smtp`) as the confirmation, with the same
branded layout; no text the requester typed reaches it. It is limited to one email per address per
`accessRequest.repeatNotice.window` (default `24h`), recorded on the AccessRequest as the annotation
`access.krateo.io/repeat-notice-at` (an RFC 3339 time), so the limit survives a restart. The
annotation is written before the send: a failed write can lose one notice, never repeat one; a
failed send releases it for the retry. `accessRequest.repeatNotice.enabled: false` restores the
silent drop. `accessRequest.repeatNotice.signInUrl` (an absolute https URL, default empty) is the sign-in link used verbatim; empty derives `scheme://host/` from `confirmation.linkBaseUrl`, which drops any path, so **path-mode installs (portal under a prefix such as `/cmp/`) must set it**. Each send is one `email.repeat-request` audit record.

Until it is confirmed, a request is not actionable, not counted against the request cap (the
submissions have their own quota, `confirmation.maxStoredSubmissions`) and not copied to
HubSpot. The controller sends the confirmation itself (`accessRequest.smtp`), through any SMTP
provider: nothing in the chart or the code defaults to a provider's host, token endpoint or scope
(see [Mail sender](#mail-sender-accessrequestsmtp)). Every write (the email, each authn check, the request filed, the deletions) is
one audit record with `cause_ref` = the submission; none carries the token, the link or the
address. The two halves of the trail are linked: the `AccessRequest` records its submission's UID
(`spec.submissionUID`, immutable), and the record of the submit that filed it has
`cause_ref` = the submission and `object_ref` = the request. authn's call carries the baggage `session.id` = the submission's UID (the
`AccessRequest`'s UID at approval); the controller's own rows carry no `session.id`.

### Mail sender (`accessRequest.smtp`)

`accessRequest.smtp.host` and `accessRequest.smtp.mailbox` are required with `accessRequest.enabled`
(no default). `mode`:

- `xoauth2` (the default mode): SMTP AUTH XOAUTH2 with an access token from any OAuth2
  client-credentials endpoint. Required: `clientId`, `token.url`, `token.scope` and `secretRef` (the
  client secret, read from the mounted Secret on every send).
- `basic`: SMTP AUTH with `username` (the mailbox when empty) and a password, PLAIN or LOGIN as the
  server offers. Required: `secretRef` (the password).
- `plain`: no TLS and no authentication, for a test SMTP sink only (`tls: starttls`, the default, is ignored; `tls: implicit` is refused, at render and at startup).

`token.url` must be https (the client secret is posted to it): the schema, the render and the controller refuse any other scheme. `tls` (`xoauth2` and `basic`) is `starttls` (the default, usually port 587) or `implicit` (TLS from the
first byte, usually port 465). `caBundle` (`configMap`, `key`, the same shape as `authn.caBundle`) names a ConfigMap key holding a private CA for an internal
relay or identity provider: it is trusted IN ADDITION to the system roots (authn's bundle trusts only its own CA; this one
serves two endpoints that may have different issuers), for the SMTP connection and for the token endpoint, mounted read-only and
re-read on every send, so a rotated bundle is followed with no restart. There is no way to skip verification; the render and
the controller refuse a `caBundle` with mode `plain`. Credentials are never sent on a connection that is not encrypted: with
`starttls` a server that does not offer it is refused before any AUTH. The retired `tenantId` is ignored
when empty; set with `xoauth2` and no `token.url`, the render refuses and prints the `token.url` and
`token.scope` that replace it. Both the render and the controller's startup refuse a missing required
setting, naming it.

These are examples, not defaults. Basic auth against a relay:

```yaml
accessRequest:
  smtp:
    mode: basic
    host: smtp.example.com
    port: 465
    tls: implicit
    mailbox: noreply@example.com
    username: smtp-user
    secretRef: {name: smtp-password, key: password}   # the SMTP password
```

Microsoft 365 (an Entra app with SMTP.SendAsApp; `<tenant-id>` is your directory's id):

```yaml
accessRequest:
  smtp:
    mode: xoauth2
    host: smtp.office365.com
    mailbox: noreply@example.com
    clientId: <application-id>
    token:
      url: https://login.microsoftonline.com/<tenant-id>/oauth2/v2.0/token
      scope: https://outlook.office365.com/.default
    secretRef: {name: smtp-client-secret, key: clientSecret}
```

An administrator decides by patching `spec.decision` (`Approved` or `Rejected`), the only field
that may change; it never goes back to `Pending`.

**Attribution.** The chart's Kyverno policies (always rendered with the feature, never optional;
Kyverno CEL policies, `policies.kyverno.io/v1` `NamespacedMutatingPolicy` and
`NamespacedValidatingPolicy` in the requests' namespace, Kyverno >= 1.19, with read-only RBAC on
accessrequests aggregated into Kyverno's controllers) stamp, in the update that changes the decision, `access.krateo.io/decided-by` (the requesting
user) and `access.krateo.io/decided-value` (the new decision). An annotation survives later
updates, so the stamp is history: the controller acts on a decision only when `decided-value`
is the current `spec.decision` and `decided-by` is set (else Ready `DecisionNotAttributed` or
`DecisionStampStale`, and nothing is done), and copies the decider to `status.decidedBy`. The
same policy refuses a request filed stamped or not `Pending`, and an update that changes the
stamp without changing the decision. **Who decides:** only a member of
`accessRequest.deciders.groups` (default `admins`, the realm baseline's admins group) or a user listed in
`accessRequest.deciders.users` may change `spec.decision`; a ServiceAccount never may, the
controller's own included, whatever RBAC allows. The chart grants those same subjects
`get`, `list`, `watch`, `patch` and `update` on `accessrequests`, and `delete` on `accessrequests` alone (the page's Reopen and Delete actions; no create, and no delete on `agentclientrequests`), in the requests' namespace (a `Role`
and `RoleBinding` named `identity-lifecycle-deciders` (the chart name, unless `nameOverride` is set), rendered from the same lists; both empty renders
neither), so the permission and the restriction cannot drift. A decider deletes only a `Rejected` request: the same decided-by policy refuses their delete of a Pending or Approved one (a silent rejection, or an erased approval record). The same Role also lets them read the
access-requests portal page's objects in that namespace (`get`, `list`, `watch` on the widgets `flexes`, `pageheaders`,
`cards`, `tables`, `paragraphs`, `buttons`, `descriptions` and `alerts` (the review drawer), `inputs` and `segmenteds` (the People search and the Decided status filter), `forms` (the Reject action's Form, where the reason is typed), plus `tabs` for the Agent clients tab when `agentClientRequests.enabled`, and `get` on `restactions`): the page chart creates no RBAC, so the deciders list is
the one source of that grant, and the request data behind the page (the accessrequests) is readable only by deciders. Whether
others also see the page's layout depends on the platform's own RBAC, which this chart does not control. The controller also ignores a stamp naming a
ServiceAccount (Ready `DecisionByServiceAccount`).

**A decision changed mid-pass.** After each provisioning step the controller re-reads the
decision from the apiserver's answer; if it is no longer an attributed approval, the remaining
steps are not sent, and `ProvisioningInterrupted=True` (reason `DecisionWithdrawn`) says what was
done: a user already created is left as is, identifiable by its `krateo-access-request-uid`
attribute.

**On an approval**, in order, each step persisted in the status from the answer of its own
write before the next one is sent (a failed step is retried with backoff, never redoing the
ones before it):

1. **Availability, strict.** The request is `Conflict`, and nothing is written, if a Keycloak
   user has the username, if **authn's username check** answers it unavailable (`reserved`,
   `invalid`, `name_claimed`, `name_held_legacy`, `name_provisioned`, `name_bound`: authn lists
   every RoleBinding and ClusterRoleBinding naming the User, so the controller reads none). The
   check is
   `POST <accessRequest.authn.url>/usernames/check` with the controller's projected
   ServiceAccount token (audience `authn`), opted in by the chart's authn mapping CR. It
   **fails closed**: anything but a `200` verdict creates nothing, with Ready
   `NameCheckMisconfigured` (authn 401/403: an opt-in or caller problem),
   `NameCheckRejected` (400) or `NameCheckUnavailable` (503, unreachable), and a `NameCheck`
   condition whose reason is authn's cause (`UsernameCheckNotAllowed`, `NoMapping`, ...),
   retried with backoff. Where authn serves its internal listener over **HTTPS** (authn
   >= 0.49.0, `internal.tls`), set `accessRequest.authn.url` to `https://...` and
   `accessRequest.authn.caBundle` to the ConfigMap key holding the CA that signs authn's
   certificate (a trust-manager Bundle): the controller trusts exactly that CA and re-reads it
   when the ConfigMap changes, so a CA rotation needs no restart. A wrong or missing bundle is
   `NameCheckMisconfigured` with cause `CertificateUntrusted` or `CABundle`, and an `http://`
   url against the HTTPS listener is `NameCheckMisconfigured` / `PlainHTTPToHTTPS`, not
   "unavailable". The call carries the reconcile's trace context and a `session.id`
   baggage set to the AccessRequest's UID (authn's audit row requires it; the controller's own
   rows carry none), and is one audit row. The controller reads no Secret at all: its credentials are
   mounted. A user whose id the request already holds (`status.keycloakUserId`) is the
   request's own, not a conflict. So is the user this request created on a pass whose answer
   was lost (a `201` whose status write failed): the controller sets the attribute
   `krateo-access-request-uid` to the request's UID at creation, finds it with
   `GET users?q=krateo-access-request-uid:<uid>`, checks the answer again (exactly one user,
   holding exactly that value, with the request's username, the one holding the name), and
   adopts it without a second create. Any other user holding the name is a `Conflict`. The
   realm's user profile must declare the attribute, admin-only (krateo-keycloak-realm 0.3.0
   does); a realm that drops it never adopts.
   **Reserving the name (opt-in, off by default).** With `accessRequest.authn.usernameReserve.enabled`
   the client can also call authn's `POST /usernames/reserve` and `/usernames/release` (authn >= 0.82.0, and
   authn-crds 0.82.0 or later, so that the mapping serves `spec.usernameReserve`, which the chart then sets;
   `crdVerified: true` asserts it where there is no cluster to look in). Every answer is one of four
   classes: go on (reserved, released, still in use, or reserving off), try again soon (authn undecided),
   an operator must act (the mapping lacks the opt-in, or the credentials), or final (the name cannot be used).
   Withdraw the open invitations before you switch it off ([Withdrawing](#withdrawing-and-correcting-a-mistake)).
   With it on, "this user signed in" is taken from the check's `signedIn` field (a reserved name gives
   `claimedBy: you` too): only `signedIn: true` counts, and an authn that does not send the field
   counts as not signed in (one log line says so). Off, nothing is sent and the check reads as before.
2. **The Keycloak user**: `POST /admin/realms/{realm}/users`, enabled, with the email not
   verified and no credential; `status.keycloakUserId` is the id of Keycloak's `201`. A `409`
   (taken in between) is a `Conflict`. Then a `GroupMembership` for the user and `accessRequest.group` (`/tenants`) is created, labelled
   `identity.krateo.io/user` so the leaver removes it, and the controller waits for it to report the user `Member`
   (read from Keycloak by the KOG): `status.group` is set then, and no email goes out before. Until then Ready says
   `GroupMembershipPending` (a Warning event after 5 minutes); a `GroupMembership` of that name asking for another
   membership is `GroupMembershipConflict`, never overwritten. It says so when that object is for an
   earlier account with the same username that nobody had signed in with. A username somebody has signed in with stays theirs:
   the request is a `Conflict` before it gets here ([why](#a-username-stays)).
3. **The set-password email**: `PUT .../users/{id}/execute-actions-email` with
   `["VERIFY_EMAIL","UPDATE_PASSWORD"]` (a list per installation, `accessRequest.email.actions`: a closed list
   of VERIFY_EMAIL, UPDATE_PASSWORD and CONFIGURE_TOTP, which also makes the person set up an authenticator app in the
   same visit; each once, UPDATE_PASSWORD always) and the link lifespan (`accessRequest.email.lifespan`,
   72h) and, when set, the landing client and address (`accessRequest.email.clientId` and `redirectUri`, sent as `client_id` and
   `redirect_uri`: the address must be one of the redirect addresses of that client, not the portal's sign-in callback;
   with both empty the link names neither); `status.emailQueuedAt` is set only on Keycloak's `204` (phase `EmailQueued`: Keycloak
   accepted the email for sending, which is not delivery).

**A failed send.** Keycloak (26.6) records no user event for an admin-triggered execute-actions
email, success or failure, even with every user event type enabled; with admin events on, it
records `ACTION USER users/<id>/execute-actions-email` for a successful send only. On an SMTP
failure the `PUT` answers `500` ("Failed to send execute actions email") and the reason is only
in Keycloak's server log. (`SEND_EXECUTE_ACTIONS` and `SEND_ERROR` are not Keycloak event types:
its events API answers `500`, "No enum constant", for either name.)
The controller is therefore the place a failed send shows. Any answer but `204` (or none) is:

- an audit record (`user.actions_email`, outcome failure, the status code);
- Ready `EmailFailed` (or `MailOutcomeUnknown`), its message carrying the HTTP status, and a Warning Event; the phase stays
  `UserCreated`;
- one count of **`krateo_accessrequest_email_failures_total{reason}`** on `:8080/metrics`,
  `reason` = `http_<status>`, `no_answer` (sent, nothing came back) or `not_sent`; alert on its
  increase, e.g. `increase(krateo_accessrequest_email_failures_total[15m]) > 0`;
- followed up as [One account, one email](#one-account-one-email) says.

**Drift.** On every reconcile of a request that created a user, the user holding the name must
still be `status.keycloakUserId`. Otherwise (deleted, or recreated: the OIDC sub moved) Ready is
`KeycloakUserMismatch`, a Warning Event is recorded, and nothing is done automatically: no join,
email, resend or onboarding. **Duplicates.** Requests that are not rejected and ask for the same
username each carry `DuplicateUsername=True` naming the others; approving one never acts on
another, the availability check at approval decides, and Keycloak's unique username serializes
concurrent approvals (the losing create's `409` is a `Conflict`).

**Resend**: set the annotations `access.krateo.io/resend` and `access.krateo.io/resend-confirmed` to the same new value (a timestamp) on an
`EmailQueued` request, at least a minute after the last email; each value is processed once (`status.lastResend`). The account
is replaced and the new one gets the email ([One account, one email](#one-account-one-email)). **First sign-in**:
`Onboarded` means this request's user signed in. On every poll of an `EmailQueued` request the
controller asks authn's username check (authn >= 0.46.0) with the claimant `{oidc,
accessRequest.keycloak.issuer, status.keycloakUserId}`; only `name_claimed` with `claimedBy: "you"`
marks it `Onboarded`. A claim by anyone else, a legacy hold, or no answer leaves it `EmailQueued`.
authn compares the issuer byte for byte with the one in the user's ID token, so
`accessRequest.keycloak.issuer` must be the realm discovery document's `issuer` exactly (no
trailing slash): a different value never reaches `Onboarded`. **On a rejection** nothing is written to Keycloak (phase
`Rejected`). **Deleting** a request removes its finalizer: the Keycloak user stays. When the CRM copy is on and the request has a
copy in the CRM, the finalizer comes off only after the CRM copy is cleaned up, with the same cleanup retention runs (see "The CRM
copy goes with the request"); a request that was never copied, a CRM that is off and a copy already cleaned up are released at once.

**CRM copy** (`accessRequest.crm`, optional, off by default) holds a copy of each request in a CRM; Krateo is the
source of truth. `accessRequest.crm.enabled` turns it on and `accessRequest.crm.provider` names the CRM (`hubspot`, the
first). With it off nothing is sent to a CRM and `status.crm` is never written. The controller speaks to a CRM in three
provider-neutral verbs: **copy** a new request, **record the outcome** on the copy, and **clean up** at retention. The CRM
itself failing never blocks the request: it is recorded, retried on a doubling backoff (`status.crm.nextAttemptAt`) and
surfaced as `CRMSynced=False` (`status.crm.provider` names the provider).
Switching `accessRequest.crm.enabled` on also copies the requests from the portal that already exist (undecided, approved or refused),
exactly once each, unless their data has been cleaned up already or their retention window is at its end; whoever wants to avoid that
must delete those requests before switching it on.

With the **HubSpot provider** (`accessRequest.crm.hubspot`), a portal request is submitted once to a HubSpot form (Forms API
v3, with the legal consent); the contact's `krateo_demo_access` (`approved` once the user exists, `rejected`, `active` on
the first sign-in) and `krateo_demo_decided_at` are set with an access key read from a Secret on use (never logged,
recorded or written to a status). The key is a HubSpot **service key** (Development, Keys, Service keys, with the scopes below): according to
HubSpot's documentation legacy private apps can no longer be created since 26 October 2026, and an existing one is still supported, so a
private app's token that is already in the Secret keeps working. Leave the key's **automatic rotation off**: the rotated key is a new one,
and the one stored in the Secret would stop working. To rotate by hand choose **Rotate and expire later** (the old key lasts 7 days),
then replace the Secret's value. The controller reads the mounted file on every call and the chart mounts the Secret as a directory
(never `subPath`), so a replaced value is followed without a restart, once the kubelet has updated the mounted file (usually within a minute or two).

HubSpot prerequisites (in the HubSpot account, before enabling the copy): the contact properties
`krateo_demo_username`, `krateo_demo_use_case`, `krateo_demo_access` and `krateo_demo_decided_at`,
the last a **datetime** property (written as epoch milliseconds); a form with the request's
fields (`accessRequest.crm.hubspot.formGuid`; the username is written to the contact with the decision,
`krateo_demo_username`; a form that REQUIRES a username, mapped to a contact property, needs
`accessRequest.crm.hubspot.formUsernameProperty` set to that property's internal name: the submission
then carries `spec.username` in it, and the retention cleanup clears it from a contact it keeps; empty,
the default, sends and clears nothing extra); and a service key (or an existing private app) with `crm.objects.contacts.read`,
`crm.objects.contacts.write` and the communication preferences read scope (see the retention below), and, ONLY for a request whose first tick was a notice with the newsletter ticked, a fourth right, `communication_preferences.write` (a portal request's contact is addressed by email,
`PATCH /crm/v3/objects/contacts/{email}?idProperty=email`). The Forms host is
`accessRequest.crm.hubspot.formsUrl`, required with the provider: the Forms API host of the HubSpot account's data region (the chart
and the controller carry no regional default; the render refuses it empty, and the controller refuses to start without it). **The copy needs retention**: see
[Retention](#retention-of-decided-requests-data-protection) (the CRM copy goes with the request).

The old `accessRequest.hubspot` key (before the CRM-neutral values) is refused at render when `accessRequest.hubspot.enabled` is true, with a message naming
`accessRequest.crm.hubspot`: move its keys there (`enabled` becomes `accessRequest.crm.enabled` with `provider: hubspot`).

*Adding a CRM.* Implement `crm.Provider` (`internal/clients/crm`): `CopyRequest`, `RecordOutcome`, `Cleanup`, the
three endpoint addresses for the audit records, and a `FromEnv` that reads its own settings
(`IDENTITY_LIFECYCLE_AR_CRM_<PROVIDER>_*`) and names the required ones left empty; register it in
`internal/clients/crm/providers`; add its value to the `provider` enum of `values.schema.json` and its own block
beside `accessRequest.crm.hubspot` (closed schema, every string with a `maxLength`), with the env in the controller's
Deployment. The controller imports only `crm` and `providers`, never a provider.

*The HubSpot inbound adapter* is separate and unchanged: the intake's `POST /request-access/api/v1/hubspot` webhook
(HubSpot's own signature format, `accessRequest.intake.hubspotWebhook`) and `spec.hubspotContactId` with
`source: agentiko.eu` (stored spec data, immutable). A second CRM's inbound adapter would sit beside it, with its own
route, signature and its own contact-id field, never changing these.

Every write (the Keycloak create, join and email, the CRM copy and outcome update) is one
audit record (see [Audit trail](#audit-trail)), `cause_ref` = the `AccessRequest`.

### The intake

`identity-lifecycle intake` (its own Deployment and ServiceAccount, which may `create`
submissions, and `create`, `get` and `delete` confirmations, in their namespace: no list, no
watch, no read of a submission, nothing on accessrequests; it is never opted in to authn's
username check):

- `POST /request-access/api/v1/requests`: the portal's request form (a form action from the
  portal origin), same-origin JSON. No CORS headers are ever sent.
- `POST /request-access/api/v1/hubspot`: a HubSpot workflow "Send a webhook" action
  (customized body, flat keys `hs_object_id`, `firstname`, `lastname`, `email`, `company`,
  `country`, `phone`, `krateo_demo_use_case`, `consent_processing`,
  `consent_newsletter`). The request signature is verified before the body is read:
  `X-HubSpot-Signature-v3` (HMAC-SHA256, timestamp at most 5 minutes old) when present, else
  `X-HubSpot-Signature` v2 (`accessRequest.intake.hubspotWebhook.allowV2`), with the HubSpot
  app's client secret mounted from a Secret. The signed URI is
  `accessRequest.intake.publicBaseUrl` + the request target: the gateway must not rewrite it.
  v2 has no timestamp, so a v2 request must carry its freshness **in the signed body**: the key
  `accessRequest.intake.hubspotWebhook.v2TimestampField` (default `submitted_at`), epoch
  milliseconds or RFC 3339, within `v2MaxSkew` (default 10m) of now; a v2 request without it, or
  outside it, is refused (`401`), so a captured request cannot be replayed later (it could
  otherwise revive a deleted request). **HubSpot workflow setting:** in the "Send a webhook"
  action's customized body, add the key `submitted_at` mapped to the contact property *Recent
  conversion date* (the form-submission time). A webhook retried by HubSpot after the window is
  refused too.
- `POST /request-access/api/v1/username-checks` and `POST /request-access/api/v1/confirmations`:
  the confirmation page, `{submission, token, username}` → `200 {status}`, one of `available`,
  `unavailable`, `limit`, `expired`, `retry` (also: no answer within `holdTimeout`) or `filed`;
  `filed` adds `username` (only that), for "Your username will be …". A username that breaks
  the rules is `400 {error, fields: ["username"], rule}`, `rule` one of `length`, `charset`,
  `dns-label`, `reserved` (the page maps it to its copy: the rules live only here), filed
  nowhere and costing no check. A pod holds at most `intake.maxHolds` requests at once (then
  `503`, `krateo_accessrequest_intake_unavailable_total{reason="holds"}`), on top of the rate
  limits; an expired hold is `krateo_accessrequest_intake_hold_timeouts_total`.
- `GET /request-access/api/v1/config`: the settings the public request-access pages need,
  not secret and about no request: `{"confirmationTtlSeconds": 86400, "resendEnabled": true, "resendIntervalSeconds": 60}`.
  `resendEnabled` is `false` when the resend is retracted (`accessRequest.intake.resendEnabled: false`), and
  `resendIntervalSeconds` is then **omitted**: the pages read `resendEnabled` to hide the resend action.
  `confirmationTtlSeconds` is **the confirmation link's lifetime, the controller's own
  `accessRequest.confirmation.ttl`**: the chart passes that one value to the controller and to the
  intake (`IDENTITY_LIFECYCLE_INTAKE_CONFIRMATION_TTL`); there is no second key to set and no copy
  to drift, and a pod not given it answers `404` rather than guess. The public pages read it on
  the same origin to say how long the link in "Check your inbox" lasts. An endpoint, not a
  ConfigMap, because the pages are anonymous (a ConfigMap read needs a grant for a caller that has
  no identity) and the intake already sits behind the one route the public pages use; it has its
  own per-client and global buckets (60/min, 600/min) and `Cache-Control: no-store`.
- `POST /request-access/api/v1/resend` (served unless `accessRequest.intake.resendEnabled` is `false`, default `true`: then the route is absent and answers `404` like any unknown route, the controller drops resend tickets unacted on, and the rest of the intake is unaffected): `{email}` → **always `202 {"status":"received"}`**, the
  one accepted body, for a pending request, an unknown address and a confirmed one. The intake
  never reads a submission and keeps no per-address state, so it cannot know which: **every
  accepted resend files a short-lived ticket** (an `AccessRequestConfirmation` with
  `spec.resend: true`, the submission named after the address, no token, no username) and
  answers; the resend controller acts on it as described in the confirmation flow, step 8, and
  deletes it (nobody reads its answer; a ticket it never handled is deleted after
  `confirmation.resultTtl`). Tickets are bounded by `confirmation.maxStoredConfirmations`. What differs by request is only
  independent of the address: `400` (a malformed address, naming `email`), `429` (the client's
  or the resend bucket), `503` (the apiserver or a full quota). Every answer, including the `503`s,
  takes at least the intake's `--resend-floor` (300ms, not a chart value) counted from the start
  *including* the ticket's creation, so its timing does not tell either. The rate limits are
  `intake.resendRatePerMinute` (2) and `intake.resendBurst` (2) per client, and
  `intake.resendGlobalRatePerMinute` (20, burst equal to it, at least 10x the per-client rate) across
  all clients: a bucket of its own, so a resend flood cannot `429` the page's checks. The chart
  refuses `confirmation.maxStoredConfirmations` below
  `(pageGlobalRatePerMinute + resendGlobalRatePerMinute) × replicas × resultTtl`; bursts are not
  counted in that sizing, so a brief burst can exceed it, and the hard ResourceQuota is the backstop
  (a `503`, never unbounded storage).

A valid request, a duplicate (one request per email address while it exists, see
[below](#one-request-per-email-address): the request's name is derived from it, so a second
submission changes nothing) and a filled honeypot field (`website`) all
get the same `202` body; a validation failure gets `400` with the invalid field names only.
The username rules (`internal/naming`: `plumbing/usernames.Check`, which covers the form authn issues and the reserved names, plus the tenant cap of 3 to 56 characters as a DNS label) are the only gate on a username's shape, because authn checks only that a name is not reserved. They are applied at four layers: on the page's check and submit routes before anything is filed; by the CRDs' validation (length and pattern), so a direct create cannot bypass the intake; by the controller before any lookup; and again at approval, before it creates a user (a refused name is `Conflict` / `InvalidUsername`, with nothing written). A
ResourceQuota (`accessRequest.maxStoredRequests`) caps the stored requests (`503` past it).
Rate limits back the gateway's (`429`): a token bucket per client (an IPv6 client keyed by its
/64; the client addresses are kept only in the intake's memory, never in objects, logs or metrics, and each is forgotten 10 minutes after its client's last request, or after the time its bucket needs to fill up when that is longer), and a global one across all clients (`globalRatePerMinute`, `globalBurst`) that a client
draws only after passing its own; the global rate must be at least 10× the per-client one (the
render fails below that), so one client at its limit cannot exhaust it for everyone. The page's
checks and submits (`page*`) have buckets of their own, and checks and final submits share a
per-token rate bucket (`tokenChecksPerMinute`, `tokenBurst`; best effort per replica, the controller's
budget is the gate). The HubSpot webhook draws its own bucket, all senders together
(`hubspotWebhook.ratePerMinute`, `burst`; HubSpot's senders share addresses), never the forms'. `accessRequest.intake.trustedProxies` (the gateway's CIDRs) is
required: the render fails without it, since every request would otherwise share one bucket.
`phone` is normalised before its E.164 check: whitespace (spaces, tabs, no-break spaces) is
removed, nothing else ("+39 333 123 4567" is stored "+393331234567"; hyphens, parentheses or a
missing "+" are a `400`).

**Routing.** With `accessRequest.intake.route.enabled` the chart renders an `HTTPRoute` for a
host-mode Gateway: `hostnames: [route.hostname]` (the frontend's hostname, same origin),
`PathPrefix /request-access/api`, no rewrite (the webhook's signature covers the path),
`parentRefs: [route.parentRef]` (default `krateo-system/krateo-gateway`), backend the intake
Service. Gateway API's longest-prefix precedence puts it ahead of the frontend's `/`. Off by
default: where the installer routes by path, it renders nothing. Every fail gate of the
feature (Keycloak, authn, SMTP, `trustedProxies`, the route's hostname, the webhook's
`publicBaseUrl`) fires only with `accessRequest.enabled`: with it off, the chart renders as it
did before the feature.

**Visible when it bites:** the intake serves `krateo_accessrequest_intake_rate_limited_total
{route,bucket}`, `krateo_accessrequest_intake_unavailable_total{route,reason}` (`reason="cap"`
when the quota is full) and `krateo_accessrequest_intake_filed_total{route}` on its metrics
Service (`<release>-intake-metrics:9090`, never routed publicly), and logs a WARN at the cap. The
controller exports `krateo_accessrequest_stored` and `krateo_accessrequest_cap` and records a
Warning Event `AccessRequestCapReached` on the ResourceQuota when it fills (a Normal
`AccessRequestCapRelieved` when it has room again).

**Right after the install** the intake answers `503` for up to five minutes: a ResourceQuota
refuses every create it counts until the quota controller has computed its usage, which for a
just-installed CRD can take the controller's full resync period. It is counted as
`reason="quota-pending"` and logged as a WARN; it clears by itself. `kubectl -n
krateo-access-requests get resourcequota -o yaml` shows a `status.used` entry for every counted
resource once it has.

### Consent texts and their versions (`accessRequest.consent`)

Off by default: with it off, nothing here exists and the form, the config route and the CRM copy are as before.

It can later be shown which text a person was shown and confirmed only if the request records **which text**. With
`accessRequest.consent.enabled`, the texts live in one place, the values, and a request records, unchangeably, the
**version id** of the text the requester was shown, the **SHA-256** of that text and the **time** the intake accepted
the form, for each of the two ticks (the text shown and confirmed before the request is processed; the newsletter).

- **What the first tick means (`processing.kind`).** Required, no default, when the feature is on: `notice` (the person confirms
  having read the text) or `consent` (the person gives a consent). The kind is stored with the record, so it stays clear later what the
  tick meant. The field `consentProcessing` keeps its name; its meaning follows the kind. The newsletter tick is always a consent.
  The kind is not in the config answer. With the CRM copy on, a request of kind `notice` is copied with **no legal part in the form at
  all** (HubSpot accepts that and records no consent; measured in a test account): no copy of it carries `consentToProcess: true`, and
  the notice text is never sent. The contact's legal basis (`hs_legal_basis`) is set with the outcome update, only on a contact this
  request created. **The newsletter tick of a notice is a step of its own** after the copy was accepted (a minute later), only when the
  person ticked it and `newsletterSubscriptionTypeId` is set: the controller READS the status of that subscription type first
  (`communication_preferences.read`); SUBSCRIBED: nothing is sent; no entry or not specified: ONE write subscribes the address with the
  legal basis `CONSENT_WITH_NOTICE` and the recorded newsletter text as its explanation (`communication_preferences.write`, the
  **fourth right** of the token, needed only for a notice with the newsletter; measured in a test account: a token with the three other rights is refused for this write with 403, and a token with a wider set-up key is accepted (the write answered 200, the status then read SUBSCRIBED with the basis `CONSENT_WITH_NOTICE`); that the name `communication_preferences.write` is the one HubSpot gives the scope is not yet measured); UNSUBSCRIBED: never written, the person's own choice
  stays; anything unclear or an error: nothing is sent and it is tried again on the usual back-off. A read comes before every write,
  so a restart or a lost answer never sends it twice blindly. The result is `status.crm.newsletterResult` (`already`, `set`,
  `leftalone`) with `newsletterAt`; its failures (`newsletterFailures`, `newsletterNextAttemptAt`) are kept apart, so that it never
  holds up the outcome update or the cleanup. A 403 puts the missing right, and not the server's words, into the `CRMSynced`
  condition. Nothing of this is sent within the margin before the end of the retention window or once the cleanup has begun. A
  request whose first tick was a consent is copied as before, the newsletter answer in the form.
- **The sentence at the tick.** The text from `/config` is the sentence shown AT the tick, so that what is ticked is what is stored. A
  form built by somebody else shows exactly that sentence at the tick (no addresses in it: the form has its own link to the notice).

- **Versions.** A version has a name (`2026-12`: the month it is published, `2026-12.1` for a second one in the same month) and one
  text per language. The id of one text is `<name>/<language>`, for example `2026-12/it`. A new text is a new version, for every
  language. Only the purpose's `current` version is **offered**; every older one stays listed, because a request or a CRM
  copy made under it refers to it. A text that is offered is never edited: add a new version. Pin it with `sha256` and the render
  fails if the text stops hashing to it. Until the first real request a text may still be corrected under the same name; after that
  every change is a new version. The chart cannot know whether a request or a CRM contact still uses a version: keep it
  as long as one may. A text is plain text; the service never interprets it (no HTML, no links), so the form shows its own link
  to the privacy page. The text is never trimmed or normalised, in the config answer or before the fingerprint (an empty line is a
  paragraph, a single line break a line break), and the render refuses one that begins or ends with white space. In a YAML block write
  `|-` (no line break at the end); `|` adds one.
- **The address of the privacy notice** (`noticeUrl`, optional, processing texts only) belongs to the text it is set on:
  `accessRequest.consent.processing.versions[].texts[].noticeUrl`. It must be an absolute `https` address with a host, without user name or
  password, without white space or control characters, at most 2048 characters; the render and the service both refuse anything else and name
  the version and language. `/config` serves it as `noticeUrl` in `processing.texts[]` only where it is set, and the record keeps it as
  `spec.consent.processing.noticeUrl`, written by the service from the catalog entry of the version named (the form sends nothing of it; a
  field of that name is an unknown key). It is not part of the fingerprint, which covers the text alone: a changed address is a new version,
  like a changed text. The record proves the address, not what was published there. It is not copied to the CRM.
- **Languages.** Every offered version has a text in `defaultLanguage` (the render refuses otherwise). The form shows the person's language
  when the version has it, else `defaultLanguage`, and sends back the id of the text it **really** showed.
- **The form** reads the offered texts from `GET /request-access/api/v1/config` (key `consent`: `defaultLanguage`, and per purpose
  `current` and `texts` of the current version; the `newsletter` key is absent when it is not offered) and sends
  `processingConsentVersion` with the request, and `newsletterConsentVersion` when `consentNewsletter` is true. The HubSpot webhook takes the
  same two ids as the keys `consent_processing_version` and `consent_newsletter_version`.
- **Refusals** are `409` with `{"error": <a sentence>, "code": ..., "fields": [...]}` and nothing is filed:
  `"code":"ConsentTextChanged"` (`"error":"the text has changed, please read it again"`) when a version is missing, unknown or not
  the one offered now, with `fields` naming every one that does not fit (`processingConsentVersion`, `newsletterConsentVersion`), and
  `"code":"ConsentNotOffered"` (`"error":"this consent is not offered"`, `fields: ["consentNewsletter"]`) when `consentNewsletter` is true but
  the newsletter is not offered. An invalid entry is answered first, with today's `400` and no `code`; then ConsentTextChanged, then
  ConsentNotOffered; never two codes. A form that names a version
  while the feature is off is refused like any unknown key (`400`). Only on the HubSpot webhook, a newsletter consent that is not offered
  is recorded as `consentNewsletter: false` (nobody can read a refusal there) and the intake logs "newsletter consent not offered here".
- **The newsletter** is offered only when `newsletter.current` is set **and** something receives it: `crm.enabled` and, for hubspot, a
  `newsletterSubscriptionTypeId`. The render refuses a current newsletter version that nothing receives. The service decides, not the form.
- **What is stored:** `spec.consent.processing` and `spec.consent.newsletter` (`version`, `sha256`, `at`, and `kind` on the processing one) on the submission and, copied by
  the controller, on the request. A record also carries `text`, the text itself (optional, at most 4096 characters), written by the service from the catalog together with the SHA-256, which is the hash of exactly those bytes; it is never taken from the form. Records with a text need 0.29.0 or later; go back from 0.30.0 only to 0.29.0. The submission is immutable, and the request's rule "only `spec.decision` may change" covers `consent`:
  a decider cannot add, change or remove it. What this does **not** stop: a cluster administrator who edits the CRD or deletes and
  recreates an object; the SHA-256 and the kept texts are what shows a later change of a text. The audit record "access request filed"
  does not carry the version; the newsletter consent has records of its own (below).
- **The newsletter consent in the audit trail** (needs the audit library from v0.35.0): the newsletter consent and its withdrawal are written to the
  audit. `consent.record` (verb `create`) is written once for a request that ticked the newsletter, right after the request is created, with the
  kind (`newsletter`), the text version and the time of the tick; the first tick is never written, and a tick with no recorded version or time writes
  none. It is written after the request exists, like "access request filed": a crash between the two loses the record, and a request that exists already
  writes none, so it is never written twice. `consent.withdraw` (verb `delete`) is written when the watcher acted on an unsubscribe (the contact was
  archived or erased), with the three keys of the consent that was withdrawn, from the watching object's `spec.consent`; an object without them writes
  none. It is written in the same step as the result of the removal, with the same request id: after a crash that repeats the step, a second record has
  the same action and the same request id, which is how a repeat is recognised. Neither record holds the address, the wording of the text or its fingerprint.
- **Requests that exist already** have no `spec.consent` (their two booleans are all there is); they stay decidable and are cleaned up as
  before. A request filed after the feature is turned on from a submission that was filed before it has none either.
- **Rollout.** Deploy the form that reads `consent` from the config route first, and turn the feature on second: an older form sends no
  version and is refused. To go back, turn it off first and let the submissions in flight end (at most `confirmation.ttl`); a controller
  that does not know the field (a release before this one) does not copy it into the requests it files, so a submission filed with a record
  and filed by that controller would lose it. Keep the CRDs of this release while you do. Records with a text need 0.29.0 or later; go back from 0.30.0 only to 0.29.0.
- **The CRM copy** sends the text the request recorded. A record that carries its `text` must hash to its SHA-256, and while the catalog still lists the version its text must match too (the stricter check); once the version is no longer in the catalog, the record's own text is the text that is sent. A record without a `text` depends on the catalog: a version that is gone or a text that no longer matches holds the copy,
  with a Warning and `CRMSynced=False` (the condition names the version only), and never sends another text under the recorded version. The texts are checked before the CRM is asked anything: a request whose copy is held does not even have its contact looked up, and the look-up and the copy follow as soon as the text can be resolved. `accessRequest.crm.hubspot.processingConsentText` and
  `newsletterConsentText` keep working: they are the text of a request that recorded none (filed before). Both set, each applies to its own
  requests, and the render no longer requires `processingConsentText` with the feature on (a request without a record and without the setting
  is held, and the condition says so). With `crm.hubspot.newsletterConsentVersionProperty` the outcome update writes the id of the newsletter
  text on the contact, which outlives the request: only with a newsletter consent, never cleared by a cleanup that keeps the contact (for any reason it is kept), and it goes with a contact that is archived or erased. The version of the processing consent and the address of the privacy notice are not sent to the CRM.
- **The texts are not ours to word.** The example in `values.yaml` is a placeholder.

### Refused names (`usernames`, empty by default)

`usernames.refusedPrefixes` and `usernames.refusedParts` are lists of names no new account may
have, for access requests and invitations alike: a prefix refuses a name that starts with it, a
part one that contains it. They are plain text of a-z, 0-9 and `-` (at most 32 entries each), no
patterns.

```yaml
usernames:
  refusedPrefixes:
    - "test-"
  refusedParts:
    - "-test-"
```

What is compared is not the name as typed but the label made of it, `usernames.Bounded(name, 56)`
of the plumbing library: the name itself, except that a name with `--` in it becomes its first
characters, `--` and a hash. `anna--test` therefore has a label that contains `-test-`. An entry made only of the letters a to f and
digits can also match the hash of a name with `--`.

A listed name is answered like any reserved one: rule `reserved` on the intake's check and submit
routes, `Unavailable` on a confirmation, `InvalidUsername` on an approved request (phase
`Conflict`) and on an invitation (`Failed`), with nothing written at the identity provider.

The lists apply to names nobody holds. Finish or withdraw open invitations with such names before
you set them. An account, its group memberships and its `UserLifecycle` are never touched by them,
and a request or invitation that has its account goes on as before, with one exception: asked for a
new email, it is not replaced by a new account that could not have the name. Nothing is disabled or
deleted then, and it says so (`NotReplaced`, cause `NameUnavailable`). A replacement that has
already disabled its account is finished.

Set the lists here before or together with authn's; a name that only authn refuses is noticed
after the account under it was closed, and the invitation then has to be created again.

`hack/count-refused-names.sh --prefix test- --part -test-` counts, read-only and without printing
a name, the requests, invitations and lifecycles of the current context that the lists name.

### One request per email address

An email address has **one** request for as long as that request exists, whatever its phase.
For the requester, a second submission from the same address (portal form or HubSpot) gets the
same "received" answer as the first and changes nothing: not the details, not the name chosen.
A rejected request stays, as the record of the decision.

### A username whose trial expired

The trial-reaper (a separate component) tears down expired trials and records the username in the
ConfigMap `trial-ledger` (key = username, value = RFC 3339 time of the expiry); a policy then refuses
that user's next sign-in. An approval of such a username would create a user who cannot sign in, so
the administrator chooses at approval time. With `accessRequest.priorTrial.enabled` (default `true`;
set it to `false` where there is no trial-reaper: nothing is read and no Role is rendered):

- **Status.** While a request is pending a decision, and again just before an approval is acted on, the
  controller reads the ledger (an uncached read, never the informer cache) and, when the username is a
  key, exposes `status.priorTrial.expiredAt` (RFC 3339, normalised to UTC; the raw value if it does not
  parse). The portal shows "previous trial expired on <date>". Absent when the username is not in the
  ledger. A missing ledger ConfigMap means "no prior trial", never an error.
- **The choice**, `spec.priorTrialChoice` (optional; `newTrial` or `standard`, enforced by the CRD), is part of the
  decision. A decider sets it with the approval or after it, never on a Pending request, and **once**: the CRD
  refuses a change or a removal afterwards. It is stamped and restricted exactly like `spec.decision`: the
  decided-by policies stamp `decided-by`/`decided-value` on the update that changes it, only a decider may change
  it, and a request is never filed with one. A step-up gate on decisions (the installer's gated-actions policy)
  must treat a change of `spec.priorTrialChoice` as a decision too: its `condition` has to include it (see
  `hack/e2e-gated-actions.sh`, which proves it):
  - `newTrial`: the username's key is removed from the ledger; the next sign-in starts a fresh trial.
  - `standard`: `tenant-plans[tenant-<username>] = "standard"` is set, then the ledger key is removed
    (it would otherwise still refuse the sign-in). An existing entry for that tenant is replaced (the
    Event names the previous value).
- **No choice, no user.** An approval of a username that is in the ledger, without a choice, creates
  nothing: the phase is `AwaitingPriorTrialChoice` and Ready is `False` with reason `PriorTrialChoiceRequired`,
  whose message names the expiry date (and a Warning Event); the request waits for the choice, nothing is written.
- **Order and safety.** The resolution runs before the Keycloak user and the email. Each write is a JSON
  patch that begins with a `test` operation (on the value read, or on the ConfigMap's `resourceVersion`
  when the key is new), so a concurrent edit makes the patch fail instead of being overwritten (Ready
  `PriorTrialResolveFailed`, retried with backoff; the next pass re-reads). Each touches exactly one key and
  is idempotent: a pass that stopped between the two is redone safely. Only when both are done is
  `status.priorTrial.resolution` (`newTrial` or `standard`) and `resolvedAt` recorded, and a Normal Event
  `PriorTrialResolved` emitted. After that the request is never resolved again.
- **Not in the ledger.** `spec.priorTrialChoice` is ignored and recorded as `status.priorTrial.ignoredChoice`
  (a Normal Event `PriorTrialChoiceIgnored`); the approval behaves exactly as without the feature.
- **`standard` without `tenant-plans`.** The ConfigMap is never created: Ready is `False` with reason
  `TenantPlansNotFound`, nothing is written (the ledger key stays), and the request proceeds on the pass after
  the ConfigMap exists. A read error (not "absent") is `PriorTrialUnreadable` and fails closed.
- **RBAC.** `accessRequest.priorTrial.namespace` (`krateo-system`), `ledgerName` (`trial-ledger`) and `plansName`
  (`tenant-plans`) are values. The chart renders one Role there, `<name>-prior-trial`, bound to the controller's
  ServiceAccount: `get` and `patch` on `configmaps` with `resourceNames: [<ledgerName>, <plansName>]`. No list,
  no watch, no other ConfigMap, no Secret, nothing cluster-scoped.

Example, an approval waiting for the choice (the ledger holds `alice`):

```yaml
spec:
  username: alice
  decision: Approved
status:
  phase: AwaitingPriorTrialChoice
  decidedBy: an-admin
  priorTrial:
    expiredAt: "2026-12-01T10:00:00Z"
  conditions:
    - type: Ready
      status: "False"
      reason: PriorTrialChoiceRequired
      message: 'the trial of "alice" expired on 2026-12-01T10:00:00Z; set spec.priorTrialChoice to newTrial or standard to create the user (nothing was created)'
```

After `kubectl -n krateo-access-requests patch accessrequest <name> --type merge -p '{"spec":{"priorTrialChoice":"newTrial"}}'`:

```yaml
spec:
  username: alice
  decision: Approved
  priorTrialChoice: newTrial
status:
  phase: EmailQueued
  keycloakUserId: 5b8e0d6c-0000-4000-8000-000000000000
  priorTrial:
    expiredAt: "2026-12-01T10:00:00Z"
    resolution: newTrial
    resolvedAt: "2026-12-12T09:30:00Z"
```

### Administering requests

Requests live in `accessRequest.namespace` (`krateo-access-requests`); each one is named
`ar-<the first 32 hex characters of sha256(the lowercased email)>`.

```sh
NS=krateo-access-requests
# the queue
kubectl -n $NS get accessrequests -o custom-columns=NAME:.metadata.name,EMAIL:.spec.email,USERNAME:.spec.username,DECISION:.spec.decision,PHASE:.status.phase
# the request of an email address
kubectl -n $NS get accessrequest "ar-$(printf %s 'someone@example.com' | tr '[:upper:]' '[:lower:]' | shasum -a 256 | cut -c1-32)"
# decide (the only field you change; the decided-by policy stamps you as the decider)
kubectl -n $NS patch accessrequest <name> --type merge -p '{"spec":{"decision":"Approved"}}'   # or Rejected
# when status.priorTrial.expiredAt is set, also choose (see "A username whose trial expired")
kubectl -n $NS patch accessrequest <name> --type merge -p '{"spec":{"decision":"Approved","priorTrialChoice":"newTrial"}}'   # or standard
# resend the set-password email of an EmailQueued request (the account is replaced by a new one)
v=$(date +%s); kubectl -n $NS annotate accessrequest <name> access.krateo.io/resend="$v" access.krateo.io/resend-confirmed="$v" --overwrite
```

**Allowing a re-apply.** Because a rejected request stays, its address can't file another one.
To let it re-apply, an administrator **deletes the rejected request**:
`kubectl -n $NS delete accessrequest <name>`. With the CRM copy on, that deletion first cleans the CRM copy up by the request's decision
(a rejected request follows `contactRemoval.afterRejection`: archived, erased or kept with our properties cleared), and the request stays,
with `CRMSynced` False and reason `CRMCleanupPending`, until that is done. Do this only once its record is no longer needed:
after the deletion, the rejection survives only where your apiserver audit log keeps the
update that made it (and in HubSpot's `krateo_demo_access`, when the copy is on). A rejection
writes nothing to Keycloak, so the controller has no audit record of it. The next submission from that address files a new `Pending` request.
Deleting a request never touches Keycloak. If the address was approved before (a Keycloak user
exists), the new request's approval will be a `Conflict` on that user, which is deliberate:
the existing account is deprovisioned or reused through the identity lifecycle, not by
re-approving.

**Rejecting with a reason.** A decider may add an optional plain-text `spec.rejectReason`
(at most 500 characters) in the same update that sets `decision: Rejected`; the controller copies it
to `status.rejectReason`. The decided-by policy refuses it on a create, on any other decision, from
a non-decider, and as a change without a decision change.
The reason is shown to deciders in the portal, never sent to the requester: a rejected request gets no email.

**Conflict.** An approved request whose username is taken is a `Conflict`. It is re-checked with
bounded exponential backoff and jitter (`accessRequest.conflictRetry.backoffBase` `30s`,
`backoffMax` `10m`, `maxAttempts` `8`; shown in `status.conflict`). When the attempts are spent, Ready
is `ConflictRetriesExhausted` and a Warning Event is recorded; the regular poll still re-checks, so a
freed name provisions the request.

### Retention of decided requests (data protection)

A request holds the requester's personal data: name, email, company, country, phone, the use case and
(on a rejection) the reason an administrator typed. `accessRequest.retention.afterDecision` deletes a request
**that long after its decision** (approved or rejected), with the personal data in it.

```yaml
accessRequest:
  retention:
    afterDecision: 720h   # a Go duration, at least 1m. "" (the default) is OFF.
```

**Deletion is permanent.** The AccessRequest and everything in it are gone, and the same address can then file a new
request. It is **off by default**: an install that does not set it never loses a request, upgrades included. Nothing
else changes when a request is deleted: the Keycloak user, the join GroupMembership (it has no ownerReference, the
user stays in the group) and the username are left alone, and nothing is written to Keycloak. A request that is still
`Pending` is never deleted, however old. An approved request whose user is still being provisioned is kept until
provisioning has settled.

**Nothing is deleted without its record.** A request is deleted only once its decision (who decided, the outcome) is
**accepted by the audit trail** ([what that means](#what-accepted-by-the-audit-trail-means)):

1. the controller emits the record `accessrequest.decision` (actor: the decider, from the server-side stamp, so a
   decision stamped by Kyverno is covered; body `access request approved` or `access request rejected`; the object is
   the request: its uid and its name, which is derived from the email address; the
   affected user is the username the requester chose. The record is pseudonymous: it holds no person's name, email
   address, company, phone or reason), and waits until the OTLP exporter reports that the
   endpoint **accepted** it (an HTTP 2xx). Only then does it write `status.audit.decisionRecordedAt` (and
   `status.audit.recordedDecidedAt`, the `status.decidedAt` it stands for: a later decision needs its own record);
2. once `now - status.decidedAt` reaches the window, it emits a second record, `accessrequest.retention_delete`
   (`access request data deleted after retention`; the request is named by its uid only, not by its name, which is derived from the email address; the affected user is the username the requester chose, as in the decision record and in the records of the CRM cleanup; the record is pseudonymous and holds no person's name, email address, company, phone or reason), waits for its acceptance too,
   and only then deletes the request. The record comes first: a delete that then fails is retried and records again.

If either cannot be confirmed (the audit plane is off because `OTEL_ENABLED` is unset, or the endpoint is down or
refuses), the request is **kept, past the window if need be**, with the condition `RetentionBlocked=True` (reason
`AuditRecordNotConfirmed`, or `ProvisioningInProgress`), a Warning event `RetentionBlocked`, and the counter
`krateo_accessrequest_retention_blocked_total{reason}`; it is retried every pass and deleted as soon as it can be
recorded. **Retention without the audit plane is refused at render time**: the chart fails when
`accessRequest.retention.afterDecision` is set without `extraEnv` `OTEL_ENABLED=true` and an OTLP endpoint
(`OTEL_EXPORTER_OTLP_ENDPOINT` or `OTEL_EXPORTER_OTLP_LOGS_ENDPOINT`); a sink that is down at run time is the keep-and-warn case above. A request decided before retention was turned on has no `status.audit`: its decision is recorded on the
first pass, and it is deleted only after that, never silently. `krateo_accessrequest_retention_deleted_total` counts
deletions. Metrics carry nothing about a person: their labels are closed sets (a reason, a kind and a result, an audit action and a reason), never a
name or a username. Logs carry the request's name (derived from the email address) and, for GroupMemberships and UserLifecycles, the username they work on;
they are written not to carry a person's name, email address, company, phone or reason.

What "confirmed" means: the OTLP endpoint answered 2xx for the record. That is the strongest answer available to a
component today: the audit library offers no read path (a query or lookup of the audit store; its conformance queries
are run by operators against ClickHouse with a read-only client), and the emitter itself is fire and forget. A 2xx
proves the (node-local) collector accepted the batch; it does not prove the record is in the audit store. Confirming by
reading the record back needs a read path from the audit store to this controller. The
acknowledgement is held in memory: after a restart a record is emitted again, so a decision record may appear twice. While the
receiver is away a record that waits in the export queue is not emitted a second time, however often the step is tried.

**A request nobody decides (`accessRequest.retention.undecidedAfter`, off by default).** A Pending request older than this period
(a Go duration, at least 1m; `""` is off) expires and takes the path of a rejected one: the CRM copy is cleaned up by the `afterRejection` setting
(for a person subscribed to the newsletter that includes erasing the contact and making it again with only a name and the address),
the deletion is recorded (intent confirmed before, result after) and the request is deleted. `status.undecidedExpiresAt` shows the date while the
request is Pending; it is never earlier than 24 hours after `status.undecidedShownAt`, the time the date was first shown, and a shorter setting
starts the 24 hours again. An administrator's decision wins until the expiry is **locked**: the controller first writes `status.expiry`
(`startedAt`, `requestId`) with the resource version checked, and from then on the API server refuses a change of `spec.decision`; only then is the
`accessrequest.expire` record sent, and the request is kept (`RetentionBlocked`) until the audit trail has accepted it, tried again under the same
`requestId`. No mail is sent to the person. A locked expiry goes on to its end even if `undecidedAfter` is switched off meanwhile, as long as
`afterDecision` or `undecidedAfter` is set. **If both are switched off, no sweep runs: a request that was locked but not finished stays, and is
deleted by hand** (`kubectl delete accessrequest NAME`; it is a window of minutes). The date in the status is removed when the period is switched
off or the request is decided. The CRM copy of a request that nobody decided has no outcome that must be written, so no rule about the CRM margin
applies to this period.

**The CRM copy goes with the request.** With `accessRequest.crm.enabled`, retention is **required**: the chart
refuses `crm.enabled` without `retention.afterDecision`, naming both keys, so the copy can never be on without its deletion
(there is no opt-out key). At the window, **before** the request is deleted (the request holds the only link to the contact),
the controller asks the provider to clean up the copy. HubSpot's cleanup:

- the contact is found **at cleanup time** (`GET /crm/v3/objects/contacts/{email}?idProperty=email`, never from a stored id: a
  portal request stores none, the form creates the contact. A request that carries `spec.hubspotContactId`, an agentiko.eu
  one, is found by that id);
- what is done to a contact depends on the request's **settled decision**: `accessRequest.crm.hubspot.contactRemoval.afterRejection`
  and `.afterApproval`, each `keep`, `archive` (the default of both) or `erase`. A request whose decision cannot be read clearly
  keeps the contact (the code has one place that maps a decision to a setting, so a request that expires undecided can follow
  `afterRejection` with one more case);
- **a look after the copy**: HubSpot can accept a submission and make no contact (measured), and the answer says nothing of it. Five minutes
  after `status.crm.copiedAt` the controller reads the contact by the person's address (the same read as above, no audit record), then
  again after a gap of half the time since the copy (at most one hour), until 24 hours after the copy. A contact found is stored in
  `status.crm.contactSeenAt` and the looks stop. One not found sets the condition `CRMSynced` to False, reason `ContactNotSeen`, with
  the time of the copy and the minutes since; nothing is sent again, no failure is counted, and the condition is not set to "synced" and
  back between two looks. No look is made after an outcome was written (it proves the contact), once the retention cleanup has begun,
  for a request being deleted, or with the copy off. `status.crm.contactCheckedAt` is the time of the last look;
- a contact **this request's own copy created** is one for which all of these hold: the request came from the portal and its copy
  was sent; **HubSpot held no contact for the address just before the copy was sent** (the controller asks first, with
  `GET /crm/v3/objects/contacts/{email}?idProperty=email`, and stores the answer in `status.crm.contactBeforeCopy`, `absent` or
  `present`, BEFORE it submits the form; if that question fails the form is not sent yet and the step is retried on the usual
  delay, the request itself is not blocked; this question is a read, so it has no audit record of its own; a copy that is repeated after an interruption keeps the first stored answer and never
  overwrites it); and the contact's `createdate` is **not before** `status.crm.copiedAt`, a time the controller took before it sent
  the form (that date rule alone compares HubSpot's clock with ours and is too weak for a permanent deletion, which is why the answer
  stored before the copy is required too). A contact that is also **not subscribed** to `newsletterSubscriptionTypeId` is **archived**
  with `archive` (`DELETE /crm/v3/objects/contacts/{id}`, HubSpot's normal archive: the recycle bin, restorable for 90 days, never
  the GDPR purge), **erased permanently** with `erase`, or kept with `keep`. `erase` needs `contactBeforeCopy: absent`; `archive`
  needs it not to be `present` (a copy sent by an earlier version has no stored answer, and the date rule alone applies as it did,
  so installations that already have requests behave as before). The permanent delete is `POST /crm/v3/objects/contacts/gdpr-delete` with the contact's object id
  (`{"objectId": "..."}`), always by id and never by email, because HubSpot's documentation says an address without a matching
  contact is put on a block list. The client refuses a value that is not a numeric id before any request is sent. The two
  settings differ as follows: **archive** can be restored in HubSpot for 90 days; **erase cannot be undone**, HubSpot may take
  up to 30 days to complete it, and a person who was erased can come back through the form as a new contact without history.
  Which contacts are removed is decided by the rules of the bullets before and after this one, so the safety rules hold under
  every setting: a contact that existed before (or whose earlier existence cannot be excluded), whose creation cannot be shown, or that is
  subscribed is never archived and never erased. A contact that sat in the recycle bin before the copy cannot be found by its address, so the
  question before the copy says `absent` for it: what HubSpot does then (a new contact, or the old one restored) is measured by
  `hack/hubspot-live` in a row of its own; if the old one comes back, its `createdate` is old and the date rule keeps it. A contact archived earlier (the setting was changed later) is not touched again: the cleanup of a request
  already done is not repeated, and a restored contact stays as it is. The private app needs the permission to delete contacts
  permanently (`crm.objects.contacts.write`; whether the user behind the key also needs an account permission is not
  documented). According to HubSpot's knowledge base (["Understand restorable and permanent contact deletions"](https://knowledge.hubspot.com/privacy-and-consent/understand-restorable-and-permanent-contact-deletions)
  and ["Perform a permanent delete in HubSpot"](https://knowledge.hubspot.com/privacy-and-consent/how-do-i-perform-a-gdpr-delete-in-hubspot)):
  a restorable delete moves a contact to the recycle bin for up to 90 days; a permanent delete cannot be restored and may take up
  to 30 days to complete; a permanently deleted address is blocked from being added through the HubSpot UI or an import and can come
  back only through a form submission, an email to a team inbox or an API request, as a new contact without the old history; and
  a contact still in the recycle bin is made permanent by restoring it first in the UI. Whether the API's permanent delete accepts
  the id of a contact in the recycle bin is not documented and is measured by `hack/hubspot-live`: if HubSpot refuses it, the
  request is held with the warning and retried, never recorded as erased;
- **any other contact is never archived or erased**: one that existed before the submission (an existing lead or customer whose address
  the form merged into), one of a request whose settings say `keep`, one subscribed to the newsletter, one whose creation cannot be shown (no submitted form, an
  unreadable `createdate`). Its `krateo_demo_*` properties (`krateo_demo_access`, `_decided_at`, `_username`, `_use_case`),
  and `formUsernameProperty` when one is configured, are **cleared** in one write and the contact is kept. A clock skew that
  puts HubSpot's `createdate` before the controller's submission time therefore errs on the side of keeping the contact;
- **the subscription question** (`GET /communication-preferences/2026-09/statuses/{email}?channel=EMAIL`, right
  `communication_preferences.read`) is asked only when `newsletterSubscriptionTypeId` is not 0, and a contact is removed **only
  after a clear answer**: the answer lists exactly that type with `NOT_SPECIFIED` or `UNSUBSCRIBED`. `SUBSCRIBED` keeps the
  contact. Everything else is **unclear** and never means "not subscribed": a 404, a 403 or any other status, an unreadable
  answer, an answer that is not `COMPLETE`, an empty list, the type missing from the list, a status the controller does not
  know. Then the contact stays untouched, the request stays with `RetentionBlocked` / `CRMCleanupPending` and a Warning event
  that says no clear answer came, and the cleanup is retried on the growing delay. The legal basis HubSpot names with the status
  is not used for the decision. The older `communication-preferences/v3/status` endpoint is not used (HubSpot lists it as
  legacy and replaced by the dated one; no fallback). With `newsletterSubscriptionTypeId: 0` no question is asked, so no subscription is checked and
  a contact our request created is archived (`archive`) or kept (`keep`); `erase` needs the number: the render and the controller refuse
  `contactRemoval` `erase` while it is 0. Only this ONE subscription type is ever checked: a subscription to any other type is not seen;
- every entry of the subscription type counts (an entry may exist per business unit): one `SUBSCRIBED` means subscribed whatever
  the others say, otherwise one entry that is not clearly "no" is unclear, and an answer that reports errors (`numErrors` or a
  non-empty `errors`) is unclear. **Open point, to be measured and not loosened before:** HubSpot's documentation does not say what
  comes back for an address that has no status at all (entries with `NOT_SPECIFIED`, an empty list, or a 404). An empty list or a
  404 is unclear here, so if that is the normal answer for a person who left the newsletter unticked, the cleanup would never remove
  that person's contact. The first thing `hack/hubspot-live` shows after the known subscriber is exactly this: the HTTP code and the
  list for a contact without any newsletter answer;
- **an erase answered with 404 is not proof**: `erased` is recorded only after HubSpot's 204, or after a 404 when a new look by id
  finds the contact neither live nor in the recycle bin. If it is still there (HubSpot may not erase one in the recycle bin), the
  request stays with `RetentionBlocked` and a condition that says a person has to restore the contact in HubSpot, after which the next
  attempt erases it;
- no contact found: done, with nothing to remove, and the request is **not** blocked.

The texts of the cleanup's records, by how it was started. Retention's are the published ones, letter for letter; a deletion by hand (or a
Reopen) has its own, which never say "retention". If retention started a cleanup and the deletion finishes it, the texts of the start count.

| result | started by retention | started by the request's deletion |
|---|---|---|
| intent | `crm contact cleanup after retention started` | `crm contact cleanup at the request's deletion started` |
| archived | `crm contact archived after retention` | `crm contact archived at the request's deletion` |
| erased | `crm contact erased permanently after retention` | `crm contact erased permanently at the request's deletion` |
| cleared | `crm contact properties cleared after retention` | `crm contact properties cleared at the request's deletion` |
| not found | `crm contact not found at retention: nothing to remove` | `crm contact not found at the request's deletion: nothing to remove` |
| not live, may be restorable | `crm contact not live at retention: it may still be restorable in the CRM's recycle bin, nothing was done` | `crm contact not live at the request's deletion: it may still be restorable in the CRM's recycle bin, nothing was done` |
| failed attempt | `crm contact cleanup after retention failed` | `crm contact cleanup at the request's deletion failed` |
| found gone when resumed | `crm contact not found when an interrupted cleanup was resumed: an earlier attempt may have removed it` | the same |
| erased and made again | `crm contact erased permanently after retention and made again with only a name and the address, the person stays subscribed to the newsletter` | `crm contact erased permanently at the request's deletion and made again with only a name and the address, the person stays subscribed to the newsletter` |

A request whose `status.crm.recreatePhase` is set is in the middle of the sequence that erases its contact and makes it again (see "A refused person who ticked the newsletter stays a subscriber"): neither the sweep nor a deletion by hand deletes it, and none of the writes of the reconciler (the copy, the outcome update, the look, the newsletter step) is sent, while the field is set. The sequence goes on from the phase it stored; the contact is never evaluated again as a copy to clean up.

The sweep and a deletion can meet on one request. The sweep starts no cleanup on a request that is being deleted, and after its own cleanup it does
not delete a request that a decider has deleted meanwhile (it writes none of the deletion's records); the result of a cleanup is stored once, and
the first one stored stands.

The result is `status.crm.retentionResult` (`archived`, `erased`, `cleared`, `notfound`, or `removedearlier` when an interrupted cleanup finds the contact already gone) with `retentionDoneAt`, recorded **before**
the deletion in its own audit record, `accessrequest.crm_cleanup` (body `crm contact archived after retention`, `crm contact erased permanently after retention`,
`crm contact properties cleared after retention` or `crm contact not found at retention: nothing to remove`;
the request by uid only, no email; every CRM record carries the provider in `krateo.audit.crm.provider` (audit v0.23.0; `hubspot`, the same token as `accessRequest.crm.provider`); it is confirmed like the other two, `status.crm.retentionRecordedAt`). If the
CRM cannot be reached or refuses (a 5xx, a missing or rejected token, the subscription check failing), the request is **kept**
with `RetentionBlocked` reason `CRMCleanupPending`, a Warning event, and the cleanup is retried on a doubling backoff
(`status.crm.retentionFailures`, `retentionNextAttemptAt`): the request is never deleted first. Once the copy is cleaned up,
the controller writes nothing more to the CRM for that request.

**A request deleted by hand** (a decider's Delete or Reopen of a rejected request) never reaches the retention sweep, so its contact and the
properties the controller wrote would stay in the CRM for good. The deletion therefore runs the SAME cleanup as retention (one function,
`cleanCRM`), before the finalizer comes off: by the request's decision, with the same proof (`status.crm.contactBeforeCopy` and the date
rule), the same stored contact id and the same audit records (`accessrequest.crm_cleanup`, intent and result) with their own fixed texts, chosen in one place by how the cleanup
was started (`status.crm.cleanupStartedBy`, `retention` or `deletion`, set once, kept across failed attempts, cleared when the result is
recorded; table below). A request that was never copied, a CRM that is off, and a cleanup already done and recorded are released at once. When the CRM
does not answer, refuses (an action a person has to take is named in the condition), or the audit sink does not accept the record, the
request stays: `RetentionBlocked` is not used, because retention is not what holds it; the condition `CRMSynced` is False with reason
`CRMCleanupPending` and a message that starts "the request is being deleted and waits for its CRM copy to be cleaned up first", a Warning
event is written, and the cleanup is retried on the same growing delay (`status.crm.retentionFailures`, `retentionNextAttemptAt`). An
administrator who finds a deletion stuck looks at that condition, fixes what it names (HubSpot reachable, the token valid, the audit
plane on, a contact restored from the recycle bin) and the next attempt finishes it. As a last resort, removing the finalizer by hand
(`kubectl patch accessrequest <name> --type merge -p '{"metadata":{"finalizers":null}}'`) frees the request, and the contact then stays in the CRM,
with the properties the controller wrote on it, until someone removes it there BY HAND, in the CRM. Before removing the finalizer, note the contact's
id: `kubectl -n <ns> get accessrequest <name> -o jsonpath='{.status.crm.retentionContactId}'` (stored as soon as a cleanup attempt found the
contact; if it is empty, search the CRM for the request's address, which the request's `spec.email` holds), and, for a permanent removal, remove it
in the CRM by that id, never by address. Once the finalizer is gone the request, and with it the only link to the contact, is gone too. A decision that is Pending when the request is deleted (only a
cluster administrator can do that) is not read as approved or rejected, so the contact is kept and only our properties are cleared.
To know whether a copy whose answer was lost may have created the contact, the controller stores the time of the first attempt to send the
copy (`status.crm.copyAttemptedAt`) BEFORE it sends the form, and never replaces it: a cleanup uses it, when it is set, as the time the date
rule compares the contact's `createdate` with, instead of `copiedAt`.

The private-app token needs **`crm.objects.contacts.read`, `crm.objects.contacts.write`** (`read` to look for the contact before the
copy is sent and again at the cleanup; `write` to clear, archive and erase) and the
**communication preferences read** scope (`communication_preferences.read`, the newsletter subscription check; according to HubSpot's migration guide the older v3 status endpoint needed the legacy `communication_preferences.read_write` scope, the dated one needs only this granular read scope). An
interrupted cleanup (the audit intent was accepted, the result not yet stored) looks for the contact again before it does anything. The
contact's HubSpot id is stored (`status.crm.retentionContactId`) as soon as it is found and before anything is changed, so a second
attempt looks it up by that number and not by the address again (HubSpot's recycle bin cannot be searched by address, but a contact can
be read by id with `archived=true`). A contact that is gone under its stored id is reported as `removedearlier` and the erase call is
not repeated; a contact found in the recycle bin by its id is erased under the same rules (or left there when it must be kept). With
`erase`, a contact that cannot be found by its address and has no stored id is reported as `notfoundrecoverable` (audit body: it may
still be restorable in the recycle bin) and nothing is done: someone may have archived it by hand, and it can be restored for 90 days. What HubSpot answers to a
second erase of the same id is not documented; a status other than 204 or 404 keeps the request and retries on backoff. The
answers are measured by `hack/hubspot-live`. A
CRM copy already made before this feature is cleaned up the same way, at its request's window.

The token Secret can be declared with the External Secrets Operator instead of created by hand:
`accessRequest.crm.hubspot.externalSecret` (off by default; off is today's behaviour, an existing Secret named by
`tokenSecretRef`). When `enabled`, the chart renders an `external-secrets.io/v1` ExternalSecret in the release namespace whose
target is `tokenSecretRef.name`, with the value written under `tokenSecretRef.key`, read from `remoteKey` in the store
`storeRef` (`kind` `ClusterSecretStore` by default, or `SecretStore`; `refreshInterval` `1h` by default). The render fails
when it is enabled without `storeRef.name` or `remoteKey`, or without `crm.enabled` with provider `hubspot`:

```yaml
accessRequest:
  crm:
    hubspot:
      externalSecret:
        enabled: true
        storeRef:
          kind: ClusterSecretStore
          name: example-store
        remoteKey: example-remote-key
        refreshInterval: 1h
```

**Not covered.** The join GroupMembership keeps its annotations `access.krateo.io/access-request` and
`access.krateo.io/access-request-uid` and its name `<request>-join`. They carry the request's name (a hash of the email
address) and its UID: pseudonymous identifiers that stay with the membership for as long as it exists (the user account it belongs to still exists). Kubernetes Events on a request are recorded on it, so they carry its name, and their text names the username, not the requester's name or email address.

The controller's Role gains `delete` on `accessrequests` and `patch` on `accessrequests/status` **only when
`afterDecision` is set**. The window is measured from `status.decidedAt`, the time the controller first acted on the
decision; the sweep runs at most every 30s.

**Deleting a request** releases the finalizer without any external call, never deletes the Keycloak
user, sends nothing, and frees the address to file again. See
[docs/accessrequest-lifecycle.md](docs/accessrequest-lifecycle.md) for the full account of the
reason, the Conflict retry and deletion.

See [examples/accessrequest.yaml](examples/accessrequest.yaml).

### A refused person who ticked the newsletter stays a subscriber

With the CRM copy on and a removal other than `keep` for the request's decision (after a rejection, or after an approval), a person
whose contact is subscribed to the newsletter, refused or accepted, is not removed by the cleanup: the person asked for the newsletter, and the contact is how it reaches them. The cleanup
**keeps the contact** (result `keptsubscriber`), empties our own `krateo_demo_*` properties and the standard fields the request wrote
(company, country, phone) **only where the field still holds what the request sent** (a value somebody changed since stays), and leaves
name and address. The same holds for a request that meets a contact that existed before but is already watched. With `keep` for the
decision nothing of this applies: an accepted person stays as they are, only our own `krateo_demo_*` properties are emptied (company,
country and phone stay), and nobody is watched.

**With `erase`, the contact is erased and made again.** When the setting after a rejection is `erase`, a subscribed contact that the copy made (or that is
already watched) is not kept with its fields emptied: it is erased permanently, made again with first name, last name and address only, and the address
is subscribed again. Nothing else the request wrote stays (company, country, phone, use case, the history of the submission), and **what somebody added to
such a contact by hand goes with it**. Every step is stored before the CRM is asked and after it, in `status.crm.recreatePhase` (`Intended`, `Erased`, `Created`,
`Taken`, `Subscribed`) with the old and the new contact id, so a restart goes on from where it was; the request is kept until the sequence ends, and
its result is `recreated`. The old contact's `CRMSubscriber` is muted while the sequence runs (the watcher neither looks at it nor removes it); the
object of the new contact is written before the address is subscribed, and the old one ends after it. The sequence is not started, and the
contact is cleaned up the ordinary way (kept for the newsletter, its fields emptied), when no verified newsletter text is found for the subscription (looked for in
this order: the request's own tick, the tick recorded on the old contact's object, the configured text; a Warning event says it), when the contact is more than
ours (an access value of approved or active, a lifecycle stage that is not a subscriber or a lead, a deal; the value `rejected` is the request's own marker and
does not count), when the person has unsubscribed, or when another request with the same address (case ignored) is not refused. It is not started either when no
subscription type is configured. A sequence given up before the erase is followed, in the same pass, by that ordinary clean-up. It stops where it is, and is retried, when the form is
refused (**the form used must accept a first name, last name and address alone**; a refusal is said at once as an event and in the condition),
when the CRM does not answer (a warning after one hour, never given up: the person is missing from the CRM until it does), or when the erased contact
still answers by its address (it does for a few seconds). The address is subscribed again only when the CRM reads no entry for it, never
when the person has unsubscribed. A contact at the address that this sequence did not make (somebody else's) is neither written to nor watched, and the result is `erased`; a contact
counts as made by the form when its creation time is not more than 30 seconds before the time stored just before the form was sent (a Warning event says why a
contact does not count). The time is taken back when the form is clearly refused, so that a contact added by hand later is never taken for the form's.
Whether HubSpot counts the new contact as a marketing contact is read (`hs_marketable_status`) and said, as an event and on the new
object (`status.recreate.marketing`), when it is not `true`: only marketing contacts get marketing mail, and the form's own setting decides it.
A request approved while the sequence runs is not erased when that is seen in time, and otherwise goes on to the end; an approved person's
contact is then not watched. A decision that changes while the sequence is open (approved, or refused again by another decider) dates the
decision anew and so restarts the retention window; the sequence is nevertheless continued by every pass, whatever the window says, and a
stuck one is reported (condition `RetentionBlocked` and a Warning event) inside the window too. The request itself stays until the new window
has ended, and then only the request is deleted. A decision that is not settled while a sequence is open (pending, not attributed, not yet
answered by the reconciler) is not acted on, and the stuck request is reported the same way. When a cleanup that had begun and failed (the CRM away,
or a sequence given up before the erase) meets a changed decision inside the new window, the retention sweep hands the copy back to the
reconciler from what is stored (the marks of the begun cleanup and its stored contact id are cleared), which then writes the outcome of the new
decision; a cleanup whose intent is stored, and may have acted, is not handed back before the window ends. When the decision changes after the erase, the new contact carries the name, the address and
the newsletter tick, and no outcome of the approval (the copy no longer writes to it). One case cannot be repaired by the controller: the request's finalizer removed by hand between the erase and the new
contact, which leaves the person missing; the muted object raises the warning.

The kept contact is then **watched**: one `CRMSubscriber` object per contact in the controller's own namespace (its name comes from a hash
of the contact id; it holds the contact id, the removal setting and times, and no name, no address). The object is written BEFORE the cleanup
is recorded as done, so a crash never loses the contact. A watcher reads each contact once every `accessRequest.crm.subscribers.lookEvery`
(default 24h, at least 1h; no more than 30 reads a minute, a program constant, so that a long list never exhausts the CRM's rate limit),
and removes the contact **by its id, only after the person has unsubscribed** (the removal setting decides: archive or erase; the intent
is written to the audit trail first, the result after). An unclear answer never removes anything. The watching ends for good, with nothing
removed, when the contact became more than ours: an approved or active request on it, a lifecycle stage beyond lead (an unknown stage counts
as more), or deals (READ only: the deal count is read from the contact's properties; it has not been measured in a test account).
A request being handled only postpones. A contact that is gone ends it; one in the recycle bin under `erase` is looked at until the
unsubscribe and then erased.

The Role gains `get`, `list`, `create` and `delete` on `crmsubscribers` and `get` and `patch` on its status, in the controller's own
namespace only, and only with the retention and the CRM copy on. The kind carries `helm.sh/resource-policy: keep`: upgrade the CRDs chart first.

**Upgrading and going back (0.30.0).** Upgrade the CRDs chart first, then the release. Go back from 0.30.0 only to 0.29.0, and keep the CRDs of 0.30.0 while you do: 0.29.0 does not read the `CRMSubscriber` objects, so nothing watches the kept contacts until 0.30.0 runs again, and the objects and the result `keptsubscriber` stay as they are. A request in the middle of the sequence that erases and makes a contact again is kept by 0.29.0 and its contact is left alone until 0.30.0 runs again; below 0.29.0 a person can be lost. Records with a consent text need 0.29.0 or later.


## Invitations (an administrator invites a person)

An `AccountInvitation` (`accountinvitations.identity.krateo.io`, namespaced, in `accessRequest.namespace`) names a
person and the groups they join. The person sets their own password from a mail; no password passes through the object.
Example: [examples/account-invitation/invite.yaml](examples/account-invitation/invite.yaml); one object per state, for tests of a page: [examples/account-invitation/states](examples/account-invitation/states).

Off by default. It needs `accessRequest.enabled` (the render fails without it: the namespace, the deciders and the
Keycloak settings come from there), the CRD from `identity-lifecycle-crds`, Kyverno >= 1.19 and keycloak-config-kog >= 0.32.0
(0.29.0 was the first with `spec.expectedUserId`; with an older one nobody joins a group and no mail goes out). While it is off, an upgrade
changes nothing except that the CRD is installed.

```yaml
accountInvitation:
  enabled: true                           # needs accessRequest.enabled and Kyverno >= 1.19
  allowedGroups: [/team-a, /platform]     # and every group below them; empty: no group at all
  protectedGroups: [/team-a/leads, ops]   # never, in addition to the administrators' groups
  retention:
    after: 2160h                  # invitations are deleted this long after their creation; "" is off (the default)
```

### The object

- `metadata.name` is `spec.username`. The API server therefore keeps two invitations from asking for one username, also
  when they are created at the same moment. After a withdrawal the name is free again.
- The whole `spec` is immutable. A wrong invitation is deleted and created again.
- `email` is in lower case. A second open invitation for the same address is refused (`EmailAlreadyUsed`, naming the open
  one, never the address); open means before the first sign-in, a failed one included. Two created at the same moment can
  both pass; the identity provider then refuses the second address, and that invitation fails.
- `groups` are full paths, at most 20.

### What happens

1. The username is checked: the platform's rules, the identity provider, then authn. Every group must exist.
2. The account is created, carrying the invitation's UID in the user attribute `krateo-access-request-uid`, the one access
   requests use. An account that exists already is never taken over.
3. With `accessRequest.authn.usernameReserve.enabled`, the username is reserved at authn.
4. The person joins each group through a `GroupMembership` that carries the account's id (`spec.expectedUserId`). Should the
   username go to another account first, that account joins nothing, no mail goes out, and the invitation says `UserIDMismatch`.
5. The identity provider mails a link to confirm the address and set a password, and, where `accessRequest.email.actions` says so,
   to set up an authenticator app in the same visit.
6. The first sign-in ends the invitation. `status.mailSentAt` can be missing then, if the mail went out but its answer was lost.

`status.phase` is `Creating`, `MailSent`, `SignedIn`, `Failed` or `Withdrawn`; the Ready condition says why.

- **`Failed` needs an administrator.** `status.keycloakUserId` is set only when an account was created. It is then disabled, or, if somebody deleted it meanwhile, gone: the message says which.
  Without an account the invitation can be deleted and created again at once. The exception: when the identity provider never
  answered whether it created the account, the deletion takes two minutes, in which the controller looks for it once more.
- **Whatever does not answer is tried again** at `status.nextAttemptAt`, first after 30 seconds, doubling to 15 minutes. The
  phase stays `Creating`. Nothing is sent before that time, not even after a restart.
- **`access.krateo.io/resend`** replaces the account and mails the new one, once per value, at least a minute after the last
  mail, and not after the first sign-in ([One account, one email](#one-account-one-email)).

### One account, one email

An account gets one mail, for an invitation and for an approved access request alike. When another one is due, the account is **replaced**: disabled, signed out,
taken out of its groups, deleted and made again, and the new mail belongs to the new account. The new account has
a new id, and nothing that was set up on the old one (password, authenticator app) is carried over. `status.replacement` shows a
replacement under way, and `status.mailAttempt` a mail that is not known to have been accepted. While `status.replacement`
is set, the Ready reason is `ReplacingAccount`, until the new account's mail is accepted (`MailOutcomeUnknown` and final
failures say their own).
A replacement usually takes two to four minutes.

**Asking for the mail again** takes two annotations with the same new value: `access.krateo.io/resend` asks, and
`access.krateo.io/resend-confirmed` confirms that the account may be replaced.

```sh
v=$(date +%s)
kubectl -n <namespace> annotate accountinvitation <username> --overwrite \
  access.krateo.io/resend="$v" access.krateo.io/resend-confirmed="$v"
```

(The same on an `accessrequest`.) If the confirmation is missing or different where the account would have to be replaced,
nothing is changed and no mail goes out: the value is used up, and Ready says `NotReplaced` (`NotConfirmed`). Set both to a
new value. The replacement after a server error on a mail needs no confirmation.

For a user interface:

| field | value |
|---|---|
| `status.resendEffect` | `Replace` while asking for the mail again would replace the account, `None` while it would not; missing only before the controller has looked at the object |
| `status.notReplacedCause` | with Ready `NotReplaced`: `Linked`, `Renamed`, `NotMarked`, `Disabled`, `Gone`, `HasLifecycle`, `NotConfirmed`, `GroupNotFound` or `NameUnavailable` |
| `status.accountDisabled` | `true` while an account that a replacement disabled, and did not delete, has not been seen enabled since |

| what became of the mail | what happens |
|---|---|
| accepted | nothing until the two resend annotations are set |
| not delivered to the identity provider, or refused by it (4xx) | the same account is mailed again, with backoff |
| the identity provider answered with a server error (5xx) | the account is replaced, with backoff (30 seconds, doubling to 15 minutes), at most 5 times per object (`status.automaticReplacements`); then the two resend annotations are awaited |
| not known: no answer, or the controller stopped around it | nothing by itself, Ready `MailOutcomeUnknown`; set the two resend annotations |

The account is left as it is, and Ready says `NotReplaced` with what to do, when it is disabled, gone, renamed, linked to an
outside identity provider, or does not carry the object's UID (the realm's user profile has to declare
`krateo-access-request-uid`), when a `UserLifecycle` names the username, and, for an invitation, when one of its
groups no longer exists. An account is never enabled by the controller.

Nothing is deleted unless a new account could have the name: authn is asked before anything is changed (where names are not
reserved) and again right before the delete. When a RoleBinding or ClusterRoleBinding names the user, the name is provisioned,
or authn gives any other reason, Ready says `NotReplaced` (`NameUnavailable`) with it. Remove what holds the name, enable the
account if the replacement had disabled it (`status.accountDisabled`), and ask again. The same is said of a name that authn says another
identity holds, before anything is changed or later; an authn that does not say by whom a name is claimed leaves it not known.
Where names are reserved, such an account has no reservation until the new one is made.
When such an account is enabled, the group memberships the replacement deleted are asked for again, so that a sign-in finds
them; not when a `UserLifecycle` names the user or the account was renamed or does not carry the object's mark, and Ready's
message says so.

Before the delete, authn is asked whether the person has signed in: before anything is changed, after the account is disabled,
and once more right before it is deleted, at least 15 seconds after it was disabled. Somebody who has signed in keeps the account:
nothing is deleted, Ready is `SignedInDuringReplacement`, and the account stays disabled until it is enabled at the identity
provider; the controller then says Ready again. If the account is deleted instead, the message says so. An invitation is finished
at that sign-in: deleting it no longer touches the account. "Signed in" means at Krateo.

Nothing is disabled or deleted unless authn's answer shows that the person has not signed in: the name is available, or authn
holds it for this account and says that it has not signed in, or, where names are not reserved, the name is provisioned or bound
and nobody claims it. After any other
answer, or none, the condition's message says that the account is not replaced yet, and the controller looks again.

**Going back to 0.30.0.** First let replacements finish (no object with `status.replacement`). Then go back with the release
first and the CRDs chart after it. With the newer CRDs left in place, objects the older controller does not write keep
`status.resendEffect`; the older CRDs remove the field. Never put the older CRDs
under the newer controller: its records would be dropped.

If the username or the address is taken by somebody else between the delete and the new account, the object fails or conflicts
like a first one, and says that it has no account any more.

### Withdrawing, and correcting a mistake

An invitation cannot be changed. To correct one, delete it and create it again; the same username and address can be used.

Deleting an invitation before the first sign-in disables the account, ends its sessions, ends the memberships of this
invitation, releases the username and then **deletes the account**. The controller asks authn right before it disables
anything and once more before it deletes: somebody who has signed in keeps the account. Without an answer it waits.

- **"Signed in" means at Krateo.** If other applications use the same realm, the person may have set the password from the
  mail and used one of those. The controller does not see that.
- Only an account that carries this invitation's UID is deleted. In a realm that does not keep the user attribute
  `krateo-access-request-uid`, it is disabled and stays.
- An account that was renamed at the identity provider is never deleted, only disabled, and only if nobody signed in under
  either name.
- **Don't rename an account before its first sign-in:** the controller looks for the sign-in under the invitation's username only,
  so the invitation would stay `MailSent`. Withdraw it and invite again under the right name.
- If the person signs in while the invitation is being withdrawn, the account stays, disabled.
- If the controller never learned whether the account was created, it looks once more two minutes after the deletion before it
  lets go.

Deleting an invitation after the first sign-in changes nothing. Its GroupMemberships stay as well.

<a id="a-username-stays"></a>**A username stays with the person who has signed in with it,** also after their account is deleted: authn keeps it, because a
username names one person in the audit records, so it is not given to another account. An invitation under that username fails with
`UsernameTaken`: invite the person under another username. **Do not delete their `<username>-clientconfig` Secret to free the
name.** A policy may have generated their namespace from it, and deleting the Secret then deletes the namespace too
([authn, "Moving a name to a new identity"](https://github.com/krateo-platformops/authn/blob/main/docs/behavior.md#moving-a-name-to-a-new-identity)). If the name is
free all the same, a GroupMembership left over from the earlier account is not taken over: the invitation waits and names it
until a cluster administrator deletes it. The chart gives the `accessRequest.deciders` no rights on GroupMemberships.

If `accessRequest.authn.usernameReserve.enabled` is switched off while invitations are open, withdrawing one no longer
releases the username that was reserved for it. Withdraw them first, or release those names at authn by hand.

**Withdraw the open invitations before you switch `accountInvitation.enabled` off.** Without the controller they stay as they are:
the accounts stay enabled, the mailed links stay valid, nobody can withdraw them, and deleting one, or its namespace, waits.
This lists the invitations the controller still has to finish:

```sh
kubectl get accountinvitations.identity.krateo.io -A -o json | jq -r '.items[]
  | select(.metadata.finalizers // [] | index("identity.krateo.io/account-invitation"))
  | [.metadata.namespace, .metadata.name, .status.phase // "-"] | @tsv'
```

Delete them and switch the feature off when the list is empty. If that was forgotten, switch it on again: the controller finishes
every deletion that waits. Never remove the finalizer by hand: the account would stay, enabled, with nobody responsible for it.
Invitations in phase `SignedIn` are not affected.

### Deleting invitations after a period

An invitation holds a person's address, first and last name. `accountInvitation.retention.after` says how long after its creation
(`metadata.creationTimestamp`) it is deleted, whether it was used or not. It is off by default, and nothing is deleted then.

| the invitation | what goes |
|---|---|
| the person signed in (`status.signedInAt`) | the invitation only: the account, its groups and the username stay |
| its account shows any sign of use, or is not the invitation's to end | the invitation only, as above |
| its account was never used, or there is none; a failed invitation included | the invitation, and with it what a withdrawal ends: the account, its group memberships, the reserved username |

Any of these is a sign of use, or that the account is not the invitation's to end: a password or another credential, a sign-in that authn knows of, a link to an
outside identity provider, another username, no mark of this invitation on the account, a UserLifecycle that names the username, or an account
that was enabled again after the invitation had failed. An account that stays keeps its username: at the identity provider, and at authn where
`accessRequest.authn.usernameReserve.enabled` reserved it, whether or not the person has signed in. From then on it is looked after like any other account.

The period is in hours, minutes and seconds, at least `24h`, and not shorter than the mailed link is valid (`accessRequest.email.lifespan`). It needs
the audit plane (`extraEnv` `OTEL_ENABLED` and an OTLP endpoint); the render fails otherwise. Only with a period set may the controller delete
invitations.

**A link that is still valid.** When the period ends and the mailed link can still be used, the invitation is deleted once the person has set a password or
signed in, or the link has expired, not before. `status.retention.linkValidUntil` says when that is: the time the last mail was accepted, or asked for when its outcome is not
known, plus `accessRequest.email.lifespan`. Another mail (`access.krateo.io/resend`) makes a new account with a new link, and so a later `linkValidUntil`; it never
moves `status.retention.dueAt`. An invitation kept in this way, however often a mail is asked for, shows a `dueAt` in the past and `RetentionBlocked=True`
with the reason `LinkStillValid`, and its age counts in `krateo.identity.deletion.held.oldest_age_seconds`.

`status.retention.dueAt` shows the date, and nothing is deleted earlier than 24 hours after `status.retention.shownAt`: a period that is switched on over old
invitations, or made shorter, leaves a day to look. **Deletion is permanent.** Its record, `accountinvitation.retention_delete` (phase intent), is [accepted](#what-accepted-by-the-audit-trail-means) by
the audit trail before the invitation is deleted; the result follows under the same request id. The record names the invitation by its uid, never by its name,
which is the username, and says whether only the invitation goes or its account too (`status.retention.deletes`: `Invitation` or `InvitationAndAccount`).
Where only the invitation goes, nothing is asked or changed at the identity provider or at authn. An invitation that changes in between is not deleted, and is looked at anew.

An invitation past its period is kept, with the condition `RetentionBlocked=True`, a Warning
event and a count, for one of these reasons:

| reason | what it means |
|---|---|
| `AccountLeftDisabled` | the person signed in during a replacement of the account, and it is still disabled. The invitation stays, with the person's name and address, until somebody decides: enable the account at the identity provider, and the invitation is deleted alone, or withdraw the invitation, and the account stays disabled |
| `DeclaredElsewhere` | the invitation carries the mark of a deployment tool (`app.kubernetes.io/managed-by`, unless it names `krateo`, which only says that it was created through the platform, or a label or annotation of Helm, Argo CD or Flux), or another object controls it: it would be created again |
| `LinkStillValid` | the last mailed link is still valid, until `status.retention.linkValidUntil` |
| `ProvisioningInProgress` | the account is being replaced, or another mail was asked for and is not answered yet |
| `SignInNotKnown`, `AccountUnreadable` | authn, or the identity provider, gave no answer |
| `AuditRecordNotConfirmed` | the audit trail did not accept the record |

It is looked at again every five minutes, and deleted once nothing holds it back. To delete one that is kept, an administrator withdraws it
([above](#withdrawing-and-correcting-a-mistake)). The signs of use are looked for again while an account is being ended: right before it is disabled, and,
once it is, right before it is deleted. An account that comes into use in between stays, disabled and with its username, and an event says so; no `user.delete` record follows then.

**The same invitation created again.** After one whose account stays, the username is taken: the new invitation is `Failed` (`UsernameTaken`), and no account is made and
no mail sent. After one whose account was deleted the name is free: a new account is made and a new mail goes out. Keep invitations out of what a deployment tool applies. An
object that is applied without any of the marks above cannot be told from one a person created.

Metrics: `krateo_accountinvitation_retention_deleted_total`, `krateo_accountinvitation_retention_blocked_total{reason}`, and
`krateo.identity.deletion.held` with the kind `account_invitation`. None names a person. Of a person whose invitation is gone,
the `GroupMembership` objects stay and still name it in an annotation.

### Who may do what

| who | may |
|---|---|
| `accessRequest.deciders` | create, read and delete invitations; set `access.krateo.io/resend` and `resend-confirmed`; read the ConfigMap `identity-lifecycle-invitation-groups` |
| the controller | finalizers, labels, annotations; never the stamp, and it never creates an invitation. With a period set (`accountInvitation.retention`) it deletes those past it |
| a ServiceAccount | delete, if RBAC allows it (the namespace controller and the garbage collector must be able to) |

The controller's rights on invitations are a `ClusterRole`, not a `Role` in their namespace: deleting the namespace would take
the `Role` away first, and the controller could not take its finalizer off any more.

A Kyverno policy enforces this whatever RBAC grants, for cluster administrators too. It stamps
`access.krateo.io/invited-by` with the user who creates the invitation, overwriting what the object says; the stamp
never changes. **Only the controller changes finalizers:** removing its finalizer would skip the withdrawal and leave the
account enabled.

To ask for the mail again (the account is replaced by a new one):
`v=$(date +%s); kubectl -n $NS annotate accountinvitation <name> access.krateo.io/resend="$v" access.krateo.io/resend-confirmed="$v" --overwrite`.

### Which groups

A group must be in `allowedGroups` or below one of them, compared segment by segment: `/team-a` covers `/team-a/x`, not
`/team-ab`. A protected group is refused even then:

- `accessRequest.deciders.groups` are always protected. Those are names from a token, so `admins` protects **every** path
  with a segment `admins`, wherever the group is in the realm.
- An entry of `protectedGroups` with a slash (`/team-a/leads`) protects that group and everything below it, because a
  Keycloak subgroup inherits the roles of its parents. An entry without one works like `admins` above.
- Protected groups are compared without regard to case. Keycloak may write a slash inside a group's name as `~/`; for
  protection it counts as a slash, so `/x~/admins` is refused as well.
- A group on both lists fails the render, naming it.

**The lists hold until the first sign-in.** Taking a group off `allowedGroups`, or protecting it, ends every open invitation with
that group at the next start of the controller: the account is disabled, the invitation is `Failed` with `GroupNotAllowed`, and no
further mail goes out. A mistake in the list does the same. Correct it, delete those invitations and invite again. People who
have signed in are not affected.

The chart knows only the administrators' groups. If another group carries administrative roles in Keycloak or in the
cluster, add it to `protectedGroups` or keep it out of `allowedGroups`.

The group names of `userLifecycle.accessMark.administrators.groups` may be full paths such as `/platform/admins`.

The ConfigMap `identity-lifecycle-invitation-groups` (key `allowedGroups`, a JSON list) is for a form that offers the
groups. It doesn't show protected groups *below* an allowed one; the policy decides.

### A second factor

The step-up gate on creating and deleting invitations is not in this chart but in the installation's list of protected
actions (`componentValues.gatedActions.actions` of the installer). `hack/e2e-gated-actions.sh` has the entry and tests it
(`installer-invite.yaml`). It must exempt service accounts, or a namespace with an invitation in it can never be deleted.

## Never-enabled agent registrations (report only)

Personal agents can register themselves in a Keycloak realm (dynamic client registration, the realm
chart's `agentRegistration`). Each one starts disabled until an administrator enables it. An
`AgentRegistrationCleanup` lists the ones nobody enabled. **It deletes nothing.** Off by default
(`agentRegistrationCleanup.enabled`).

```yaml
apiVersion: identity.krateo.io/v1alpha1
kind: AgentRegistrationCleanup
metadata:
  name: identity-lifecycle
  namespace: krateo-system
spec:
  mode: Report
  after: 168h      # list a client this long after it registered
  interval: 1h     # how often the realm is checked
  identityProvider:
    baseURL: https://cmp.example.com/keycloak
    realm: krateo
    clientID: identity-lifecycle
    clientSecretRef:
      namespace: krateo-system
      name: identity-lifecycle-idp
      key: clientSecret
```

`status.candidateCount` counts them, `status.candidates` lists the oldest 100, and each check logs them.

A client is listed when all of these hold:

- its `CLIENT_REGISTER` event is older than `spec.after` and was recorded without a user (an anonymous
  registration);
- the realm records no `CLIENT_DELETE` event for it (an agent deleting its own client);
- the realm records no admin event on it or beneath it. A registered client starts disabled and cannot
  enable itself, so a client no administrator touched is still disabled. One an administrator enabled,
  even if they disabled it again later, is never listed.

**It reads events only.** The Keycloak client needs realm-management `view-events` and nothing else.
`view-clients` would expose every client secret of the realm (measured on Keycloak 26.6.3).

When the realm cannot answer (user or admin events off, either event type not recorded, or user events
kept no longer than `spec.after`), Ready is False with reason `EventsNotRecorded` and nothing is listed.
Clearing the realm's admin events by hand removes the evidence that an administrator enabled a client;
the list is then too long. Enable the feature with care for that, and read it before acting on it.

## Agent client requests (approve a self-registered client)

A personal agent (OpenClaw) registers itself in the realm (dynamic client registration, the realm chart's
`agentRegistration`) and its client starts **disabled**. The controller files one `AgentClientRequest` per
such client; a decider approves or rejects it; an approval enables the client **through a
`KeycloakClientEnablement` CR** of keycloak-config-kog, so identity-lifecycle never holds `view-clients` or
`manage-clients` (both expose every confidential client's secret). Its Keycloak client keeps realm-management
`view-events` only. Off by default (`agentClientRequests.enabled`).

Needs: `accessRequest.enabled` (the requests live in `accessRequest.namespace`, are decided by
`accessRequest.deciders`, and the realm is read with `accessRequest.keycloak`'s client, which the realm chart
gives `view-events` with `agentRegistration.enabled`), Kyverno >= 1.19 (the same policies as for an
AccessRequest), the `AgentClientRequest` CRD from `identity-lifecycle-crds`, and
**keycloak-config-kog >= 0.17.0** (the `KeycloakClientEnablement` kind) with a
`KeycloakClientEnablementConfiguration`.

```yaml
agentClientRequests:
  enabled: true
  interval: 5m
  cleanupAfter: 168h      # same default as agentRegistrationCleanup.after
  kog:
    configurationRef:
      name: keycloak-admin
      namespace: krateo-system
```

The render fails when it is enabled without `accessRequest.enabled` or without the configurationRef.

### Install keycloak-config-kog first

keycloak-config-kog >= 0.17.0 must be installed **before** `agentClientRequests.enabled` is set. The render
looks up the CRD `keycloakclientenablements.keycloak.ogen.krateo.io` in the cluster and **fails** (a
`helm upgrade` is refused, the running release and pod stay untouched) unless it serves version `v1`. Where
there is no cluster to look in (`helm template`, CI), assert it with
`agentClientRequests.kog.crdVerified: true` (boolean, default `false`; the same mechanism as
`accessRequest.authn.usernameCheckCRDVerified`).

If the kind is nevertheless not served when the controller runs (the CRD removed later, or the render
overridden with `crdVerified`), the controller **still starts**: the AccessRequest controller and every other
controller run and the pod is Ready. The AgentClientRequest controller and its filer (which creates the KOG
CRs) are held back; every 30s the controller logs at ERROR level `AgentClientRequest controller waiting: the
KeycloakClientEnablement kind (keycloak.ogen.krateo.io/v1) is not served; install keycloak-config-kog >=
0.17.0`. When the kind becomes served they start in-process, with no restart, and the controller logs once
`AgentClientRequest controller starting`. Only the leader waits and starts them.

### What happens

1. Every `interval` the controller reads the realm's events (`CLIENT_REGISTER`, `CLIENT_DELETE`, admin events)
   and, for each anonymous registration that no administrator touched, files an `AgentClientRequest` named
   `acr-<clientId>` (so filing is idempotent) and a `KeycloakClientEnablement` CR of the same name with
   `enabled: false`. The client is disabled already, so nothing changes in the realm; the KOG adopts the
   client and mirrors its name, redirect URIs and scopes into the CR's status.
2. The request is **Observing** until the controller has copied those details from a KOG CR whose status has
   an `id`; then it is **Pending**. A decision is refused while it is Observing (below).
3. A decider patches `spec.decision`. The decided-by policy stamps the decider (`decided-by`,
   `decided-value`, the same annotations as an AccessRequest). **Approved**: the controller patches the KOG
   CR to `enabled: true`; the phase is **Enabled** once the KOG CR is Ready and the realm's admin events show
   the write (the KOG CR's Ready condition carries no `observedGeneration`, so Ready alone could predate the
   patch). **Rejected**: the client stays disabled, phase **Rejected**. A decision on a Pending request is
   final, with one exception (step 4), and never goes back to Pending.
4. **Revoke.** A decider can take back an approval: `spec.decision` goes from `Approved` to `Revoked`, only
   while the phase is **Enabled** (the only transition into Revoked; Revoked is final). The decided-by stamp
   applies as for any decision. The controller patches the KOG CR to `enabled: false` and, confirmed like the
   enabling (the KOG CR is Ready and the realm records an admin event after the revoke), sets phase
   **Revoked** (Ready=True, reason `Revoked`). A Revoked request whose KOG CR is found enabled again is
   disabled again. `status.decidedBy`/`decidedAt` keep the approval; `status.revokedBy`/`revokedAt` record the
   revoke (`revokedBy` is copied only from the decided-by stamp of the revoking update). A Revoked request is
   never a cleanup candidate.
5. A `CLIENT_DELETE` for the client: phase **ClientGone**, nothing more is done; it wins over every phase.

Deleting a request deletes its KOG CR (owner reference) and never changes the client: the kind has no delete
verb.

### Why a request exists for every never-touched registration (cleanup candidates)

The requests are filed from exactly the predicate `AgentRegistrationCleanup` lists (anonymous
`CLIENT_REGISTER`, no `CLIENT_DELETE`, no admin event on the client or beneath it; the code is shared, see
`idp.Snapshot` and `idp.NeverEnabled`), without its age threshold. So the never-enabled set is the requests
that are still **Pending or Rejected** and older than a threshold. `status.cleanupCandidate` says so:
`true` when the phase is Pending or Rejected, no administrator touched the client, and `spec.registeredAt` is
older than `agentClientRequests.cleanupAfter`. The page reads it from the requests; it needs no read on
`agentregistrationcleanups` (that CR lives in the release namespace, is unchanged, and deciders get no RBAC
on it). Report only: nothing is deleted.

### What the decider page reads

From the `AgentClientRequest` list in `accessRequest.namespace` (`kubectl get agentclientrequests -o json`):

| field | meaning |
|---|---|
| `spec.clientId` | the identifier. `openclaw mcp login` prints it as `client_id=` in the authorize URL. Search it by prefix (8 characters are enough): list and filter, it is a plain field. |
| `spec.registeredAt` | when it registered, to the second. Newest first is the fallback sort. |
| `spec.decision` | Pending, Approved, Rejected, Revoked |
| `status.phase` | Observing, Pending, Enabled, Rejected, Revoked, ClientGone |
| `status.clientName`, `redirectUris`, `defaultClientScopes`, `optionalClientScopes` | copied from the KOG CR's status |
| `status.decidedBy`, `decidedAt` | who decided and when (the approval, once the request is revoked) |
| `status.revokedBy`, `revokedAt` | who revoked the approval and when |
| `status.cleanupCandidate` | Pending or Rejected past `cleanupAfter` |

**`status.clientName` is attacker-controlled free text**: an anonymous registration chooses it, and every
OpenClaw client says "OpenClaw MCP". The CRD caps it at 200 characters and the controller truncates it. Render it
as plain text (never as HTML or markdown) and never trust it as identity: **`spec.clientId` is the identifier**.
The redirect URIs are loopback only (`http://127.0.0.1[:port]/oauth/callback` or `/oauth/mcp/callback`), which the
realm's agent-dcr client profile enforces with a regex.

### The decision

The page PATCHes the request as the signed-in decider (merge patch):

```
PATCH /apis/identity.krateo.io/v1alpha1/namespaces/<accessRequest.namespace>/agentclientrequests/<name>
Content-Type: application/merge-patch+json

{"metadata":{"name":"<name>","namespace":"<namespace>"},"spec":{"decision":"Approved"}}
```

(`"Rejected"` to reject; `"Revoked"` to revoke an Enabled request, same body, same RBAC.) Refused with HTTP 400
and the policy's message when the caller is not a decider or a ServiceAccount, while a Pending request is not
ready to decide (`the request is not ready to decide yet: its client details are still being read`), or when a
revoke is made while the phase is not Enabled (`only an Enabled request can be revoked`). A transition the CRD
forbids (Pending or Rejected to Revoked, anything from Revoked, back to Pending) is refused with HTTP 422. A
user without RBAC gets 403.

| decision from | to | allowed when |
|---|---|---|
| Pending | Approved, Rejected | phase Pending |
| Approved | Revoked | phase Enabled |
| Rejected, Revoked | nothing | never |

### Rights (the KOG's power is the risk)

| who | agentclientrequests | keycloakclientenablements |
|---|---|---|
| controller (Role in `accessRequest.namespace`) | get list watch create update patch delete (+ status) | create get list watch patch |
| deciders (`accessRequest.deciders`, the same Role as for AccessRequests) | get list watch patch update | **nothing** |

`create` and `patch` on `keycloakclientenablements` can flip `enabled` on **any** client of the realm. So the
controller creates such a CR only for a clientId the realm's events list as a never-touched anonymous
registration, labels it and sets the request as its owner, and patches only a CR that carries that label and owner
reference (a CR of the same name it did not create is ignored). Deciders cannot touch the CR at all: their one
write is the decision of a request, which Kyverno attributes.

## OpenAPI documents

The three web interfaces that browser pages call are described by OpenAPI 3.1 documents, served by the services themselves; the version in a document is the program's.

### Access-request intake

`GET /request-access/api/v1/openapi.json`, without a sign-in. The file is [internal/intake/openapi.json](internal/intake/openapi.json).

### Groups service

`GET <groups.prefix>/openapi.json` (by default `/identity/v1/groups/openapi.json`), with the same sign-in and rights as the list of groups. The paths in it carry the configured prefix. The file is [internal/groups/openapi.json](internal/groups/openapi.json).

### People service

`GET <people.prefix>/openapi.json` (by default `/identity/v1/people/openapi.json`), with the same sign-in and right as the list of people. The paths in it carry the configured prefix, and the request for the deletion of an account is in it only with `people.accountDeletion.enabled`. The file is [internal/people/openapi.json](internal/people/openapi.json).

A route, a field or a code changes together with its document: `go test` fails otherwise.

## Keycloak 26.8.2 and later: the client needs `kc-admin-api`

From 26.8.2 on Keycloak's Admin REST API accepts a token only if it was issued for that API. Every client identity-lifecycle
uses at Keycloak therefore needs the built-in client scope **`kc-admin-api`** as a **default** client scope:
`accessRequest.keycloak`, `agentRegistrationCleanup.keycloak`, `spec.identityProvider` of a `UserLifecycle` or a
`GroupMembership`.

- **Do it right after updating Keycloak.** The update creates the scope in every realm, but assigns it only to Keycloak's own
  clients. Older versions don't have it.
- **An optional scope is not enough.** Keycloak's notes allow it, but identity-lifecycle asks for its token without naming a
  scope, so an optional one is not in it.
- **How it shows:** the token is issued, and then every admin call answers **401**. A missing role answers 403. The error in
  the log and in the conditions names the scope.
- `krateo-keycloak-realm` from 0.19.0 on sets it (`identityLifecycle.extraDefaultClientScopes`).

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
- `Logout`  → `POST /admin/realms/{realm}/users/{id}/logout` (removes all of the user's identity-provider
  sessions and propagates the OIDC back-channel logout to the clients that registered for it; the platform's session
  token and Kubernetes client certificate, issued by authn, are not among them: see
  [What deactivating does and does not do](#what-deactivating-does-and-does-not-do))

When no `identityProvider` is configured, session revocation is assumed to be
handled out-of-band and the controller only performs the reconcile-window
de-provisioning.

### TLS for internal connections (an option)

`identityProvider.caBundle` (`configMap`, `key`, default empty) names a ConfigMap key that holds a private CA, for EVERY https call to Keycloak, whoever makes
it: the controllers (UserLifecycle, GroupMembership, AccessRequest and the others that read or write the realm, whatever object names the address), the
groups service and the events reader (`identity-lifecycle events`, with its own realms: each realm whose `url` is `https://` and has no `insecure` uses it,
a realm that is still `http://` or sets `insecure` goes on as before). The CA is trusted IN ADDITION to the system roots, so a Keycloak that later gets a publicly signed certificate needs no change;
verification is never skipped; proxy settings (`HTTPS_PROXY`, `NO_PROXY`) are honoured and no redirect is followed. The ConfigMap is mounted as a
directory and the file is read again at every call, so a renewed CA arrives without a restart. Empty (the default): the system roots only, and the
rendered chart is the same as without the key.

What the bundle applies to: an address that is `https://` and does not set `insecure`. A UserLifecycle, GroupMembership or AgentRegistrationCleanup whose
own address is still `http://`, or that sets `insecure: true`, goes on working exactly as without the option: nothing is refused and nothing changes
for it. What the chart refuses is only what its own values put side by side: the bundle together with a `accessRequest.keycloak.url` or
`groups.keycloak.url` that is not `https://`, and the bundle together with `accessRequest.keycloak.insecure` (change them in the same upgrade). A bundle
file that is missing, empty or without a certificate stops the call to an https address before anything is sent. The CA of authn's internal listener
(`accessRequest.authn.caBundle`) and of the mail server (`accessRequest.smtp.caBundle`) are separate settings.

The order on a running installation, in three steps: (1) set the bundle; (2) move the addresses to `https://` one by one (an object that is still on
`http://` is not affected meanwhile); (3) only then switch the http listener off in Keycloak.

## Audit trail

### What accepted by the audit trail means

Some things are deleted only once their record is accepted or confirmed, which is the same. Accepted means that the OTLP endpoint has answered.
Whether the record is stored by then depends on the collector: with a queue in memory it can still be lost if the collector stops. Use a
persistent queue if that matters.

### The records

Every write the controllers make is one OTLP audit record, on
[`krateo-platformops/audit`](https://github.com/krateo-platformops/audit)
v0.5.0, schema v1, writer class `controller`. A failed write gets a record too:
a failed de-provisioning step is what an auditor looks for. Records go out when
`OTEL_ENABLED` is set; the collector routes them to `krateo_audit`.

| `krateo.action` | write | verb | target | body (closed set) |
|---|---|---|---|---|
| `deactivate.user` | IdP `PUT /users/{id}` (`enabled=false`) | `put` | `server.address` (IdP host); `cause_ref` the UserLifecycle | `account disabled`, `account disable failed` |
| `reactivate.user` | IdP `PUT /users/{id}` (`enabled=true`) | `put` | `server.address` (IdP host); `cause_ref` the UserLifecycle | `account enabled`, `account enable failed` |
| `session.logout` | IdP `POST /users/{id}/logout` | `post` | same | `sessions revoked`, `session revocation failed` |
| `revoke.client_grant` | IdP `DELETE /users/{id}/consents/{clientId}` | `delete` | same | `client access revoked`, `client access revocation failed` |
| `revoke.binding` | delete a RoleBinding / ClusterRoleBinding of the user | `delete` | the binding | `grant revoked`, `grant revocation failed` |
| `revoke.identity` | delete a downstream identity CR of the user | `delete` | the identity CR | `identity deleted`, `identity deletion failed` |
| `access.mark.set` | set the access mark on a namespace of a Deactivated person (only with `userLifecycle.accessMark.enabled`) | `patch` | the namespace (`object_ref`); `cause_ref` the UserLifecycle | `access mark set`, `access mark setting failed` |
| `access.mark.remove` | take the mark off when the person is Active again | `patch` | same | `access mark removed`, `access mark removal failed` |
| `membership.join` | create the `KeycloakUserGroupMembership` the KOG joins the user with | `create` | the object (`object_ref`); `cause_ref` the GroupMembership | `membership requested`, `membership request failed` |
| `membership.leave` | delete that object, which makes the KOG leave the group | `delete` | same | `membership withdrawn`, `membership withdrawal failed` |
| `membership.request` | an invitation or an access request creates the GroupMembership it asks for | `create` | the GroupMembership (`object_ref`, uid and resourceVersion as the API server answered); `cause_ref` the invitation or request, at its generation | `membership object created`, `membership object creation failed` |
| `membership.withdraw` | an invitation's withdrawal deletes the GroupMemberships it made | `delete` | same | `membership object deleted`, `membership object deletion failed` |
| `accessrequest.decision` | an AccessRequest was approved or rejected (only with `accessRequest.retention.afterDecision`) | `update` | the request (`object_ref`, uid); actor the decider | `access request approved`, `access request rejected` |
| `crm.request_copy` | a new request is copied into the CRM (only with `accessRequest.crm.enabled`) | `post` | `server.address` the CRM's forms host; `cause_ref` the request | `crm request copied`, `crm request copy failed` |
| `crm.outcome_update` | the request's outcome (approved, rejected, active) is recorded on the CRM's copy | `patch` | `server.address` the CRM's API; `cause_ref` the request | `crm outcome updated`, `crm outcome update failed` |
| `accessrequest.crm_cleanup` | the CRM copy of a request is cleaned up at its retention, recorded before the delete (only with `accessRequest.crm.enabled`) | `delete` (archived), `patch` (cleared), `get` (not found) | the request (`object_ref`, uid, no name); `server.address` the CRM's API | `crm contact archived after retention`, `crm contact properties cleared after retention`, `crm contact not found at retention: nothing to remove` (and `krateo.audit.crm.provider`); a cleanup started by a request's deletion has its own texts, see the table in the CRM section |
| `accountinvitation.retention_delete` | an invitation is deleted after its period (only with `accountInvitation.retention`), recorded before the delete | `delete` | the invitation (`object_ref`, uid, no name) | `account invitation deleted after its period: only the invitation, the account stays`, `account invitation deleted after its period: with the account made for it, which nobody used` |
| `accessrequest.retention_delete` | the request's data is deleted after its retention, recorded before the delete | `delete` | the request (`object_ref`, uid) | `access request data deleted after retention` |

- `ClientGrants` / `RevokeClientGrant` → `GET` / `DELETE /admin/realms/{realm}/users/{id}/consents[/{clientId}]`
  (the clients that hold the user's consent or an offline session: agents, IDEs). The logout already makes every older
  token stale for good, offline ones included, but it keeps the **consent**: enabled again, the person's agent signs in
  with no consent screen; and a token issued in the same second as the logout still works. The revocation removes both
  (measured on Keycloak 26.6.3). A deactivated user's grants are revoked on every pass until none is left, and the user
  is not `Deprovisioned` before that (`status.remainingClientGrants`). A person activated again consents to each agent
  again. Needs the `manage-users` and `view-users` the hook already uses
- **Scope.** Records go out under the instrumentation scope
  `github.com/krateo-platformops/identity-lifecycle/audit` (`auditing.Scope`): this
  component's population in the live `krateo_audit` queries.
- **Actor.** `user.name` is the controller's own ServiceAccount,
  `system:serviceaccount:<ns>:<name>`, actor class `controller`. The chart
  hands both parts to the process through the downward API (`POD_NAMESPACE`,
  `POD_SERVICE_ACCOUNT`). Without them, records are marked
  `krateo.audit.incomplete=actor`, never attributed to a guess.
- **Cause.** Every row carries `cause_ref`: the UserLifecycle or GroupMembership
  reconciled, at the generation reconciled. An IdP write writes no Kubernetes
  object, so it has no `object_ref` and no preview: just the endpoint in
  `server.address` and the CR in `cause_ref`. A delete names the object deleted
  in `object_ref`.
- **Affected user.** The user being de-provisioned, or the member, goes in
  `krateo.audit.affected_user.name`, never in `user.name` or the body. The records of ending and restoring access and of an account's
  deletion also carry the account's id (`krateo.audit.affected_user.uid`, once it is known) and the realm it belongs to
  (`krateo.audit.identity_provider.realm`); of the objects deleted with an account, an invitation and a UserLifecycle carry the id alone.
- **Membership group.** A `membership.join` / `membership.leave` record names the group in
  `krateo.audit.membership.group`, as its full path (`/tenants/team-a`): `spec.group` when it is a path, else
  `status.groupPath` or the path on the KOG object (the path a bare name resolved to; a leave reads the one recorded on the object, since the group may
  be gone). When none is a path, `spec.group` is handed over as it is: the library leaves the key out and the record names the gap (`krateo.audit.incomplete`
  `membership_group`), so a check answers "incomplete" and not "missing". A path is never built from a name.
- **Origin of a membership** (`krateo.audit.membership.origin`: `invitation`, `access_request` or `direct`, with `origin_ref.api_group`, `.resource`, `.uid`; the invitation's name
  and namespace only for an invitation, never an access request's name, which can be a person's address). `membership.request` and `membership.withdraw` always have it:
  the controller has the invitation or the request in hand. A `membership.join` / `membership.leave` takes it from the annotations of the GroupMembership; a claim counts only after the object it names is read (not through the cache) and found to fit (same uid, same username, a group
  the object asks for). A claim that does not hold or cannot be checked, an adopted membership and one that claims both are NOT known: the key is left out and
  the record names the gap (`membership_origin`), never the claimed origin and never `direct`. A GroupMembership with none of the annotations is `direct`.
- **Why a change did not complete.** A failed `membership.request`, `membership.withdraw`, `membership.join` or `membership.leave` carries `error.type`, from the library's closed list and
  never from the error's text: an API answer 4xx is `delegated_refused`, 429 `rate_limited`, 5xx `delegated_failed`, a connection that never came about `transport`, no answer in time `no_answer`, anything else `other`.
  A `membership.leave` does not know who caused it to end and says so (`acted_by_name` in `krateo.audit.incomplete`).
- **What the export queue could not send.** The controller sends its records through the library's export queue (the identity provider events reader through its own). A receiver that is away or slow
  does not lose records: they wait, up to `16 MiB` (the controller) or `32 MiB` (the reader) of the library's estimate, and are sent in order when it is back. What cannot be kept or is refused is counted
  (`krateo.audit.queue.not_sent`, by reason) and the controller writes one `audit.gap` record (count, first and last time, reason). The reader writes none: it reads the provider's events again until every record was accepted.
  At shutdown the queue gets 20 s (controller) and 10 s (reader), less than the pod's grace period (30 s, the kubelet's default, and 60 s).
- **From an invitation or a request to its membership.** The records of the two rows above that name an invitation or a request as `cause_ref` have the
  GroupMembership in `object_ref` (`membership.request`, `membership.withdraw`); the GroupMembership controller's own `membership.join` record has that GroupMembership as `cause_ref`. The trail is joined by
  uid in two steps: invitation or request, GroupMembership, the object the KOG joins with. A create that finds the object there, or a delete of what is gone,
  sends no record and is counted in `krateo.audit.writes.excluded` (`already_applied`).
- **Outcome.** An IdP write takes the provider's answer at the protocol level:
  only a 2xx is `success`. A write that fails before reaching the wire (no
  token, user gone) is a `failure` with the verb the site performs and neither
  `http.request.method` nor a status code: the method is on a record only when
  the request was sent. A GroupMembership deleted while the KOG reports it
  not a member because its user or group is not found (or the account under the
  name is another one) removes nothing: it is not
  recorded, emits no `left` Event, and counts `already_applied`; so does the
  creation of the object for a membership that was a member already (the
  upgrade). The two `membership.*` records are the controller's Kubernetes
  writes (`object_ref` the KOG object, no `server.address`): the call to
  Keycloak is the KOG's, and its confirmation is the GroupMembership's status.
- **Sessions.** `sessionsRevocation` is `Revoked` only once the back-channel
  logout itself succeeded (`status.sessionsLoggedOutAt`), never inferred from
  the account being disabled: a logout that failed after the disable is
  retried on the next pass, and an account disabled elsewhere is still logged
  out.
- **Deletion.** Deleting a UserLifecycle removes its finalizer at once; the
  grants belong to the user and are left untouched.
- **Preview.** `krateo.audit.preview` comes from the target Namespace's
  `krateo.io/purpose` label, read from the apiserver (the chart grants `get` on
  `namespaces` for this only). A UserLifecycle and a ClusterRoleBinding are
  cluster-scoped: `false`.
- **What is not recorded (AUDIT-7, installer#413).** A reconcile that writes
  nothing, and a write that finds its effect already there, are counted, never
  recorded: `krateo_audit_writes_excluded_total{krateo_action,reason}` on
  `:8080/metrics`, with `reason` `unchanged`, `already_applied`, or `waiting` (a
GroupMembership whose user or group is not at the IdP yet: nothing can be
written, and it is not "unchanged"). Examples of
  the second: an account already disabled, a membership in place, a binding
  already gone. The library's own counters
  (`krateo_audit_records_incomplete_total`,
  `krateo_audit_recorded_marker_unattached_total`) are served there too.
- `deprovision.user` (a summary of the revoke records) and `lifecycle.remove`
  (no write) are retired.

Each site is tested through the real Logs SDK (`audit_test.go` in each
controller package): conformance, the falsifier, sentinel identities and tokens
kept out of the body and attributes, and the recorded span marker. Every record
is also exported over OTLP/HTTP and checked with `go tool auditschema check
-writer controller`.

## Development

```sh
make generate   # regenerate deepcopy + CRDs (controller-gen; crds/, copied into helm/identity-lifecycle-crds/templates)
make build
make test
make lint-charts  # helm lint --strict + render of both charts
make run        # run locally against the current kubeconfig
```
