# Ending a person's access

What the UserLifecycle controller does for a person in state `Deactivated`, beyond disabling the account and ending its sessions, and how
to know that it is finished. Everything here is **off by default**: with the defaults the controller does what it always did and the
chart renders what it always did. Each part is a value of `userLifecycle` (see `values.yaml`).

This page is about people of the identity provider. `GrantsRemoved` is about bindings that **name the person**; it says nothing about rights
the person has through a group, which last as long as the sessions that were open (`status.accessEndsBy` says by when they have ended).

## The steps of a pass

At every pass over a Deactivated person, also after `GrantsRemoved` is `True`:

1. The account is disabled and its sessions are ended (as before).
   At every pass over a Deactivated person the identity provider is asked for the person's open sessions (one extra read per person and pass, in the same pass over the account
   that says whether it is disabled: with 1,000 Deactivated people and the default poll of three minutes that is about 5.6 reads a second). If there is one, the person is signed out again
   and `status.sessionsLoggedOutAt` takes the new time, from which the window and `status.accessEndsBy` count; `GrantsRemoved` is `False` until the window has passed. If the sessions cannot be read,
   `GrantsRemoved` is `False` (`Working`) and no time changes; the search and the deletion of grants go on as usual, and the pass ends with an error that says only that
   the sessions could not be read (what the server said is in the log), so that it is repeated with a back-off. An unread account (not only its sessions) ends the pass before anything is deleted. A sign-out that is not made leaves the time unset until it is, and a pass that is cut off is repeated by the next one.
   Only online sessions are looked at here; the consent and offline sessions of the clients are handled by the client-grant step.
2. **Mark** (`userLifecycle.accessMark`): the person's namespaces, the ones that `namespaceSelector` finds whose `ownerAnnotation` annotation is exactly one of the person's
   proven platform usernames (never the provider's name unless it is proven to be the platform's), get the label `identity.krateo.io/access=none` (name and value are values). It is set before anything is
   deleted, and a mark that cannot be set does not stop the deletions (a leaver must not keep access for that reason); `GrantsRemoved` stays `False` with `MarkMissing`. If somebody takes the
   mark off, the next pass sets it again.
3. **Delete**: RoleBindings and ClusterRoleBindings with a `User` subject that is one of the person's usernames (and, as before, the ones
   that carry the user label, and the identity resources named in `spec.identityResources`). Never by group.
   A deletion, a mark or a revocation that is refused and tried again at the next pass is recorded in the audit trail once, as long as the refusal does not change (same object, same
   status and reason): a success, the object being gone, or another kind of refusal records the next one. The log of the controller has a line for every try. (Kept in memory: after a restart one record is written again.)
4. **Look again** at least ten seconds after the last deletion or mark (and after a restart, when the end was not finished, ten seconds from the first pass). The policies that make bindings may bring one back within seconds
   when they do not know the mark. A binding that is there again is deleted once more, the trigger annotation of the namespace is changed
   (`accessMark.triggerAnnotation`, the current time) so that the policies look at the namespace again, and after five passes in a row
   with a binding that came back a `Warning` event (`GrantsCameBack`) names them. The count is kept in the process: a restart starts it
   over. A deletion that is refused again does not change the status.

The usernames are the ones the controller found with authn for exactly this account (`status.platformUsernames`, condition
`NamesChecked`), and `spec.username` when nobody signed in with it; a name that cannot be told to be the person's is not marked and not
deleted, and `GrantsRemoved` says why.

`status.notedUsernames` holds the usernames noted for the person during a deactivation: every name authn confirms at a pass is added (up to 64; when the list is full the name that does not fit is named in `NamesChecked` and nothing is reported as done), and none is taken out until the person is active again. The mark is taken off under these names as well as under the confirmed ones.

The names are confirmed before anything is deleted: when the identity provider or authn cannot be asked, no binding is deleted in that pass and `GrantsRemoved` says why.

The `ownerAnnotation` of a namespace decides whose it is, so who may write it has to be protected by the installation: the chart's policy protects the mark, not the owner annotation.

When the person is `Active` again the mark and the trigger annotation are taken off the namespaces. Rights given by hand do not come back.

### The window of a sign-in in progress

For ten minutes after the account was disabled (counted from the latest of `status.accountDisabledAt`, `status.accountDisabledSeenAt` and `status.sessionsLoggedOutAt`) the person's names are asked again, an answer of authn counting for 30 seconds at most, and `GrantsRemoved` stays `False`
(`Working`) even when nothing is left. After the window one fresh answer is always needed: an answer given inside it is not used after
it. So a sign-in that was being processed at that moment is covered too: what it writes is found and deleted. The controller comes back
by itself when the window ends.

With an identity-provider hook `GrantsRemoved` is not `True` before the sign-out is recorded (`status.sessionsLoggedOutAt`).

authn 0.90.0 or later is recommended, not required: it limits how long a sign-in may take. The window is the same with every version.

Authn is asked about one question a second for all people together. With many people leaving at once the end is reported a few minutes later; nobody is skipped.

## Settings

| value | default | meaning |
|---|---|---|
| `userLifecycle.accessMark.enabled` | `false` | mark the person's namespaces. Needs `namespaceSelector`, `ownerAnnotation` and `admissionPolicy.enabled`. |
| `userLifecycle.accessMark.namespaceSelector` | `{}` | labels that say which namespaces belong to people at all. Required with the mark; the mark label may not be in it. |
| `userLifecycle.accessMark.ownerAnnotation` | `""` | the annotation whose value is the exact platform username of the owner; it alone decides whose a namespace is. Required with the mark. A selected namespace without it is never marked and is named in `GrantsRemoved` (and one Warning event); it does not keep `GrantsRemoved` from being True by itself, the second look catches bindings that come back there. |
| `userLifecycle.accessMark.label`, `value` | `identity.krateo.io/access`, `none` | the mark. |
| `userLifecycle.accessMark.triggerAnnotation` | `identity.krateo.io/access-rechecked-at` | changed when a binding came back. |
| `userLifecycle.accessMark.administrators` | `groups: [system:masters]` | who else may write the mark (the admission policy). Group names may be full paths (`/platform/admins`). |
| `userLifecycle.admissionPolicy.enabled` | `false` | the native ValidatingAdmissionPolicies, below. |
| `userLifecycle.search` | `labelled` | `labelled`: bindings that carry the user label, and those in `spec.targetNamespaces`. `everywhere`: every RoleBinding and ClusterRoleBinding of the cluster, matched by subject or by label. What is found is deleted. |
| `userLifecycle.sharedBindings` | `delete` | `delete`: a binding that names others too is deleted whole, as before (the others lose it). `report`: never touched, named in the status. |
| `userLifecycle.sessionLifetimeSeconds` | `0` | how long a session that is already open can last (the lifetime of authn's certificates), without any margin; `0` is unknown and `status.accessEndsBy` is not written. |
| `userLifecycle.sessionEndMarginSeconds` | `900` | added to the lifetime for a sign-in that was in progress at the disabling and for clock differences; alone it never produces a time. |

`report` is the safer setting. A controller cannot take one person out of a binding that names several: for every change of a RoleBinding
Kubernetes demands the right to bind that role, so the controller would need the right to bind any role. Deleting needs none of that. An
administrator takes the person out, with their own rights.

### Rights and policies

- RoleBindings and ClusterRoleBindings: `get`, `list`, `watch`, `delete`, as before. No `create`, `update`, `patch`, `bind`, `escalate`.
- Namespaces: `get` as before, and **only with the mark on** `list` (the person's namespaces are found by label, read from the API server)
  and `patch`. No `watch`, `create`, `update`, `delete`.
- `userLifecycle.admissionPolicy.enabled` renders two ValidatingAdmissionPolicies with their bindings (Kubernetes 1.30 or later):
  - the controller may change the mark label and the trigger annotation of an existing namespace and nothing else of it; nobody but the
    controller and the named administrators writes the mark (a namespace created with it included);
  - nobody deactivates themselves: a request whose username is the `spec.username` of the object, or one of the platform usernames already
    in its status, cannot set `state: Deactivated`, kubectl included.

  A namespace that already carries the mark is restored (from a backup, a migration, a copy to another cluster) only by an identity that
  may write the mark: name that identity in `userLifecycle.accessMark.administrators.users` (a ServiceAccount is
  `system:serviceaccount:<namespace>:<name>`) or in `administrators.groups`. Anyone else is refused, and the namespace has to be
  created without the mark and marked by the controller.

  The mark does not render without these policies. Enable them in the release before the mark where you can: the policies and the rights
  of a single release arrive together, and the controller's rights should never be there without the policy that limits them.

### Switching the mark off

With the mark off the controller does not touch namespaces at all: a mark that is there stays, whoever the person is and whatever their
state. To remove one by hand, as an administrator the policy allows: `kubectl label namespace <name> <mark label>-` (the label named
in `userLifecycle.accessMark.label`). Switched on again, an Active person's mark is taken off at the next pass, and the mark of a
Deactivated person stays and is not recorded a second time.

An Active person whose marked namespace is owned under a name that is not their username in the platform's form, and who has no names
noted from an earlier deactivation, keeps that mark: the controller does not ask authn for an Active person and does not guess. An
administrator removes such a mark by hand as above.

### Usernames that authn shortens

A username at the identity provider that authn shortens (a dot, for example) is found when exact names are on: authn then answers that the
shortened name is held. When the shortened name is this person's, the spelled name is not a name of this person on the platform:
bindings under it are not theirs and are never deleted. It stays the name at the identity provider, so identity resources under it are
looked for and deleted (`status.identityResourceUsernames`). Any other answer leaves the person's names unclear, as before.

## GrantsRemoved

A condition on the UserLifecycle, written while a Deactivated person has any of the settings above on, removed when the person is `Active`.
`status.grantsRemovedObservedGeneration` is the generation it was computed for: read a `True` only when it equals `metadata.generation`.

| status / reason | meaning |
|---|---|
| `True` / `NothingLeft` | the search was `everywhere` and nothing names the person any more; the person's namespaces carry the mark; the search was repeated at least ten seconds after the last change |
| `False` / `Working` | still deleting, or waiting for the second look |
| `False` / `SharedBindings` | only bindings are left that name others too; named in the message and in `status.left` |
| `False` / `MarkMissing` | a namespace of the person could not be marked: bindings would come back |
| `False` / `Limited` | the mark is off or the search is `labelled`: what was not looked at is said in the message. Never `True`. |
| `False` / `NameNotMapped` | authn is not asked which username the person has, and `spec.username` is not in authn's form (lower case, letters and digits) |
| `False` / `NameHeldByAnother`, `IdentityNotChecked`, `UserNotFound`, `OwnerUnknown`, `AccountChanged` | it is not certain which usernames are the person's (see `NamesChecked`): nothing is reported as done |

After `True` nothing watches the bindings between passes: the person is looked at again at the poll interval (`controller.pollInterval`, three minutes by default), and `False` comes back at that pass if a binding appeared.

The controller knows the account's state at the times it looks: for a person who is `Deactivated`, at the poll interval (`controller.pollInterval`, three minutes by default), and sooner while the window of a sign-in is open (about every 30 seconds) or a second look is due. An account that is enabled at the provider is noticed at the next look; until then the condition shows the earlier state. The end time it shows is counted from the last disabling it has seen.

`lastTransitionTime` moves only when the status moves, so it is how long the end has been unfinished, whatever the reason is by now.

`status.left` lists up to 20 grants that are still there (`apiVersion`, `kind`, `namespace`, `name`, `reason`: `Shared` or `NotDeleted`)
and `status.leftTotal` counts them all; `0` is written, so that none left is not "not computed".

Other fields: `status.deactivatedAt` is when the deactivation took effect: the first pass that acted on `Deactivated` (the time the account
was disabled, when an earlier release recorded it). It is kept over passes, restarts and changes of reason, does not wait for
`GrantsRemoved`, and is removed when the person is `Active`. `status.accessEndsBy` is the latest of the times the account was disabled (`status.accountDisabledAt`; when somebody else disabled it, the first pass that found it disabled, kept in `status.accountDisabledSeenAt`) and its sessions were logged out (`status.sessionsLoggedOutAt`), plus the lifetime and the margin above. It is missing while the account is not disabled, after a new disabling until the sign-out is recorded, without an identity-provider hook, and with a lifetime of `0`; it is removed when the person is `Active`, and worked out anew when a setting changes. It does not cover a connection that is already open at that time (`kubectl exec`, `logs -f`), emergency access, which has its own end per grant, nor people who do not sign in through the identity provider.
`status.deprovisionedAt` is removed when the person is `Active`.

### The alert

While `GrantsRemoved` is `False` the controller writes one line per pass and object: message `grants not removed`, with the keys `reason`,
`ageSeconds` (since `lastTransitionTime`, so it survives a restart and a change of reason), `uid` of the UserLifecycle and `traceId` when
there is one. No name, no username, no namespace. `Limited` carries `limitedByConfig: true`, so that an alert can leave out what the
settings chose, except when grants of the person came back after they were deleted: that line does not carry it, because the person has access. An alert on an hour of this line opens an incident; a metric would not.

### Audit

`access.mark.set` and `access.mark.remove` (writer class controller): `object_ref` the namespace, `affected_user` the person, `cause_ref`
the UserLifecycle, verb `patch`. One record per real change: a mark that somebody removed and the controller sets again is a record of its
own, and a pass that finds the mark does not write and does not record. Changing the trigger annotation is not a change of the mark and is
not recorded as one; a Warning event follows five passes with a binding that came back.

## Not covered

Rights through groups until the certificates end. Bindings that Helm or GitOps puts back: named again at every pass, not prevented.
A binding made by policies that never look at the mark.
