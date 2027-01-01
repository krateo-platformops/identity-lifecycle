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
   Right before a mark is set authn is asked anew whose the names are, as before a deletion; a pass with nothing to mark asks nothing for it. When authn or the identity provider does not answer at that moment,
   the names authn confirmed for this account within the last hour are marked all the same; a name it did not confirm is not marked, and the next pass asks again.
3. **Delete**: RoleBindings and ClusterRoleBindings with a `User` subject that is one of the person's usernames (and, as before, the ones
   that carry the user label, and the identity resources named in `spec.identityResources`). Never by group.
   A deletion, a mark or a revocation that is refused and tried again at the next pass is recorded in the audit trail once, as long as the refusal does not change (same object, same
   status and reason): a success, the object being gone, or another kind of refusal records the next one. The log of the controller has a line for every try. (Kept in memory: after a restart one record is written again.)
4. **Look again** at least ten seconds after the last deletion or mark (and after a restart, when the end was not finished, ten seconds from the first pass). The policies that make bindings may bring one back within seconds
   when they do not know the mark. A binding that is there again is deleted once more, the trigger annotation of the namespace is changed
   (`accessMark.triggerAnnotation`, the current time) so that the policies look at the namespace again, and after five passes in a row
   with a binding that came back a `Warning` event (`GrantsCameBack`) names them. The count is kept in the process: a restart starts it
   over. A deletion that is refused again does not change the status.
5. **Leave the groups** (`userLifecycle.providerGroups`): the person is taken out of the groups of the identity provider they are a direct member of. Below.

The usernames are the ones the controller found with authn for exactly this account (`status.platformUsernames`, condition
`NamesChecked`), and `spec.username` when nobody signed in with it; a name that cannot be told to be the person's is not marked and not
deleted, and `GrantsRemoved` says why.

`status.notedUsernames` holds the usernames noted for the person during a deactivation: every name authn confirms at a pass is added (up to 64; when the list is full the name that does not fit is named in `NamesChecked` and nothing is reported as done), and none is taken out until the person is active again. The mark is taken off under these names as well as under the confirmed ones.

When the identity provider answers that it has no account of `spec.username`, and none was noted before, the deactivation is about no
account, and `status.accountNotFound` says so (the username, the realm, the time). An account that has the username later is not taken for this
person's: neither the account nor any grant is touched, and `NamesChecked`, `GrantsRemoved` and `Ready` are `False` with the reason
`AccountChanged`. If that account is meant, make a new UserLifecycle for it (or set this one to `Active` and to `Deactivated` again). If it is
somebody else's, delete this UserLifecycle, or leave it. With the [people service](people.md#a-record-without-an-account) on, delete this
UserLifecycle in both cases: the page then ends the access of the new account. A look that failed notes nothing: the first one that works counts. A
corrected `spec.username` or realm is looked up anew. The note is removed when the person is `Active`.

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

## The person's groups at the identity provider

With `userLifecycle.providerGroups.enabled` a Deactivated person is also taken out of their groups at the identity provider: an account
that is enabled again starts without them. It needs `groupMemberships.enabled` and an identity-provider hook on the object (Keycloak); it uses the client that disables the
account and no further right.

- The account is the one noted at the deactivation (`status.accountID`), never whoever has the username now. Without a noted id, or
  when the username belongs to another account, nothing is read or taken out.
- A group in `providerGroups.keep` (a full path; the groups below it too) is left. It is the only exemption: the default groups of the
  realm are not read, so list the ones that have to stay.
- A group that an object still declares for the person is left, because the object would put them back: a `GroupMembership` or a
  membership object of keycloak-config-kog of the same realm. A declared id decides alone; without one, the id the provider reported or
  the username. While such an object is being deleted its own controller takes the person out.
- At most 20 groups a person are left in one pass; the next pass takes the rest. The groups are read at every pass over a Deactivated
  person, also a `Deprovisioned` one (one more read per person and pass), so a person added again is taken out again at the next one.
- Before the first removal of a pass the UserLifecycle is read again: when `spec.state` is `Active` by then, no group is left. Nobody is
  put back into a group by reactivating them.
- Setting `spec.state` back to `Active` does not stop a removal that is under way: the pass finishes, for grants as for groups, what it
  removes stays removed, and `status.removedGroups` names the groups to give back.
- A removal that fails does not hold back the sign-out or the deletion of grants, and a deletion that fails does not hold this back.

The condition `ProviderGroupsRemoved` and `status.remainingProviderGroups` (the groups still to be left; kept ones and removals in
progress are not counted; absent when the groups could not be read):

| status / reason | meaning |
|---|---|
| `True` / `NothingLeft` | the person is in no group that the settings do not keep; the message names the kept ones (`kept by the settings: /x`) |
| `False` / `Working` | groups are still to be left, a removal by a declaring object is in progress, or the groups could not be read |
| `False` / `DeclaredElsewhere` | an object still declares a membership; a `Warning` event names it |
| `False` / `Refused` | the identity provider refused a removal (the message has the group and the status); it is tried again at every pass |
| `False` / `AccountUnknown` | it is not certain which account is the person's |
| `False` / `Unsupported` | no identity provider is named, or it cannot list or change groups |

While the condition is `False` for any reason but `Unsupported` the person is not `Deprovisioned` and `GrantsRemoved` is not `True`.
`GrantsRemoved` is written only with one of the settings of the sections above on; when it is `True` its message names the groups the
settings keep the person in.

**When a group cannot be left** (`Refused`, or a group that something else keeps putting back): either keep it, by adding its path to
`providerGroups.keep`, or take the person out where the membership comes from (the source the identity provider takes it from, such as a
directory or a mapper). Then the condition becomes `True` at the next pass.

Every removal that was sent is recorded as `membership.leave` (writer class controller), a failed one too, a refusal that repeats only
once; a removal that found the person already out is counted as excluded (`already_applied`). Each group left also gives an event
(`IdentityProviderGroupLeft`).

### The noted groups, and giving them back

Before the controller removes anything that takes the person out of a group, it notes the groups the account is a direct member of
(except the kept ones) in `status.removedGroups` of the UserLifecycle and stores that. Only the controller writes it.

| field | meaning |
|---|---|
| `state` | `Kept`: there is a list; with no items there is nothing to give back. `NotKept`: deactivated without a list. `Expired`: the period is over. The field is absent when nothing is known. |
| `reason` | with `NotKept`: `ReadFailed`, `StoreFailed`: the list could not be made. `AlreadyDeactivated`: the person was deactivated before the list was looked for (an earlier release, or the step was off), so memberships may have been removed already. |
| `accountID`, `deactivatedAt` | the account, and the time it was disabled, the list was last decided for |
| `items[]` | `id` and `path` of the group, `declaredBy` (the object that declared the membership), `notedAt`, `removedAt` (when the person was first seen not to be in it) |
| `omitted` | groups that did not fit: at most 100 entries are kept |

- While the groups cannot be read, or the list cannot be stored (also because the CRDs are older than the controller), no membership
  object is deleted and no group is left; disabling the account, ending the sessions and deleting bindings do not wait. This lasts
  at most 2 minutes from the time the account was disabled; the object comes back every 10 seconds meanwhile, whatever the poll
  interval. The limit is on the waiting only: as long as no membership was removed the list is made whenever it can be. After the
  2 minutes the groups are removed without a list: state `NotKept`, the message of `ProviderGroupsRemoved` says so, and one
  `Warning` event (`IdentityProviderGroupsNotKept`). Where no time can be stored the 2 minutes count from the first try of the running controller, so a restart meanwhile starts them again.
  An object that was changed by somebody else in the same moment is not a list that cannot be stored: it is read again, and nothing is
  given up for it.
- Switching the step on also applies to people who are `Deactivated` already: they are taken out of the groups they are still in,
  within a poll interval, and those groups are not noted (`NotKept`, `AlreadyDeactivated`). Look at these people's groups at the
  identity provider before switching it on, and write down what may have to be given back.
- `status.groupRemovalBegun` is `false` until the list is decided and `true` from then on; it is stored before the first removal, and
  no list is made after it.
- A second deactivation merges with the list of the first; a list of another account is replaced.
- While the person is `Active` an entry whose group they are in is dropped.
- Each entry is kept for `providerGroups.removedKept` from `notedAt`, also while the person is `Deactivated`, also with the step off,
  and never longer than the account. With the last entry the state is `Expired`.
- Going back to a release without the field drops it, and it is not noted again for a person who is still deactivated
  after the next update. Nobody is put into a group by that. Save it before going back, and give the groups back by hand:
  `kubectl get userlifecycles.identity.krateo.io -o json | jq '[.items[] | select((.status.removedGroups.items // []) | length > 0) | {username: .spec.username, removedGroups: .status.removedGroups}]' > removed-groups.json`

A group is given back with the groups service's "add a person" (see [groups.md](groups.md)), one call per group, with `personId` set
to `accountID`. It adds the person directly: a declaration that was deleted is not made again. A group that a rule of a sign-in
provider leads into comes back by itself at the next sign-in.

The groups service, when it runs with the same release, refuses to add a disabled person to a group (409 `person_disabled`) and marks
them in a list of people; taking them out stays allowed.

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
| `userLifecycle.providerGroups.enabled` | `false` | take a Deactivated person out of their groups at the identity provider. Needs `groupMemberships.enabled`. |
| `userLifecycle.providerGroups.keep` | `[]` | full paths of groups that are left as they are, with the groups below them; at most 100. |
| `userLifecycle.providerGroups.removedKept` | `720h` | how long each entry of `status.removedGroups` is kept; at least `1h`. |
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
| `False` / `NamespaceOwnerUnproven` | a namespace's owner annotation carries `spec.username`, or its form on the platform, which is not proven to be this person's there, nobody holds that name on the platform (where authn is asked), and the namespace has no access mark. A name that a local user, another identity or a reservation holds is not spoken of. One Warning event, same name. The controller does not mark it: an administrator sets the access mark label on it, or corrects or removes the annotation. While it is so, the account is not deleted (`accountDeletion`: `Blocked`, `AccessNotEnded`, counted by the held-deletion gauge once the date has passed). A mark set by hand comes off at Active where the annotation is `spec.username` in the platform's form; otherwise it is removed by hand |
| `False` / `Limited` | the mark is off or the search is `labelled`: what was not looked at is said in the message. Never `True`. |
| `False` / `NameNotMapped` | authn is not asked which username the person has, and `spec.username` is not in authn's form (lower case, letters and digits) |
| `False` / `NameHeldByAnother`, `IdentityNotChecked`, `UserNotFound`, `OwnerUnknown`, `AccountChanged` | it is not certain which usernames are the person's (see `NamesChecked`), or (`IdentityNotChecked`) authn did not say who holds a name that a namespace carries: nothing is reported as done, and everything else goes on |

After `True` nothing watches the bindings between passes: the person is looked at again at the poll interval (`controller.pollInterval`, three minutes by default), and `False` comes back at that pass if a binding appeared.

The controller knows the account's state at the times it looks: for a person who is `Deactivated`, at the poll interval (`controller.pollInterval`, three minutes by default), and sooner while the window of a sign-in is open (about every 30 seconds) or a second look is due. An account that is enabled at the provider is noticed at the next look; until then the condition shows the earlier state. The end time it shows is counted from the last disabling it has seen.

`lastTransitionTime` moves only when the status moves, so it is how long the end has been unfinished, whatever the reason is by now.

`status.left` lists up to 20 grants that are still there (`apiVersion`, `kind`, `namespace`, `name`, `reason`: `Shared` or `NotDeleted`)
and `status.leftTotal` counts them all; `0` is written, so that none left is not "not computed".

`status.deactivatedAt` is the first deactivation; an account that was open again for a moment in between keeps it, and
`status.accessEndsBy` says until when access can last.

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
