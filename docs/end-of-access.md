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
   A GroupMembership with the label `userLifecycle.membershipOwnerLabel` is not deleted: what it belongs to takes it away. It is named, and `GrantsRemoved` waits for it.
5. **Leave the groups** (`userLifecycle.providerGroups`): the person is taken out of the groups of the identity provider they are a direct member of. Below.

With `userLifecycle.platformUsername.block` the person's usernames are also blocked at authn, right after the account is disabled: see [Usernames at authn](#usernames-at-authn).

The usernames are the ones the controller found with authn for exactly this account (`status.platformUsernames`, condition
`NamesChecked`), and `spec.username` when nobody signed in with it; a name that cannot be told to be the person's is not marked and not
deleted, and `GrantsRemoved` says why.

`status.notedUsernames` holds the usernames noted for the person during a deactivation: every name authn confirms at a pass is added (up to 64; when the list is full the name that does not fit is named in `NamesChecked` and nothing is reported as done), and none is taken out until the person is active again. The mark is taken off under these names as well as under the confirmed ones.

When the identity provider answers that it has no account of `spec.username`, and none was noted before, the deactivation is about no
account, and `status.accountNotFound` says so (the username, the realm, the time). An account that has the username later is not taken for this
person's, unless [`userLifecycle.accountMadeAgain`](#an-account-that-is-made-again) is `deactivate`: neither the account nor any grant is
touched, and `NamesChecked`, `GrantsRemoved` and `Ready` are `False` with the reason `AccountChanged`. If that account is meant, make a new UserLifecycle for it (or set this one to `Active` and to `Deactivated` again). If it is
somebody else's, delete this UserLifecycle, or leave it. With the [people service](people.md#a-record-without-an-account) on, delete this
UserLifecycle in both cases: the page then ends the access of the new account. A look that failed notes nothing: the first one that works counts. A
corrected `spec.username` or realm is looked up anew. The note is removed when the person is `Active`.

The names are confirmed before anything is deleted: when the identity provider or authn cannot be asked, no binding is deleted in that pass and `GrantsRemoved` says why.

The `ownerAnnotation` of a namespace decides whose it is, so who may write it has to be protected by the installation: the chart's policy protects the mark, not the owner annotation.

When the person is `Active` again the mark and the trigger annotation are taken off the namespaces. Rights given by hand do not come back.

### An account that is made again

A deactivation is about one account, found by its id (`status.accountID`). When the identity provider does not have that account any more, or has
it under another username, each pass also looks who has the username. An account that has it is another one. While there is one, the condition
`UsernameOfAnotherAccount` is `True`, with the reason `AccountEnabled` or `AccountDisabled`; otherwise it is absent. Its message says what
follows and how it is released. What happens with that account is `userLifecycle.accountMadeAgain`. For a new installation `deactivate` is
recommended: a person who was deactivated then stays without access under that username, whichever account has it.

- `report` (default): nothing of that account is touched. While it is enabled, `Ready`, `NamesChecked` and `GrantsRemoved` are `False` with the
  reason `AccountChanged`, the phase is not `Deprovisioned`, and there is one Warning event, `AccountMadeAgain`. A deactivation that was
  finished stays so, or is finished again, when that account is disabled already; one that never found an account
  (`status.accountNotFound`) only while another UserLifecycle is about it. When another UserLifecycle is about it, the condition names it.
  A grant under the username is not deleted then, unless another UserLifecycle is about that account: `OwnerUnknown` names it, for an
  administrator to decide. No namespace that carries the username gets a mark then either: `NamespaceOwnerUnproven` names it. Marks that
  are there stay. An account of which the provider does not say whether it is enabled counts as enabled.
- `deactivate`: the deactivation goes on with that account, from the start. Its id is stored first; then it is disabled and signed out, its
  client grants are revoked, and its grants, groups and memberships end. `status.deactivatedAt` and `status.accountDisabledAt` are new, and
  so is the whole period of `userLifecycle.accountDeletion`. The earlier id stays in `status.earlierAccounts` (up to 20; the second oldest
  goes first) with the time.

The account is noticed at the next pass, not at once: with the default `controller.pollInterval` up to three minutes after it was made,
and then it is disabled in the same pass. Until then it can sign in at the identity provider; a session it opened is ended with the
disabling, and a token that was issued is valid until it expires. A username that is blocked at authn stays blocked all the time.

With `deactivate` the account is still only reported, and the message says why, when

- it is the account of a client;
- the earlier account had another username when it was last read (`status.accountUsername`): this one is then somebody else's.
  `status.accountUsername` is noted when the account is read: of an account that did not exist any more by then, an earlier change of its
  username is not known, and the deactivation goes on with the account that has the username;
- the deletion of the earlier account is recorded and not finished, or `spec.deletedAccountID` is set;
- another UserLifecycle of the same username and realm is about it, is `Active`, or is the older one: one of them goes on with it.

After `userLifecycle.accountDeletion` has deleted the account, the username is looked at as well, and `UsernameOfAnotherAccount` says whether
another account has it. That one is deactivated only with `deactivate` **and** `userLifecycle.platformUsername.retire`. Without `retire` the
username may be given to another person, so the account is only reported. With `report` and `retire` the
UserLifecycle is deleted once the username is retired, and an account that has the username then is not named any more; `deactivate` ends its
access before that.

An account that is only renamed still exists, and its access has ended, so the account that has its username now is never touched, and only
`UsernameOfAnotherAccount` says that there is one: `Ready` stays `True`, the phase `Deprovisioned`, there is no event, and the date of the
deletion goes on for the noted account. Grants and namespaces under the username are then the other account's and are left alone. When the access of the
noted account had not ended yet at that time, `Ready` is `False` with the reason `AccountChanged`, or `OwnerUnknown` once only grants under
the username are left: an administrator decides whose they are. A change of `spec.username` releases nothing.

A UserLifecycle that is `Active` leaves every account alone. When the person is `Active` again, the account noted at that time is enabled. Where
that is not the account that signed in on the platform first, the username is moved at authn as well before the person can sign in there.

What releases the account with the username is a change of `spec.state`:

| The noted account | What `Active` does |
|---|---|
| does not exist | the block and the marks are released, and no account is changed. authn goes on holding the username for the earlier account, if that one has signed in with it: until an administrator moves it there ([authn, "Moving a name to a new identity"](https://github.com/krateo-platformops/authn/blob/main/docs/behavior.md#moving-a-name-to-a-new-identity), only for the same person), the other account cannot sign in on the platform. To end the access of the other account, set `Deactivated` again once `status.accountID` is empty |
| has another username | that one is enabled, and the block and the marks are released |
| was deleted, without `retire` | the report ends and no account is changed. authn keeps the username, and a block on it, for the deleted account; an administrator moves it there, in the same way, and not while it is blocked. `Deactivated` after that is about the other account |
| was deleted, with `retire` | nothing: nobody gets the username any more, and the other account needs another one |

authn goes on holding a username for the id that signed in with it. So a username that was blocked for an earlier account stays blocked, and
`status.usernameBlock.names` names that id (`accountID`, `issuer`); it is lifted or retired with it. The records in the audit trail carry
the id of the account they are about.

Where the username of a deactivated person is given to somebody else on purpose, use `report`, or set the UserLifecycle `Active` first.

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

## Usernames at authn

Off by default (`userLifecycle.platformUsername`). Needs authn 0.123.0 or later with `people.namespace` set. Two switches:

**`block`.** When the access of a person ends, every username that is provably theirs is blocked at authn: the ones authn names for the
account (issuer and id), and the account's own username in the form authn gives it, as long as no other identity holds it there and no other
account has it at the identity provider. The identity goes with every call, and authn refuses a username that is somebody else's. A
username is written to `status.usernameBlock` before authn is asked. `GrantsRemoved` is `True` only once every one is blocked
(`UsernameNotBlocked` until then); an authn that does not answer keeps neither the account enabled nor a grant in place. When the window of
a sign-in in progress has ended the usernames are looked up once more.

An account that the identity provider does not disable does not hold the block back; the sign-out and the deletions wait for the disabling. An
identity provider that does not answer at all ends the pass before either.

Until the account is deleted a blocked username is asked for again once within an hour of the controller's start, then every six hours. A block that
authn did not have any more is there again after it, with a record and a `Warning` event (`UsernameBlockedAgain`).

When the person is `Active` again the block is lifted, then the account is enabled. Each is tried again alone when it fails: `Ready` is `False`
with the username while a block could not be lifted. A username that authn had blocked before (or when the answer to the block was lost) is
not lifted: `status.usernameBlock` and `Ready` name it, and an administrator lifts it. authn does not say who blocked a username: one that an
administrator blocks after the controller did is lifted with it. A username that was retired at authn meanwhile does not come back: the account is enabled,
and `Ready` stays `False` with the username (`UsernameRetired` in `status.usernameBlock.reason`); authn is not asked again, and the account needs another username.

Switch `block` off only when `status.usernameBlock` is empty for everybody who is `Active` or may come back: without it the controller has no right to lift a block.

**`retire`.** Once the account was deleted (`userLifecycle.accountDeletion`), also when that was before the switch was on, authn can retire a
username: only the name is kept, and nobody gets it. It does so when everything that was issued to the person has ended; until then
`status.usernameRetirement` is `Waiting` with the time. Then, in this order:

1. Nothing is deleted while a namespace carries the account's id in the annotation `namespaceAccountAnnotation`, or a GroupMembership of the
   account carries the label `membershipOwnerLabel`: what they belong to takes them away (`WaitingForOwner` names them).
2. The access requests and invitations whose status has the account's id, and the GroupMemberships of the account, are deleted, each after the
   audit trail has confirmed the record that announces it. Finalizers are left to do their work, so the copy of an access request in a CRM goes its usual way.
3. The UserLifecycle is deleted when nothing else names the account, after a confirmed record of its own (`userlifecycle.retention_delete`).

Before each pass of this, and right before the UserLifecycle is deleted, the account is looked for by its id. While it exists again nothing is retired or
deleted (`AccountExistsAgain`): it is disabled if it is enabled, and an administrator decides whether it is deleted. Another account with the same username does not count.

An object that is there again with an older status goes through the same steps, finds nothing left and is deleted again. The access mark of a
namespace stays after the deletion.

An object that carries the mark of a deployment tool (`app.kubernetes.io/managed-by`, unless it names `krateo`, which only says that it was created through the platform,
or one of Helm, Argo CD or Flux), or that another object controls, would be made again and is not deleted: `DeclaredElsewhere` names it, and it has to be taken out
where it is declared. An account that is deleted does not come back: setting the person `Active` after that changes nothing of this. Only an account that
the controller itself deleted counts.

| `status.usernameRetirement.reason` | meaning |
|---|---|
| `UsernameNotRetired` | authn refused or did not answer, or the identity provider did not say whether the account exists; the message has the cause. Tried again |
| `AccountExistsAgain` | an account with the id of the deleted one exists: it is kept disabled, and an administrator deletes it or decides otherwise |
| `UsernamesUnclear` | authn cannot say whose a username of the person is: an administrator decides |
| `WaitingForOwner` | a namespace or a GroupMembership that belongs to something else still names the account |
| `ObjectsLeft`, `ObjectsUnreadable` | objects are being deleted, or cannot be read |
| `AuditRecordNotConfirmed` | the audit trail did not confirm a record: nothing was deleted |
| `DeclaredElsewhere` | an object would be made again |

The gauge of held deletions counts them too, from the time the account was deleted.

**An account that is gone already.** When the account was deleted at the identity provider, and not by this controller, an administrator writes a
UserLifecycle that names its id, and the username is retired in the same way:

```yaml
apiVersion: identity.krateo.io/v1alpha1
kind: UserLifecycle
metadata:
  name: jo-example
spec:
  username: jo.example
  state: Deactivated
  deletedAccountID: 00000000-0000-4000-8000-000000000001
  identityProvider:
    type: keycloak
    baseURL: https://sso.example.com
    realm: demo
    clientID: identity-lifecycle
    clientSecretRef:
      name: identity-lifecycle-idp
      namespace: krateo-system
      key: clientSecret
```

It needs `retire`, and `userLifecycle.accountDeletion.requestPolicy.enabled`, which limits who writes the field: the field belongs to that policy, and without
it the controller does not act on it. The rest of `retire` does not need the policy. Before every pass the controller looks at the id and at the username, and
as long as one of these holds it does nothing at all: no block, no deletion, no entry in the list of accounts. `status.usernameRetirement` is `Blocked` with the
reason, and it is looked at again at every pass.

| reason | meaning |
|---|---|
| `AccountExists` | the identity provider has an account with this id: end its access with a UserLifecycle without the field, and let the account be deleted |
| `AnotherAccountHasUsername` | an account with another id has the username by now, compared in lower case too: that account keeps it |
| `UsernameOfAnotherIdentity` | authn says that the username is another identity's, or it is blocked and authn does not keep whose it was |
| `UsernameNotProven` | authn holds no proof that the username is this id's. It keeps one with `people.keepOwner`, or in the Secret of a person who has signed in. When authn knows the id under another username, the message names it |
| `UsernamesUnclear` | authn cannot say whose the username is |
| `UsernameNotRetired` | the identity provider or authn did not answer; no answer is never read as "no account" |
| `RetirementNotAvailable` | `retire` or `requestPolicy` is off (the message names the setting), or the UserLifecycle has no `identityProvider` |
| `OtherAccount` | the UserLifecycle is about another account already (`status.accountID`), whose access ends as usual; make one of its own for this id |

With none of them the end of access runs as for everybody: the username is blocked, and bindings and memberships are removed. Then
`status.accountDeletion` is `Deleted`, with the time at which the account was **found** gone in `deletedAt`, and the retirement above begins; the questions about the
username are asked once more right before it. Nothing that would make the account again may be left, and `spec.accountDeletionPaused` holds it back, as for a
deletion. There is no `user.delete` record, because nothing was deleted. In the list of accounts the entry `deleted` has the time it was found.

The field can be set only with `state: Deactivated`, also later on an object that is there, and is not changed or taken out after that. After a mistake delete the UserLifecycle and
write another one; a username that was blocked by then stays blocked at authn until an administrator lifts it. An account that is there
again with the same id is kept disabled, and nothing is retired. Who may write the field is limited by
`userLifecycle.accountDeletion.requestPolicy` (its `users` and `groups`, not the people service). When the policy is switched off later, a username that is not retired yet stays as it is.

Every block and its lifting is recorded (`authn.session.end`, `authn.session.unblock`, the username as the affected user); authn records the
retirement, with the UserLifecycle as the cause.

## A list of blocked and deleted accounts

The controller can keep a list of blocked and deleted accounts in object storage (`userLifecycle.accountList`, off while `endpoint` is empty). Any storage with the S3 interface will do; only https is accepted.

Each entry is an object of its own, `<prefix>/v1/<time>_<account id>_<kind>.json`:

```json
{"version":1,"accountId":"0b7c…","realm":"demo","kind":"blocked","at":"2027-01-10T08:00:00.123456Z"}
```

| kind | noted when |
|---|---|
| `blocked` | the account is disabled and the person is `Deactivated`, also when somebody else disabled it, and also for everybody who is blocked already when the list is switched on |
| `unblocked` | the controller enabled the account again |
| `deletion-begun` | the account is about to be deleted |
| `deleted` | the account is gone |

There is no name, username or address in it. The id is the one the identity provider gives: for an account that comes from an outside user directory it can contain the name the directory has. Such an id is hashed in the object's name, and stands in the entry as it is.

**Blocking and unblocking never wait for the storage.** The entry is noted in `status.accountList.pending`, in the same write as the fact it is about, and sent from there until the storage confirms it, also after a restart. `status.accountList.reason` says why the last try failed: `LoginUnreadable`, `NotAllowed`, `BucketNotFound`, `StorageUnreachable`, `StorageUnavailable`, `StorageRefused` or `NameHoldsAnotherEntry`. `NotAllowed` is an answer: the storage refuses the login (withdrawn, without the right, or this side's clock is wrong). `StorageUnreachable` is none: no connection, no valid certificate, or no answer in time.

**A deletion waits.** Before the account is deleted the storage must have confirmed `deletion-begun`; until then `status.accountDeletion` is `Blocked` with `AccountListNotConfirmed`, and the account stays, disabled. `deleted` follows afterwards. When the deletion is held back or taken back after `deletion-begun` was written, that entry stays the newest one: it says what happened then, and `status.accountDeletion` says what holds now.

**A UserLifecycle that is deleted stays until its entries are written.** `kubectl delete` waits while the storage is away. With the list switched off it does not wait. Nor does it with `krateo.io/deletion-policy: orphan`, or a `krateo.io/management-policy` without the deletion: the object then goes at once, and entries that are still pending can be missing from the list.

Accounts that have no UserLifecycle are not in the list, and neither is a deletion that is made at the identity provider by somebody else, unless a UserLifecycle names it (`spec.deletedAccountID`): the entry then has the time at which it was found. An account that somebody else disabled is in it as `blocked`; when somebody else enables it again, nothing is noted.

### The storage

- The login is a Secret of the release namespace. It needs `s3:PutObject` and `s3:GetObject` below the prefix. It is read at every call, so a renewed or corrected one needs no restart.
- Give it a **Deny** as well, for everything else that could change the list: a Deny holds whatever else the login is given, and whatever a storage service grants by default. With it the login can write entries, and can neither delete one nor change how long it is kept:

  ```json
  {"Version": "2012-10-17", "Statement": [
    {"Effect": "Allow", "Action": ["s3:PutObject", "s3:GetObject"], "Resource": ["arn:aws:s3:::accounts/one/*"]},
    {"Effect": "Deny",
     "Action": ["s3:DeleteObject", "s3:DeleteObjectVersion", "s3:PutObjectRetention", "s3:PutObjectLegalHold", "s3:BypassGovernanceRetention",
                "s3:PutBucketObjectLockConfiguration", "s3:PutLifecycleConfiguration", "s3:PutBucketVersioning"],
     "Resource": ["arn:aws:s3:::accounts", "arn:aws:s3:::accounts/*"]}]}
  ```

  Some storage services do not know `s3:DeleteObjectVersion` and `s3:GetObjectVersion` and refuse a policy that names them. Leave the two out there, if `s3:DeleteObject` and `s3:GetObject` cover the versions too.

  Try it once on a test entry: with this login, delete a version of it and shorten its retention, both with the header `x-amz-bypass-governance-retention: true`. Both must be refused.
- Switch versioning on. An entry is written with `If-None-Match: *`, so that nothing is written over; a storage that refuses the header is written to without it, and some take it and do not look at it; then versioning is what keeps the first version.
- Recommended: an object lock with a default retention (governance mode) as long as the entries are to be kept, a lifecycle rule that lets current versions expire after that time, and non-current ones a day later. An entry that was written over or deleted is then still there for the whole time. The login needs no right more for it: the bucket's default sets the retention.
- How long entries are kept is a rule of the bucket (its lifecycle rule), not a setting here. It must be longer than the time `status.accountDeletion` can stay on its way.
- The chart writes no NetworkPolicy for the controller. Where yours limits its outgoing traffic, allow the storage's address.

### The alert

- `krateo.identity.account_list.pending` (by `kind`) and `krateo.identity.account_list.pending.oldest_age_seconds`: entries that are not written, and for how long. Alert on the age.
- `krateo.identity.account_list.writes` (by `outcome`: `written`, `already_there`, `failed`).
- The log line `account list entry not written`, with the cause.

### Reading the list

The controller's image has the tool:

```
/bin/manager account-list -endpoint https://s3.example.com -region eu-1 -bucket accounts -prefix one \
  -access-key-id-file ./id -secret-access-key-file ./secret -since 2027-01-01T00:00:00Z
```

It reads every version of every entry, and prints as JSON the last state of each account something happened to since that time, or whose entry arrived since. It needs a login of its own with `s3:ListBucketVersions`, `s3:GetObject` and `s3:GetObjectVersion`, and with the same Deny as the writing login plus `s3:PutObject`; try that once on a test entry too. When an entry cannot be read, or one name holds different entries, it prints nothing and ends with 1; `-allow-incomplete` prints what there is, with `"complete": false`: of each name the oldest version counts that holds the entry the name says; what was written over it is only reported. `deletion-begun` without `deleted` means that the deletion was started and its end is not known.

Two entries of one account with the same time are reported as a contradiction, and the stronger one counts, in the order `deleted`, `deletion-begun`, `blocked`, `unblocked`.

A UserLifecycle that is created anew notes `blocked` once more when it is `Deactivated`: with the time the account was disabled where its status has it, otherwise with the time of now.

An entry is in the list only after it was written: compare the time you ask for with the age of the oldest pending entry.

## Settings

| value | default | meaning |
|---|---|---|
| `userLifecycle.accessMark.enabled` | `false` | mark the person's namespaces. Needs `namespaceSelector`, `ownerAnnotation` and `admissionPolicy.enabled`. |
| `userLifecycle.accessMark.namespaceSelector` | `{}` | labels that say which namespaces belong to people at all. Required with the mark; the mark label may not be in it. |
| `userLifecycle.accessMark.ownerAnnotation` | `""` | the annotation whose value is the exact platform username of the owner; it alone decides whose a namespace is. Required with the mark. A selected namespace without it is never marked and is named in `GrantsRemoved` (and one Warning event); it does not keep `GrantsRemoved` from being True by itself, the second look catches bindings that come back there. |
| `userLifecycle.accessMark.label`, `value` | `identity.krateo.io/access`, `none` | the mark. It belongs to the controller alone, which takes it off an `Active` person's namespaces at every pass, whoever set it: to end the access to a namespace for another reason, use a label of your own and let your policies read both. |
| `userLifecycle.accessMark.triggerAnnotation` | `identity.krateo.io/access-rechecked-at` | changed when a binding came back. |
| `userLifecycle.accessMark.administrators` | `groups: [system:masters]` | who else may write the mark (the admission policy). Group names may be full paths (`/platform/admins`). |
| `userLifecycle.admissionPolicy.enabled` | `false` | the native ValidatingAdmissionPolicies, below. |
| `userLifecycle.search` | `labelled` | `labelled`: bindings that carry the user label, and those in `spec.targetNamespaces`. `everywhere`: every RoleBinding and ClusterRoleBinding of the cluster, matched by subject or by label. What is found is deleted. |
| `userLifecycle.providerGroups.enabled` | `false` | take a Deactivated person out of their groups at the identity provider. Needs `groupMemberships.enabled`. |
| `userLifecycle.providerGroups.keep` | `[]` | full paths of groups that are left as they are, with the groups below them; at most 100. |
| `userLifecycle.providerGroups.removedKept` | `720h` | how long each entry of `status.removedGroups` is kept; at least `1h`. |
| `userLifecycle.sharedBindings` | `delete` | `delete`: a binding that names others too is deleted whole, as before (the others lose it). `report`: never touched, named in the status. |
| `userLifecycle.accountMadeAgain` | `report` | an account that is made again under the username of a deactivated person: `report` names it, `deactivate` deactivates it too. [Above](#an-account-that-is-made-again). |
| `userLifecycle.sessionLifetimeSeconds` | `0` | how long a session that is already open can last (the lifetime of authn's certificates), without any margin; `0` is unknown and `status.accessEndsBy` is not written. |
| `userLifecycle.sessionEndMarginSeconds` | `900` | added to the lifetime for a sign-in that was in progress at the disabling and for clock differences; alone it never produces a time. |
| `userLifecycle.accountList.endpoint` | `""` | the https address of the object storage that holds the list of blocked and deleted accounts; empty is off. Needs `region`, `bucket` and `credentials.secretName`. |
| `userLifecycle.accountList.prefix` | `""` | what the names of the entries begin with; give each installation that shares a bucket its own. |
| `userLifecycle.accountList.pathStyle` | `true` | `https://host/bucket`; `false`: `https://bucket.host`. |
| `userLifecycle.accountList.caBundle` | none | a ConfigMap key of the release namespace with a private CA, trusted in addition to the system's. |
| `userLifecycle.membershipOwnerLabel` | `""` | a GroupMembership with this label is waited for and named, never deleted. Empty: every GroupMembership of the person is deleted. |
| `userLifecycle.platformUsername.block` | `false` | block the person's usernames at authn while they are `Deactivated`. Needs `accessRequest` or `people` on (their authn is called). |
| `userLifecycle.platformUsername.retire` | `false` | retire the usernames once the account was deleted, and delete what names the account. Needs `block`, `accountDeletion.afterAccessEnded` or `.afterRequested`, `membershipOwnerLabel` and `namespaceAccountAnnotation`. |
| `userLifecycle.platformUsername.namespaceAccountAnnotation` | `""` | the annotation in which a namespace carries the id of its owner's account. |
| `userLifecycle.platformUsername.crdVerified` | `false` | for a render without a cluster: authn's mapping CRD serves the calls. |

`report` is the safer setting. A controller cannot take one person out of a binding that names several: for every change of a RoleBinding
Kubernetes demands the right to bind that role, so the controller would need the right to bind any role. Deleting needs none of that. An
administrator takes the person out, with their own rights.

### Rights and policies

- With `accountDeletion` and `accountInvitation` on: `delete` on `accountinvitations`, for the one that made the account and was never used. With `accountDeletion` and `accessRequest` on: `delete` on `accessrequests` and `patch` on their status, in their namespace only, for the one that made the account.
- With `platformUsername.retire`: also `delete` on `accessrequests`, `accountinvitations` and `userlifecycles`. At authn: `usernameLookup` and `sessionEnd` with `block`, `usernameRetire` with `retire`.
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
| `False` / `NamespaceOwnerUnproven` | a namespace's owner annotation carries `spec.username`, or its form on the platform, which is not proven to be this person's there, nobody holds that name on the platform (where authn is asked), and the namespace has no access mark. The same while another account, disabled already, has the username of an account that does not exist any more. A name that a local user, another identity or a reservation holds is not spoken of. One Warning event, same name. The controller does not mark it: an administrator sets the access mark label on it, or corrects or removes the annotation. While it is so, the account is not deleted (`accountDeletion`: `Blocked`, `AccessNotEnded`, counted by the held-deletion gauge once the date has passed). A mark set by hand comes off at Active where the annotation is `spec.username` in the platform's form; otherwise it is removed by hand |
| `False` / `MembershipOwned` | a GroupMembership of the person belongs to something else (`userLifecycle.membershipOwnerLabel`), which takes it away; named in the message |
| `False` / `UsernameNotBlocked` | a username of the person is not blocked at authn yet (`status.usernameBlock` says why) |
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
