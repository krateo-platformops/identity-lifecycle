# The people service

Lists the accounts of the identity provider, ends a person's access and lets them come back. It writes `UserLifecycle`
objects; the controller does the work. Off by default (chart: `people`).

Who may: the direct members of one administrators group. Reading needs the cluster's `list`/`get` on `people`
(`identity.krateo.io`), a change `create` on `people/deactivate` or `people/reactivate`, a fresh second factor, and a
token made for this service. A temporary grant of those rights reads only. Nobody changes their own access, a protected
account, a service account, or the last administrator who can sign in. What cannot be checked is refused.

## Routes (under `people.prefix`, default `/identity/v1/people`)

| method and path | answer |
|---|---|
| GET `?search=&state=deactivated&limit=&after=` | `items`, `next`, `complete`, `missing`, `can`, `blocked` |
| GET `/{id}` | one person, with `change`, `lifecycle`, `actions`, `pollAfterSeconds` |
| POST `/{id}/deactivate`, `/{id}/reactivate` | body `{"username", "uid", "generation"}`; 202, or 200 when already so |
| POST `/{id}/request-deletion`, `/{id}/withdraw-deletion` | the same; the first only with `people.accountDeletion.enabled`, see [below](#deleting-an-account) |
| GET `/openapi.json` | the OpenAPI 3.1 document of these routes ([file](../internal/people/openapi.json)); the same sign-in and right as the list |

Each of `items` has `id`, `username`, `platformUsername`, `displayName`, `state`, `stateText` and `kind` (`person`, `protected` or
`service_account`), and, while there is something under way or to be done, `needsPerson`, `code` and, when it is known,
`endsAtLatest`: the values that `change` has in `GET /{id}`. With `state` `ending`, `code` tells rights that are still
being removed from `SessionsRunningOut`: the rights are gone, and open sessions run out by `endsAtLatest`.

`platformUsername`, there and in every answer about one person, is the username authn makes of this one: in lower case,
without the characters a platform username cannot have. `john.doe` and `johndoe` both give `johndoe`, so it is no proof
that the name is this person's.

`GET /{id}` also has `platformUsernameHolder`, always: whose that name is, as authn said at most a minute ago.

| value | the platform username is |
|---|---|
| `person` | this account's: it has signed in with it, or the name is reserved for it |
| `another` | another identity's or a local account's, or a reserved name |
| `nobody` | nobody's: nobody has signed in with it |
| `unknown` | not known: authn gave no answer within two seconds, or an answer that does not settle it |

It is there to be shown. It blocks nothing and is never a refusal: a change asks authn for itself, and so does the controller
before it removes grants, so both go by the same answer. The list does not have
it. authn writes an audit record of its own for every question; a settled answer is kept for a minute, `unknown` is not,
and a change made here is followed by a new question.

`GET /{id}` also has `signIn`, always: `possible`, `none` or `unknown`, whether the account has anything to sign in with.

The list and `GET /{id}` have `accessEndsWithinSeconds` when such a time is known: how long access can last at most,
counted from the moment the account is disabled and its sessions are ended. Connections already open (`exec`, following
logs) are not covered.

`id` is the account's id at the provider. `uid` and `generation` are those of `lifecycle`, left out when there was none:
if they no longer match, the answer is `changed_meanwhile`.

A time that is not known is left out. Never show a time that is not in the answer.

A reading (`GET`) answers within a few seconds when the identity provider does not: with what the records say, `complete`
`false` and the accounts in `missing`, or, for a person no record names, `provider_unavailable`.

## States (`state`, `stateText`)

`active`, `blocked_elsewhere`, `ending`, `ended`, `ended_time_unknown`, `returning`, `returned`, `needs_a_person`,
`several_objects`, `unknown`. `ended` reads "Deactivated; the time for open sessions has passed": the grants are removed too. It does not cover
connections already open (exec, log follow). Coming back restores the account only, no groups or grants.

In `blocked_elsewhere` the page offers `deactivate` (the person still holds grants, and this removes them) and no
`reactivate`: the account is switched on at the identity provider.

`reactivate` is offered while access is still being ended. The removal that is under way finishes all the same: what it
removes stays removed, and the account is enabled after it; the action's `message` says so, and its
`messageCode` (`removed_stays_removed`) is the fixed key a page translates it by; a refused action has `reason` for that. `deactivate` is offered while
a return is running: ending access waits for nothing. While the record is being removed neither is (`changed_meanwhile`).

Two accounts can have one platform username: each is shown, ended and brought back on its own, whatever the record of the
other says. While the access of the one who has the name is ended, the other is not counted as an administrator who can
sign in, and can change nothing here.

`change`: `action`, `running`, `needsPerson`, `askedAt`, `rightsGoneEarliest` (only while ahead), `rightsGoneAt` (only
once true), `endsAtLatest`, `code`, `text`, `left`, `leftTotal`.

### Deleting an account

Off by default (`people.accountDeletion.enabled`). Two more actions: the request has a right of its own (`create` on
`people/request-deletion`), a withdrawal takes the right to end access (`people/deactivate`). Both have the same guards as ending access: the fresh second factor, never oneself, a
protected account or the last administrator, and an audit record before and after.

- **`request-deletion`** sets `spec.state: Deactivated` and `spec.accountDeletionRequested: true` of the person's
  `UserLifecycle`, in one write: access ends and the deletion is requested, or neither. The controller deletes the
  account later, once access has ended. It gives the date; this service never computes one.
- **`withdraw-deletion`** takes the request back. A general period goes on as if nobody had asked: its date is shown again once the controller has worked on the change. The person stays without access; bringing them back is the separate
  action. Once the deletion is recorded in the audit trail it is refused (`deletion_recorded`). It works with the switch off
  too: switching the deletion off stops new requests, and an open one can still be withdrawn.
- **`reactivate`** is refused while a deletion is requested (`deletion_requested`): withdraw first. Once a
  deletion is recorded it is refused with `deletion_recorded`, also when nobody requested it and the general period has run out. Both
  hold with the switch off too.

`accountDeletion` is in each of `items` and in every answer about one person. It is absent when nothing is requested and
nothing is scheduled.

| field | |
|---|---|
| `requested` | `true`: somebody asked for it. `false`: the installation's general period (`userLifecycle.accountDeletion.afterAccessEnded`) |
| `state` | `requested` (no date yet), `waiting`, `held`, `deleting`, `deleted` |
| `dueAt` | the date the controller shows; absent when it is not known. With `held`, the account stays although the date passes |
| `code` | with `held`: why. With `deleted` only `AccountExistsAgain`, see below |
| `text` | a sentence for `state` and `code` |

`code` is the controller's reason (`status.accountDeletion.reason`) or `Paused`: `LinkedToIdentityProvider`, `DeclaredUser`,
`AccountNotDisabledByThisLifecycle`, `AccountEnabled`, `NamesNotSettled`, `InvitationWouldCreateAccount`,
`AccessRequestWouldCreateAccount`, `AccessRequestEnding`, `AccessNotEnded`, `AccountListNotConfirmed`, `AuditRecordNotConfirmed`, `DeleteFailed`, `AuditPlaneOff`,
`NoIdentityProvider`, `DeclaredUsersUnreadable`, `ObjectsUnreadable`, `LinksUnreadable`. Show `text` for one you do not know.

`AccountExistsAgain` with `deleted` says that an account with the id of the deleted one is there again, and that an administrator has
to decide about it. The controller looks for it only with `userLifecycle.platformUsername.retire`; the other reasons in
`status.usernameRetirement` are not about the account, and the page does not show them.

An account that the controller would never delete is refused before anything is written, so the person's access does not
end either: one that is linked to an outside identity provider or held by a user store (`account_linked`), and one that
was switched off at the identity provider and not from here (`disabled_elsewhere`). What can change by itself, such as a
pause or an open invitation, does not refuse the request; the answer shows it as `held`.

`can.requestDeletion` and `can.withdrawDeletion` of the list are always there while the switch is on, `true` or `false`; absent means that
this service does not offer the deletion. With the switch off both are there while somebody's record has a request, and the first is `false`.
In the same way `actions` of one person, read with the switch on, always has at least one of the two, allowed or with a `reason`; with it
off, `withdraw-deletion` is there for a person with an open request. The allowed `request-deletion` has the `messageCode` `ends_access_and_deletes`, the
allowed `withdraw-deletion` `access_stays_ended`.

The allowed `request-deletion` also says beforehand, when it is known:

| field | |
|---|---|
| `delaySeconds` | the shortest time between the request and the deletion, from the controller's setting. It can take longer. When the general period ends sooner, its date counts |
| `retiresUsername` | `true`: the username is retired afterwards, and nobody can use it again. Only in `GET /{id}`, and only when the controller's setting is on and `platformUsernameHolder` is `person`. Otherwise absent |

Once the account is deleted the person is no longer in the list. While the record is still there, `?state=deactivated` and `GET /{id}`
show them with `accountDeletion.state` `deleted`, and a change is refused with `account_gone`. Afterwards `GET /{id}` and both actions
answer 404 `person_not_found`; nothing is written or recorded.

With `userLifecycle.accountDeletion.requestPolicy.enabled` the API server admits a change of
`spec.accountDeletionRequested` only from this service and from the users and groups named there (Kubernetes 1.30 or
later). Creating an object with the field set counts as a change, and so does another username, address or realm while it is
set. With `people.accountDeletion.enabled` off this service may take a request back and make none. Every other change goes through. The policy does not limit who may delete a `UserLifecycle`, which ends the request as well.

The audit actions are `user.deletion_request` and `user.deletion_withdraw`. A request that also ends the person's access
is this one record, not a `user.deactivate` beside it; the controller's records of the change have its uid and generation as
their cause.

### A record without an account

A `UserLifecycle` that asked for the end of access when the identity provider had no account of its username is about
nobody (`status.accountNotFound`, [end of access](end-of-access.md)). An account that has the username now is not the one
it was made for, and the controller leaves it alone (with `userLifecycle.accountMadeAgain: deactivate` it [ends its access too](end-of-access.md#an-account-that-is-made-again), and the record is about it from then on). The page shows such a person as `needs_a_person` with the code
`RecordWithoutAccount`, whether the account is enabled or not, and refuses both actions with `record_without_account`.
Until the record is deleted the account is not counted as an administrator's either, and can change nothing here.

Somebody with rights on the cluster deletes the older record, after making sure that it is not needed any more:

```
kubectl get userlifecycles -o custom-columns=NAME:.metadata.name,USERNAME:.spec.username,NOBODY:.status.accountNotFound.at
kubectl delete userlifecycle <name>
```

That changes nothing at the identity provider, and no grant. An access mark that the record had set on a namespace stays
as well; [take it off by hand](end-of-access.md#switching-the-mark-off) if the namespace is the new account's. From then
on the page shows the account as any other, and its access can be ended.

As long as there is no account of the username the page does not show the record: there is nobody to show.

## Refusals

A Kubernetes `Status`; `details.causes[0]` has `reason` (the code) and `message`. Codes are only ever added: show
`message` for one you do not know. One reason is written differently, as in the groups service: `outcome_unknown` has
the reason `OutcomeUnknown`, and its code is at the start of the `Status`'s own `message`.

| HTTP | codes |
|---|---|
| 400 | `bad_request` |
| 401 | `not_signed_in` |
| 403 | `origin_not_allowed`, `human_required`, `step_up_required`, `group_names_not_full`, `not_administrator`, `own_access`, `account_protected`, `subject_not_a_person` |
| 404 | `person_not_found` |
| 409 | `last_administrator`, `several_objects`, `record_incomplete`, `changed_meanwhile`, `nothing_to_bring_back`, `account_gone`, `record_elsewhere`, `record_other_account`, `record_without_account`, `deletion_requested`, `deletion_recorded`, `account_linked`, `disabled_elsewhere` |
| 429 | `too_many_requests` |
| 503 | `protection_unknown`, `provider_unavailable`, `outcome_unknown` (reason `OutcomeUnknown`), `write_refused` |

`Retry-After` is sent with 429, and with `protection_unknown` and `provider_unavailable` when a time is known. It is never
sent with `outcome_unknown`: the change may have been made. Read the person again before trying.

`write_refused`: the API server answered that it does not take the change, for example because of an admission policy or
because the CRD does not have a field yet. Nothing was written. The service's log says why, without
names and values: the code and the reason, the field paths, the name of the policy, or the field the CRD does not have.

The two ways a check can fail:

| code | when | audit record |
|---|---|---|
| `provider_unavailable` | Keycloak or authn gave no answer: not reached, no answer in time, 429 or 5xx, or the service itself was refused (no token, 401, 403) | none: nobody was refused anything |
| `protection_unknown` | there was an answer and it does not settle whether the change is allowed: the caller is not confirmed, a listed account or group is missing, two accounts match, the answer is incomplete or cannot be read, the records cannot be read, the turn to write is about to end, or the service is shown client secrets | `denied` |

The same codes are in `blocked` and in the refused actions of a reading.

### From a change to what the controller did

The result of a change that was made carries `krateo.audit.object_ref.uid` and `krateo.audit.object_ref.generation` of the
`UserLifecycle` as it was written. The controller's records of the same change (`deactivate.user`, `reactivate.user` and
those of the grants) have the same two values in `krateo.audit.cause_ref.uid` and `krateo.audit.cause_ref.generation`:
join them by both, not by time. The intent, a refusal and an unknown outcome have the uid when it is known, and no
generation.

### Ids in the audit records

A record carries the account's id only when it is a UUID, which every account that Keycloak holds itself has. An account
of an outside directory that is not imported has an id that contains a name (`f:<directory>:<name>`). A change of such an
account works like any other; its records leave the id out and nothing is put in its place. The audit library's check
then reports `krateo.audit.affected_user.uid` as `missing`, or as `incomplete` on a refusal with `state_conflict` or
`protection_unknown`.

The records of a change also name the realm of the account (`krateo.audit.identity_provider.realm`), as it is configured. A refusal before the
person was looked up and a refused read have none.

## For operators

**The service needs Keycloak 26.8.0 or later**, which masks the secrets in a list of clients. As soon as such a list
carries a secret that is neither masked nor a `${vault.…}` reference, the service refuses every change
(`protection_unknown`); reading goes on, with the reason in `blocked`.

The log names what to repair, at start and when it happens, each line at most once a minute:

| line | what to do |
|---|---|
| `Keycloak refused the service's token` | give the client the default client scope `kc-admin-api`, and check its roles |
| `authn's internal port isn't reachable` | admit the service's pods in authn's network rule, below |
| `Keycloak shows this client the secrets of other clients` | update Keycloak to 26.8.0 or later |

The service reads with a client of its own that holds three roles of `realm-management`, and no write role:

| role | why |
|---|---|
| `view-users` | accounts, groups and their members, and whether an account has a way to sign in (no secret data) |
| `view-identity-providers` | whether an outside provider an account is linked to is enabled and signs people in |
| `view-clients` | the clients with service accounts, so that a renamed service account is not taken for a person. It reads the clients' settings, with their secrets masked |

On Keycloak 26.8.2 and later the client also needs the client scope `kc-admin-api`, assigned as a default client
scope. Without it the Admin REST API answers 401 to every call, and the service refuses with `provider_unavailable`
or `protection_unknown`. The scope adds the Admin REST API as the token's audience; it grants no role.

- `identityProvider.allowedAddresses` is required: the chart does not render, and the service does not start, without
  it. It must list the address, realm and client Secret of `people.lifecycle.identityProvider`.
- With `people.enabled` the controller asks authn whose a username is, for every `UserLifecycle` that names an identity
  provider, also one that this service did not write. With `accessRequest.enabled` it asks as it did before, through
  `accessRequest.authn`; `url` and `namespace` must then be the same in `people.authn`, or the render stops. Without it, it
  asks through `people.authn`, and the chart writes its mapping at authn (the username check, nothing else). Nothing else has
  to be set. The controller's log says at the start whether authn is asked; `NamesChecked` of a `UserLifecycle` says what
  came of it.
- authn's internal port admits only the callers its chart lists in `internal.networkPolicy.from`, and the default
  lists the controller, not this service. Both must be admitted. Add this service's pods, keeping the entries already there, or every change
  is refused with `provider_unavailable` where NetworkPolicies are enforced (`instance` is the release name):

  ```yaml
  internal:
    networkPolicy:
      from:
        - podSelector:
            matchLabels:
              app.kubernetes.io/name: identity-lifecycle
              app.kubernetes.io/instance: identity-lifecycle
        - podSelector:
            matchLabels:
              app.kubernetes.io/name: identity-lifecycle-people
              app.kubernetes.io/instance: identity-lifecycle
  ```

- The page says `ended` only with `userLifecycle.search: everywhere` and `userLifecycle.accessMark`
  switched on ([end of access](end-of-access.md)). With the search alone a finished end reads as needing a person
  (this installation does not remove everything); with both off it reads that when access ends is not known.
- `people.administrators.group` is the group exactly as the groups claim of a token has it, with full paths on.
- An administrator whose platform username is not the normal form of the username at the identity provider (renamed
  there later, or shortened) is refused with `not_administrator` although they are in the group.
- Deleting the `UserLifecycle` of a person whose access was ended takes away the page's way to bring them back: the
  account stays switched off until somebody switches it on at the identity provider.
