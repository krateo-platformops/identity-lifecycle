# Log

## 0.39.0

- UserLifecycle: an account that is made again under the username of a deactivated person can be deactivated too: `userLifecycle.accountMadeAgain: deactivate` (new; the default is `report`). It is for an account whose username is the person's while the one that was deactivated does not exist any more: it is disabled, signed out and loses its grants, and it gets a full period of its own before it is deleted. See [end-of-access.md](end-of-access.md#an-account-that-is-made-again).
- UserLifecycle, with every setting: when the deactivated account does not exist any more and another account has its username, the UserLifecycle says so at every pass: `Ready` is `False` with the reason `AccountChanged`, and there is one Warning event, `AccountMadeAgain`.
- UserLifecycle: the condition `UsernameOfAnotherAccount` is new. It is `True` while an account with the username exists that is not the one the deactivation is about, also after that one was renamed or deleted, and says which change of `spec.state` releases it. While that account is enabled the UserLifecycle is not `Ready`, except where the deactivated account was only renamed: its access has ended, so it stays `Ready`. For a new installation `deactivate` is recommended.
- An account of which the identity provider does not say whether it is enabled counts as enabled: it is disabled like any other, and it is not deleted before that.
- `status.accountUsername`, `status.earlierAccounts` and, in `status.usernameBlock.names`, `accountID` and `issuer` are new.
- **Update:** `identity-lifecycle-crds` first, then `identity-lifecycle`. With the default the rendered objects do not change.
- **Going back to 0.38.1:** take `userLifecycle.accountMadeAgain` out of the values (the older chart does not know it), then the release only; the CRDs stay. The older release goes on with the account that `status.accountID` names. It does not read `status.earlierAccounts`, so a username that is blocked at authn for an earlier account stays blocked when the person is `Active` again, until an administrator lifts it there.

## 0.38.0

- UserLifecycle: `spec.deletedAccountID` (new, optional) names the id of an account that the identity provider does not have any more. With `userLifecycle.platformUsername.retire` the controller then ends what is left of the access and lets authn retire the username: only the name is kept, and nobody gets it. Nothing is done while an account with that id exists, while another account has the username, or while authn holds no proof that the username is this id's (authn keeps one with `people.keepOwner`); `status.usernameRetirement` says why. Without the field everything is as before. See [end-of-access.md](end-of-access.md).
- The field can be set only while the state is `Deactivated`, and is not changed or taken out after that (two new rules in the CRD of UserLifecycle).
- `userLifecycle.accountDeletion.requestPolicy` covers the field too: with the policy on only its `users` and `groups` write it, and not the people service. The controller acts on the field only with that policy on; `retire` itself does not need it.
- People service: a UserLifecycle with the field is about that account. Somebody else with the same username is not shown as ended by it, and it cannot be changed from their page.
- Update: `identity-lifecycle-crds` first, then `identity-lifecycle`. Way back: delete the UserLifecycles with the field first; a controller without it takes them for an ordinary deactivation of the username.

## 0.37.0

- Groups service: the changes of one group are made one after the other, in every copy of the service. A change that does not get its turn within 15 s is refused with 503 `provider_unavailable` and `Retry-After`. Reads do not wait. A deletion reads the people once more right before it: somebody who came into the group past the service meanwhile is a 409 `people_changed`. Routes, codes and answers are as before. See [groups.md](groups.md#one-change-after-the-other).
- People service: `GET <people.prefix>/openapi.json` serves its OpenAPI 3.1 document, with the same sign-in and right as the list of people. The request for the deletion of an account is in it only where it is offered. No new setting, and no change to what the other routes answer.
- UserLifecycle: `userLifecycle.accountList` (new, off by default): the controller can keep a list of blocked and deleted accounts in object storage (the S3 interface, any provider): one object per entry, never overwritten, with the account's id, the realm, what happened and when; no name and no address. A block never waits for the storage; an account is deleted only after the entry that says so is confirmed (`AccountListNotConfirmed`). `status.accountList` (new) lists the entries that are not written yet; gauges and a fixed log line serve an alert. The subcommand `account-list` of the controller's binary (new) reads the list with a login of its own and prints the state of each account. See [end-of-access.md](end-of-access.md#a-list-of-blocked-and-deleted-accounts).
- Identity provider events reader: `eventsReader.adminEvents.enabled` (new, off by default) also writes the realms' admin events to the audit trail: what an administrator changes in the provider's console and what a program changes through its admin API. Who, when, what kind and the ids of the person and the group; never the content of the change. They have a position of their own, so the switch can be turned on later than the reader, and the first start reads what the provider still holds (`maxAgeDays`). No new right in the cluster or at the provider. See [identity-provider-events.md](identity-provider-events.md#changes-made-by-administrators).
- `eventsReader.adminEvents.programs` (new, empty): the programs that change things, each by the provider's ids of its client and its account. A listed program is recorded as a program; for everybody else the record says that the kind of the actor is not known.
- `eventsReader.adminEvents.administrationRealm` (`master`), `.maxLookups` (2000) and `.keptDays` (1), new: whose administrators can act in every realm, how many questions one read asks the provider, and how young a stored event must be for its absence to count as cleared.
- Identity provider events reader: a session that an administrator opens as another person (`IMPERSONATE`) is recorded as `idp.account.impersonated`, and what happens later in that session names the administrator. The realm should store that type; it is not required. This comes with the update, with or without `adminEvents`.
- Identity provider events reader: an account is recorded as a program's only when it is on the list above.
- Identity provider events reader: the waiting for accounts and groups that the provider cannot tell about (an error, a refusal or no answer within a minute) has a limit, sign-ins included: 10 minutes for the first one, a minute for each other one within an hour after that. Then the record is written without the name. So 1,000 different failing accounts hold the reader up for about 17 hours (34 if every try takes its full minute). New metric `identity_provider_events_lookups_given_up_total`. A provider that does not answer at all is waited for without a limit.
- Identity provider events reader: the log no longer names the address of a question whose connection failed; it held the account's id.
- The position keeps up to 10,000 event ids for the ordinary events and, apart from them, 5,000 for the admin events; the realms share each.
- New metrics `identity_provider_admin_events_*`, only with the switch on. They also show whether a realm stores its events and whether stored admin events were cleared.
- Audit library 0.39.0.
- **Update:** what reads the audit trail first, then the CRDs chart, then the release. With `userLifecycle.accountList` and `eventsReader.adminEvents` off, the rendered objects change only where `groups.enabled` is on.
- **Update**, with `groups.enabled`: the chart makes 16 Leases (`<name>-groups-changes-00` to `-15`) and a Role that lets the groups service `get` and `update` them, by name. Its pod has 140 s to stop instead of 100. No new value. Whoever installs the chart must be allowed to create Leases in the release's namespace, and to give that right.
- **Going back to 0.36.0:** take `userLifecycle.accountList` and `eventsReader.adminEvents` out of the values (the older chart does not know them), then the release only. The CRDs stay. The groups service's Leases and Role go with the release. The position of the admin events stays in its object; the older reader leaves it alone, and a later update goes on from there.

## 0.36.0

- People service: the deletion of a person's account can be requested and withdrawn (`people.accountDeletion.enabled`, new, off by default). A request ends the person's access in the same step and sets `spec.accountDeletionRequested` of the `UserLifecycle`; the controller deletes the account later. A withdrawal leaves the person without access. While a request is open the person cannot be brought back. Accounts linked to an outside identity provider are refused. The request has a right of its own for the administrators group; a withdrawal takes the right to end access, and stays possible for an open request when the switch is off. The answers show whether a deletion is requested, its date and what holds it back. See [people.md](people.md#deleting-an-account).
- `userLifecycle.accountDeletion.requestPolicy` (new, off by default): the API server admits a change of `spec.accountDeletionRequested` only from the people service and the names listed (a ValidatingAdmissionPolicy, Kubernetes 1.30 or later).
- People service: once the deletion of an account is recorded (`userLifecycle.accountDeletion.afterAccessEnded` too), bringing the person back is refused with the new code `deletion_recorded`.
- People service: a change that the API server refuses is answered with the new code `write_refused` (503) instead of `outcome_unknown`: nothing was written. A field the CRD does not know is such a refusal.
- AccountInvitation: `accountInvitation.retention.after` (new, off by default) deletes invitations that long after their creation, or once the mailed link is used or has expired, if that is later. Of a person who signed in, and of an account with any sign of use, only the invitation goes; otherwise it is withdrawn, and its account is deleted. The dates are in the new `status.retention`, what holds a deletion back in the condition `RetentionBlocked`. The record of the deletion is accepted by the audit trail first. With the period off nothing changes. See the README, "Deleting invitations after a period".
- UserLifecycle: `userLifecycle.platformUsername.block` (new, off by default): when the access of a person ends their usernames are blocked at authn, and the block is lifted when they are `Active` again. `GrantsRemoved` waits for it (`UsernameNotBlocked`); `status.usernameBlock` (new) lists the usernames. A username that authn had blocked before is left blocked and named. See [end-of-access.md](end-of-access.md#usernames-at-authn).
- UserLifecycle: `userLifecycle.platformUsername.retire` (new, off by default): authn can retire a username: only the name is kept, and nobody gets it. Once the account was deleted its usernames are retired, then the access requests, invitations and group memberships about it are deleted, and the UserLifecycle last. `status.usernameRetirement` (new) says how far it is and what it waits for.
- UserLifecycle, with `block` on: an account that the identity provider does not disable does not hold the block back, and until the account is deleted a blocked username is asked for again within an hour of the controller's start and then every six hours (`UsernameBlockedAgain` when authn did not have the block any more).
- UserLifecycle, with `retire` on: while an account with the id of the deleted one exists again, nothing is retired or deleted (`AccountExistsAgain`); it is kept disabled, and an administrator decides.
- UserLifecycle: `userLifecycle.membershipOwnerLabel` (new, empty by default): a GroupMembership with this label is taken away by what it belongs to: the end of access names it and waits for it (`MembershipOwned`) instead of deleting it.
- UserLifecycle: `userLifecycle.accountDeletion.afterRequested` (new, empty = off, at least 24h): the account of a person with `spec.accountDeletionRequested` (new) is deleted that long after the request was seen on a person whose access has ended, with or without `afterAccessEnded`; the earlier date counts. The request can be taken back until the deletion is recorded; the API server refuses it on a person who is `Active`. `status.accountDeletion.requestedAt` and `.countsFrom` (new) say when it was seen and which date counts.
- UserLifecycle, with `accountDeletion` on: an invitation that made the account and was never used does not hold the deletion back: its object is deleted right before the account, and it ends without a withdrawal. With `accountInvitation` on too, the controller's role gets `delete` on `accountinvitations` for it.
- UserLifecycle, with `accountDeletion` on: an approved access request that made the account and whose person never signed in does not hold the deletion back either: it is cleaned up and deleted first, as its retention does it, also when the retention is off (`AccessRequestEnding` while it is waited for).
- For an installation that already has `accountDeletion` on, the rendered objects change only in these rights: `delete` on `accountinvitations` with `accountInvitation` on, and, with `accessRequest` on and its retention off, `delete` on `accessrequests` and `patch` on their status in their namespace.
- What would make an object again after its deletion is told in one way: any `app.kubernetes.io/managed-by` (unless it names `krateo`, which only says that it was created through the platform), a mark of Helm, Argo CD or Flux, or a controlling object. Such an invitation is not deleted after its period, and nothing of the kind is deleted with an account (`DeclaredElsewhere`).
- A username that authn has retired holds no end of access back: nobody can sign in with it.
- Audit: `authn.session.end` and `authn.session.unblock` for each block and its lifting, `accessrequest.retention_delete`, `accountinvitation.retention_delete`, `userlifecycle.retention_delete` and `revoke.identity` for what is deleted with an account, each announced by a confirmed record first. The records of ending and restoring access, of an account's deletion and of the people service's changes name the account by its id and its realm (`krateo.audit.identity_provider.realm`, new).
- Audit library 0.38.0. Update what reads and collects the audit records to a version that knows 0.38.0 first, the collector before the rest: an older one takes the new actions (`user.deletion_request`, `user.deletion_withdraw`, `accountinvitation.retention_delete`, `userlifecycle.retention_delete`), the account's id and its realm for a mistake. The records are written all the same.
- **Update:** the collector and the readers of the audit records first (audit library 0.38.0, above), then the CRDs chart, then the release: the people service has the API server refuse a field the CRD does not know. `userLifecycle.platformUsername.block` and `.retire` need authn 0.123.0 or later, with its CRDs chart first. `people.accountDeletion.enabled` needs `userLifecycle.accountDeletion.afterRequested`. New rights, each only with its switch:
  - either period of `userLifecycle.accountDeletion`: the controller may `delete` `accountinvitations` in the whole cluster (with `accountInvitation` on) and, in the namespace of the access requests, `delete` `accessrequests` and `patch` their status (with `accessRequest` on; it has both already where a retention of the requests is on). `afterRequested` alone also brings what `afterAccessEnded` had before: reading the declared accounts, the invitations and the access requests in the whole cluster.
  - `accountInvitation.retention.after`: the controller may `delete` `accountinvitations` in the whole cluster.
  - `userLifecycle.platformUsername.retire`: the controller may `delete` `accessrequests`, `accountinvitations` and `userlifecycles` in the whole cluster, and may retire usernames at authn (`usernameRetire`).
  - `userLifecycle.platformUsername.block`: the controller may look usernames up at authn and end their sessions, which includes the block (`usernameLookup`, `sessionEnd`).
  - `people.accountDeletion.enabled`: the administrators' group may `create` `people/request-deletion`.
- **Going back to 0.35.0:** switch `userLifecycle.platformUsername.retire` off; set `.block` off only when `status.usernameBlock` is empty for everybody who may be `Active` again. Take the keys the older chart does not know out of the values: `people.accountDeletion`, `userLifecycle.accountDeletion.requestPolicy`, `userLifecycle.accountDeletion.afterRequested`, `userLifecycle.platformUsername`, `userLifecycle.membershipOwnerLabel` and `accountInvitation.retention`. Then the release only; the CRDs stay.

## 0.35.0

- People service (`people`, new, off by default): for the members of one administrators group, it lists the accounts of the identity provider with what is known about each person's access, ends a person's access and lets them come back, by writing `UserLifecycle` objects that the controller carries out. A change needs a fresh second factor and writes an audit record before and after; without the audit plane it makes none. It runs as one pod with its own ServiceAccount and a read-only client of the identity provider; it needs authn 0.97.0 or later and `identityProvider.allowedAddresses`. See [people.md](people.md).
- With the people service on, the controller asks authn whose a username is, also with `accessRequest` off: it then uses `people.authn`, and the chart writes its mapping at authn. With both on, `accessRequest.authn` and `people.authn` must name the same address and namespace. With `people` off nothing changes.
- UserLifecycle: `status.grantsRemovedNotBefore` (new) is the earliest time the removal of the grants can be confirmed, set while the account is disabled. The CRDs chart goes first.
- With the people service on, delete a `UserLifecycle` that has `status.accountNotFound` once an account has its username: until then the page shows that account as needing a person and changes nothing for it. See [people.md](people.md#a-record-without-an-account).
- Audit library 0.37.0.
- **Going back to 0.34.1:** leave `people` out of the values (the older chart does not know it), then the release only; the CRDs and the records stay.

## 0.34.2

- Groups service: the changes of one group are made one after the other, in every copy of the service. A change that does not get its turn within 15 s is refused with 503 `provider_unavailable` and `Retry-After`. Reads do not wait. A deletion reads the people once more right before it: somebody who came into the group past the service meanwhile is a 409 `people_changed`. Routes, codes and answers are as before. See [groups.md](groups.md#one-change-after-the-other).
- **Update**, with `groups.enabled`: the chart makes 16 Leases (`<name>-groups-changes-00` to `-15`) and a Role that lets the groups service `get` and `update` them, by name. Its pod has 140 s to stop instead of 100. No new value. Whoever installs the chart must be allowed to create Leases in the release's namespace, and to give that right.
- **Going back to 0.34.1:** the release only; the Leases and the Role go with it.

## 0.34.1

- Groups service: a group without a description has `"description": ""` in the answers, so a page can offer to write one. The key is left out only when the identity provider keeps no descriptions.
- **Update:** the release only. **Going back to 0.34.0:** the release only.

## 0.34.0

- UserLifecycle: a deactivation that finds no account of `spec.username` at the identity provider notes it in the new `status.accountNotFound`. An account that has the username later is neither disabled nor de-provisioned, and `NamesChecked` is `False`, reason `AccountChanged`: make a new UserLifecycle if that account is meant. A failed look at the provider notes nothing, and a corrected username or realm is looked up anew. See docs/end-of-access.md.
- UserLifecycle: authn is asked anew right before an access mark is set, as before a deletion. When it does not answer, the names it confirmed for the account within the last hour are marked.
- **Update:** the CRDs chart first, then the release. A status without the field is read by its conditions: where `NamesChecked` says that there was no account, that holds. **Going back to 0.33.1:** delete the UserLifecycles that have `status.accountNotFound`, then the release only; the CRDs stay.

## 0.33.1

- Text fields are checked and quoted: the templates quote them, and a list or map that cannot be written as YAML unchanged stops the render, naming its key. The keys and values of `userLifecycle.accessMark.namespaceSelector` must be label keys and label values. The rendered objects are unchanged. No new setting and no CRD change.

## 0.33.0

- `groupMemberships.writers` (new, off by default): installations can limit who may add people to chosen groups. Each writer has a list of the groups it may name in a GroupMembership; the API server checks it (a ValidatingAdmissionPolicy, Kubernetes 1.30 or later). `mode: report` warns and records, `mode: refuse` refuses. Objects that exist stay valid. See the README, "Who may name which group".
- The CRDs are unchanged.

## 0.32.0

- More time to stop: the controller's pod has 60 s, the groups service's pod 100 s. What runs ends first, then the waiting audit records are sent (up to 15 s).
- The groups service uses the audit library's export queue, as the controller and the events reader do.
- The last line of the log is `audit: stopped`, with `notSentAtStop`, the number of audit records the stop could not send any more, and `notSentSinceStart`.
- The lines of the audit queue have the format of all other lines.
- Audit library 0.36.0. No new setting and no CRD change.

## 0.31.1

- The two web interfaces that browser pages call are described by OpenAPI 3.1 documents, which the services serve themselves: the access-request intake at `GET /request-access/api/v1/openapi.json` (no sign-in) and the groups service at `GET <groups.prefix>/openapi.json` (the same sign-in and rights as the list of groups). `info.version` is the program's version. No new setting, and no change to what the other routes answer. Tests compare each document with the routes, the Go types of the bodies and the handlers' real answers, and CI checks that both are valid OpenAPI 3.1.
- A released image knows its version: `service.version` of the spans and audit records and `info.version` of the two documents. `/bin/manager version` prints it.

## 0.31.0

- **Update:** the CRDs chart first, then the release. **Going back to 0.30.1:** take the keys that are new in 0.31.0 out of your values first (`identityProvider.allowedAddresses`, `identityProvider.ownNamespaceSecretOnly`, `usernames`, `controller.globalReconcileRate`, `userLifecycle.providerGroups`), because the values schema of 0.30.1 does not know them and refuses the upgrade; then the release, with your values file and without `--reuse-values` (which would carry the defaults of 0.31.0 over as well). The CRDs stay at 0.31.0. With `userLifecycle.providerGroups` on, save `status.removedGroups` first: 0.30.1 drops it (docs/end-of-access.md).
- GroupMembership: a membership counts as not in effect only when the person or the group was not found, or the account under the name is another one; every other leave is asked for and recorded, unless another GroupMembership that is a Member declares the same membership, which then stays.
- Times in a status that say when the audit trail accepted a record are taken when it has accepted it.
- UserLifecycle, state `Active` from its start: an account that is disabled is not enabled, and the condition `AccountEnabled` says so (`False`/`AccountDisabled`, `False`/`UserNotFound` for no account, `Unknown`/`AccountNotRead` while it cannot be read).
- Invitations and access requests, where names are not reserved: the message of a `NameUnavailable` for a claimed username says that another account holds it or that it was reserved for this object while reserving names was switched on.
- `identityProvider.ownNamespaceSecretOnly` (new, off by default): a GroupMembership (bare group name) and an AgentRegistrationCleanup use a client Secret of their own namespace only; another one is refused before anything is read, with Ready `False`, reason `SecretNamespaceNotAllowed`.
- UserLifecycle: `GrantsRemoved` is `False`, reason `NamespaceOwnerUnproven`, with one Warning event, while a namespace without the access mark carries `spec.username`, or its form on the platform, as its owner and that name is not proven to be the person's there and, where authn is asked, nobody holds it. After the upgrade look at `GrantsRemoved` of Deactivated people: `False` with reason `NamespaceOwnerUnproven` means a namespace carries the person's name as its owner and has no access mark; the message says what to do.
- `usernames.refusedPrefixes` and `usernames.refusedParts` (new, empty by default): names no new account may have. A prefix refuses a name that starts with it, a part one that contains it; plain text of a-z, 0-9 and `-`, at most 32 entries of 56 characters each, compared with `usernames.Bounded(name, 56)`, the label made of the name, not with the name as typed (`anna--t` has a label that contains `-t-`). The intake's name check, the confirmation of a name, the approval of a request and the creation of an invited account answer as for a reserved name (rule `reserved`, reason `InvalidUsername`). The lists apply to names nobody holds: an account, its memberships and its lifecycle are not touched. An account that is asked for again (0.30.1) is not replaced when a list names it: nothing is disabled or deleted, `NotReplaced` with cause `NameUnavailable`; a replacement that has already disabled the account is finished. Finish or withdraw open invitations with such names before you set them. `hack/count-refused-names.sh` counts what the lists name among the objects that exist. Empty, nothing changes.

- `identityProvider.allowedAddresses` (new, empty by default): the controller uses only the listed identity provider addresses for a UserLifecycle, a GroupMembership (bare group name) and an AgentRegistrationCleanup, each with the client Secret its entry names (`baseURL`, optional `realm`, `secretRef` with `namespace`, `name` and optionally `key`, optional `insecureAllowed`). Addresses are compared by scheme, host (without case), port (the default one filled in) and path (without its trailing slash); a base URL with user info, a query or a fragment matches nothing; http only where the entry says http. An object that asks for something not listed has Ready False, reason `IdentityProviderAddressNotAllowed`, one Warning event, and nothing is read or sent for it: **for a Deactivated UserLifecycle the end of access is not carried out**, and its status says so (`GrantsRemoved` False with the same reason, phase `Deprovisioning`). A planned date of the account's deletion is removed meanwhile; once the deletion is recorded or made the status stays as it is beside Ready, and a recorded one is finished when the address is listed. List every address and Secret in use before setting it. It grants no right to read a Secret. Addresses that the chart sets itself are not concerned. Empty, nothing changes.

- `controller.globalReconcileRate` (new, default 30) is how many passes a second all controllers together may start. The wait after an error is per object, from 1s, doubling up to 1m. provider-runtime v1.38.0.
- Groups service, audit: a read that is refused (the list, a group, the people of a group) is recorded as `group.read`, a result with outcome `denied` and the denial reason (`not_administrator`, `human_required` or `step_up_required`), at most 10 per person and group in an hour; a read that is answered leaves no record.

- Audit: the record of the decision of an access request is a `result` with a request id that `status.audit.decisionRequestId` holds before the record is written, so a record written again carries the same id. New optional fields `status.audit.decisionRequestId` and `decisionRequestDecidedAt`; the CRDs chart goes first (without the fields a repeat has another id).

- `status.removedGroups` of a UserLifecycle (with `userLifecycle.providerGroups` on): the groups the account is a direct member of are noted and stored before anything removes them, with `state` `Kept`, `NotKept` or `Expired`. While that cannot be done, membership objects and groups are left for at most 2 minutes from the disabling. `userLifecycle.providerGroups.removedKept` (new, default `720h`) is how long each entry is kept. Adding a person at the groups service takes an optional `personId` (409 `person_changed`) and answers a member with `alreadyMember: true`, with no write and no record. The CRDs chart goes first.
- `userLifecycle.providerGroups` (new, off by default; needs `groupMemberships.enabled`): a Deactivated person is also taken out of the groups of the identity provider they are a direct member of, except those in `providerGroups.keep` (with the groups below them) and those a GroupMembership or a membership object of keycloak-config-kog still declares. The condition `ProviderGroupsRemoved` and `status.remainingProviderGroups` say what is left; the person is not `Deprovisioned` while a group is still to be left. Removals are recorded as `membership.leave`. With it on, the groups service refuses to add a disabled person (409 `person_disabled`) and lists them with `disabled: true`. Off, nothing changes. Switching it on also takes people who are Deactivated already out of the groups they are still in, and those are not noted: write them down first. The CRDs chart goes first. See [docs/end-of-access.md](docs/end-of-access.md).

- Error messages are shorter and uniform: the condition, the event and the log of a failed pass show one public text for an error. An error of the Kubernetes API is shown by its code and reason (for example `403 Forbidden`); an error that this chart does not word itself is shown by its Go type. The controllers word their own errors in fixed words: a text names no object, group, user or file. The object is the one the condition, event or log line belongs to; other names that help (a namespace, another GroupMembership) are in log lines. Where a person has to act, the controller's own condition still names the thing: an ambiguous group name with the paths that have it, the client secret reference or file without a value, the CA bundle file, a membership object of the same name, a tenant plans or trial ledger ConfigMap, the admission policy.

## 0.30.1

- Invitations and access requests: an account gets one set-password email. When it is asked for again (`access.krateo.io/resend`, confirmed by `access.krateo.io/resend-confirmed` with the same value), the account that nobody has signed in to is replaced by a new one, and the new email belongs to the new account. After a server error from the identity provider the account is replaced by itself, at most 5 times per object; a refused email (4xx) is tried again on the same account; when it is not known whether an email went out, the controller waits for the resend annotation. New optional status fields `mailAttempt`, `replacement`, `automaticReplacements`, `resendEffect`, `notReplacedCause` and `accountDisabled` (no values key, no new right; the CRDs chart must be upgraded before the controller). Nothing is replaced unless authn shows that the person has not signed in and that a new account could have the name. An invitation that was at its first email during the upgrade, with `status.failures` above 0, is treated as one whose email may have gone out. Before going back to 0.30.0, let replacements finish (no object with `status.replacement`): the older controller does not finish one. Go back with the release first, then the CRDs chart. See the README, "One account, one email".

## 0.30.0

- AccessRequest: a request nobody decides can expire (`accessRequest.retention.undecidedAfter`, new, default `""` = off, at least 1m). `status.undecidedExpiresAt` shows the date, never earlier than 24 hours after it was first shown. A decision wins until the expiry is locked (`status.expiry`); from then on a change of `spec.decision` is refused. The record `accessrequest.expire` is accepted by the audit trail first, then the CRM copy is cleaned up as after a rejection, and the request is deleted. No mail is sent. README: "Retention of decided requests".

- UserLifecycle: the disabled account can be deleted at the identity provider some time after access ended (`userLifecycle.accountDeletion.afterAccessEnded`, new, default `""` = off, at least 24h; needs `accessMark.enabled`, `search: everywhere`, `sessionLifetimeSeconds` above zero and the audit plane). `status.accountDeletion` shows the date at least 24 hours before and says why a deletion is held back; `spec.accountDeletionPaused: true` stops it. The account is deleted by its id, after the record `user.delete` (intent) was accepted. An account linked to an outside identity provider is not deleted. New metrics `krateo.identity.deletion.held` and `krateo.identity.deletion.held.oldest_age_seconds`. README: "Deleting the account after access ended".

- Tests: a person with two GroupMemberships in one namespace, for two top-level groups given as full paths, loses both when deactivated (by username with the label, and by account id without it); a second person with the same two groups keeps both, and deleting one membership leaves the other untouched. No change in the controllers.

- GroupMembership: the form of `spec.group` can be changed, a group given by its bare name to its path and the path back to its last part. The API server accepts exactly two changes of `spec.group`: from a value without a leading `/` to the value of the same membership's `status.groupPath` (`identityProvider.baseURL`, `clientID` and `clientSecretRef` may be removed in the same update), and from the path held in `status.groupPath` to its last part (the three fields must be given again). Every other change (to another path, to another name, while `status.groupPath` is empty) stays refused. The rule is on the whole object, so the CRDs chart goes first; `spec.group` and `status.groupPath` now have `maxLength: 1024`. The controller sees no difference: the provider's object keeps its path, nothing is made, deleted, joined or left. The change in either direction needs the CRDs chart of this release, so set a chart back before the controller.

- Audit: the GroupMembership an invitation or an access request creates, and the ones an invitation's withdrawal deletes, are recorded (`membership.request` and `membership.withdraw`, with the GroupMembership in `object_ref` as the API server answered it and the invitation or request in `cause_ref`), so that the trail can be joined by uid from the invitation or request to the GroupMembership and on to the GroupMembership controller's own records. A refused write is recorded too; one that finds the object there, or already gone, sends no record and is counted as excluded (`already_applied`). The texts are `membership object created`, `membership object creation failed`, `membership object deleted` and `membership object deletion failed`. No new setting; the records are written when the audit plane is on.

- Audit (library v0.35.0): `membership.request` and `membership.withdraw` come from the library's own constants and carry the origin (`invitation` or `access_request`, with the group, resource and uid of the object, and the invitation's name and namespace only for an invitation) and, when the write failed, `error.type` (`delegated_refused`, `rate_limited`, `delegated_failed`, `transport`, `no_answer` or `other`, never the error's text). `membership.join` and `membership.leave` carry the origin of the GroupMembership, believed only after the invitation or request it names is read and fits; otherwise the key is left out and the record names the gap (`membership_origin`). A group that is not a full path is handed over as it is: the record names the gap (`membership_group`) instead of saying nothing. A `membership.leave` names the gap `acted_by_name` (who caused the end is not known to the controller).

- Audit: the controller and the identity provider events reader send their records through the library's export queue (the exporter's own repeats are off). A receiver that is away or slow loses nothing; what cannot be kept is counted (`krateo.audit.queue.not_sent`) and the controller writes an `audit.gap` record; the reader writes none (it reads the events again). Limits: 16 MiB / 20,000 records (controller, memory limit 128Mi) and 32 MiB / 50,000 (reader, 256Mi); shutdown gets 20 s and 10 s. A record that waits in the queue is not handed over a second time, however often its step is tried: after an outage it arrives once.

- Audit (library v0.35.0): a `membership.join` or `membership.leave` whose group is not a path hands `spec.group` over as it is; the library leaves `krateo.audit.membership.group` out and the record names the gap (`membership_group`).

- `userLifecycle.accessMark.administrators.groups`: group names may be full paths (`/platform/admins`), also with a space; a double quote, a backslash or a control character is still refused. The values reach the admission policy as quoted strings only; names that were accepted before render byte for byte as before.

- The service now writes the text of each consent record (`text`, declared and checked since the release before): the intake takes it from the catalog together with the SHA-256, so a request keeps the text it was shown even when the version is later removed from the catalog. Records with a text need 0.29.0 or later; go back from 0.30.0 only to 0.29.0.

- CRM (HubSpot), a person who ticked the newsletter, refused or accepted, when the setting for the decision removes contacts (archive or erase; with `keep` nothing of this applies and the contact stays as it is, only our own `krateo_demo_*` properties emptied): the contact is no longer removed by the cleanup but KEPT as a subscriber (new cleanup result `keptsubscriber` in `status.crm.retentionResult`). Its `krateo_demo_*` properties are emptied, and so are company, country and phone where they still hold what the request sent; name and address stay. A new kind `CRMSubscriber` (one per contact, in the controller's namespace, no name and no address in it) makes a watcher read the contact once every `accessRequest.crm.subscribers.lookEvery` (new, default 24h, at least 1h) and remove it by id after the person has unsubscribed (archive or erase, as the setting says; intent audited first). The watching ends without removal when the contact became more than ours (an approved or active request, a lifecycle stage beyond lead, deals). An approved request ends it too. The Role gains the new kind's rights, only with retention and the CRM copy on; the CRDs chart must be upgraded first, and a way back from 0.30.0 goes only to 0.29.0 (with the CRDs of 0.30.0 kept). A removal setting `keep` watches nothing. See the README.

- CRM (HubSpot), the setting `erase` after a rejection, a refused person who ticked the newsletter: the contact is not kept with its fields emptied but **erased permanently and made again** with first name, last name and address only (the form must accept these alone), and the address is subscribed again, only when HubSpot reads no entry for it. What somebody added to such a contact by hand goes with it. New cleanup result `recreated`, `status.crm.recreatePhase`, `recreateOldContactId` and `recreateNewContactId` are now written, and a `CRMSubscriber` has `spec.consent` (the proof of the newsletter tick: version, SHA-256, text, time) and `status.recreate` (a phase that mutes the watcher while the sequence runs, the time the form was about to be sent, the marketing status of the new contact), the result `recreated` and a PHASE column. The watcher's writes now carry the resource version, so that its announcement of a removal and the sequence's claim never both win. The sequence starts only for a contact that is ours and subscribed: an access value of approved or active, a lifecycle stage beyond lead or a deal makes it more than ours, while the value `rejected` (the refusal's own marker) does not count; another request with the same address that is not refused, no verified newsletter text (looked for in the request's tick, the old contact's object, the configured text) and an unsubscribed person mean no sequence, and the cleanup ends the ordinary way in the same pass. A contact at the address that the form did not make is not watched and the cleanup says `erased`. With `archive` or `keep` nothing changes. See the README.

- The newsletter consent and its withdrawal are written to the audit: `consent.record` once, right after a request that ticked the newsletter is created, and `consent.withdraw` when the watcher acted on an unsubscribe. A request or a watching object with no recorded text version and time writes none. Needs the audit library from v0.35.0.

## 0.29.0

- Consent records can carry their text (`text`, optional, at most 4096 characters): this release declares it, keeps it and checks it; the service doesn't write it yet. The CRM copy checks a record's text against its SHA-256 and, while the catalog still lists the version, against the catalog too; once the version is no longer listed, the record's own text is the text that is sent. A record without a text behaves as before (a missing version holds the copy, with the condition `CRMSynced=False`). The render refuses a catalog whose rendered ConfigMap would be larger than 1 MiB. The texts are checked before the CRM is asked anything: a request whose copy is held makes no call to the CRM, the look-up before the copy included, and both follow as soon as the text can be resolved.

- CRM cleanup of a request: three fields of `status.crm` are declared and understood, and none is written by this release: `recreatePhase`, `recreateOldContactId` and `recreateNewContactId`, and the cleanup result `recreated`. A request whose `status.crm.recreatePhase` is set is kept (retention does not delete it, a deletion by hand waits with its finalizer, the condition says why) and its contact is not touched. Nothing sets the field yet: a later release writes it.

- GroupMembership: a membership by account id that has no `spec.accountId` any more can have it put back, and only the same id. The API server accepts adding `spec.accountId` to an existing membership only when it has neither `spec.username` nor `spec.accountId` and the new value equals its own `status.userId`; everything else about `accountId` stays refused (added to a membership by name, changed, removed, another id, no id in the status). The rule is on the whole object, so the CRDs chart goes first; `status.userId` now has `maxLength: 255`. A membership in that state stays a Member and its Ready condition says `AccountIDMissing` and how to put the id back. README: "Going back to a version that does not know `spec.accountId`".

## 0.28.0

- UserLifecycle: `status.notedUsernames`, new: the usernames noted for the person during a deactivation (every name authn confirms at a pass, up to 64, none taken out before the person is active again). `status.platformUsernames` stays what authn confirmed at the last pass that determined the names. The access mark is taken off under the noted usernames as well as under the confirmed ones. The CRD must be updated before the controller (the chart `identity-lifecycle-crds` first). An earlier version does not keep the field; after the next upgrade it is filled again from `status.platformUsernames`.

- Groups: docs/groups.md and the comments in the values say which route a change needs.

## 0.27.0

- TLS for internal connections, an option: `identityProvider.caBundle` (a ConfigMap and a key, default empty) is a private CA for every call to
  Keycloak (all controllers, the groups service and the events reader), trusted in addition to the system roots and re-read at every call. It applies to `https://`
  addresses without `insecure` only: an object (or a realm of `eventsReader.realms`) whose own address is `http://` or has `insecure: true` works as before. The chart refuses the bundle
  together with a non-https `accessRequest.keycloak.url` or `groups.keycloak.url`, or with `accessRequest.keycloak.insecure`. With the default the render
  and the calls are the same as before. Order: bundle on, addresses to https one by one, then the http listener off in Keycloak.

- BREAKING, CRM (HubSpot): `contactRemoval` with `erase` needs `newsletterSubscriptionTypeId`; the render refuses it without (a setting that was accepted before is refused now), and the controller refuses to start with it.

- The 409 sentence for a changed consent text no longer says "consent": it says "text", because the first tick may be a notice.

## 0.26.0

- New, off by default: `identity-lifecycle events`, a reader that writes the identity provider's own stored events (Keycloak's user
  events: sign-ins and their failures, sign-outs, credential, address and profile changes, reset requests, outside providers linked and unlinked, accounts created) as audit records with
  the event's own time (`eventsReader.*`, docs/identity-provider-events.md). It needs the audit library v0.32.0 (this release raises the
  controller's from v0.30.0), the audit plane, and a client per realm with `view-events` and `view-users`. Changes made by
  administrators in the identity provider are NOT in these records in this version: their absence does not mean that nothing was changed.

## 0.25.0

- CRM (HubSpot), what is done to a contact the request created: `accessRequest.crm.hubspot.contactRemoval.afterRejection` and `.afterApproval`, each `keep`, `archive` (the default of both) or `erase`, by the request's settled decision. Deleting a request by hand (a decider's Delete or Reopen of a rejected request) runs the same cleanup first, with its own audit records (`accessrequest.crm_cleanup`), before the request goes; if the CRM does not answer, the request stays with the condition `CRMSynced` False, reason `CRMCleanupPending`.

- Patches and deletions apply only to the object that was read: ending a person's membership names the UID of the GroupMembership that was listed (another object of that name answers 409 `membership_changed`, nothing is changed), and the access mark of a namespace and the notice about a repeated request name the UID of the object they were read from. Another object of the same name is left alone; the next pass reads it.

- AccessRequest: the GroupMembership a request creates also carries the request's UID (annotation `access.krateo.io/access-request-uid`), next to its name. Written once, at creation; a membership that exists already is not patched. No effect on memberships or rights.

- BREAKING, CRM (HubSpot): the values `accessRequest.crm.hubspot.pageUri` and `accessRequest.crm.hubspot.pageName` are removed (and the controller's `..._PAGE_URI` and `..._PAGE_NAME` settings), and the copy's form submission no longer carries a page context. Reason: HubSpot accepts a submission with a page address and creates no contact (measured: the answer is 200 and no contact appears; without the context the contact is there within seconds), and a submission lost this way shows nowhere. Both keys stay in values.yaml as retired, empty strings (like `smtp.tenantId`), so every earlier release's values file still validates: empty is accepted and ignored, and only a SET value is refused at render (the message does not repeat it), so empty it before the update. Nothing else changes.

- CRM (HubSpot), a request whose first tick was a NOTICE: the copy's form has NO legal part at all (no `legalConsentOptions`): HubSpot accepts such a form and records no consent (a consent part with `consentToProcess` false is refused with 400, and a legitimate-interest part subscribes people who ticked nothing; both measured). The notice text is never in the form. The legal basis of the contact (`hs_legal_basis`) is set with the outcome update, only on a contact this request created. The newsletter tick of a notice is a step of its own, after the copy was accepted and its settle time (a minute) has passed, and only when the person ticked it and `newsletterSubscriptionTypeId` is set: the status of the newsletter type is READ first (`GET /communication-preferences/2026-09/statuses/{address}`); subscribed: nothing is sent; no entry or not specified: one `POST` of the same endpoint sets SUBSCRIBED with the legal basis `CONSENT_WITH_NOTICE` and the recorded newsletter text as its explanation; unsubscribed: never sent; anything unclear or an error: nothing is sent and the step is tried again on the usual back-off. The result is stored in the new `status.crm.newsletterResult` (`already`, `set` or `leftalone`) with `newsletterAt`, and its failures and next attempt apart from the other writes (`newsletterFailures`, `newsletterNextAttemptAt`), so that the step never holds up the outcome update or the cleanup. The token needs a FOURTH right, `communication_preferences.write`, only for this step (the three of the cleanup stay `crm.objects.contacts.read`, `.write` and, only for `erase`, the permanent delete; the status read needs `communication_preferences.read`); a 403 puts the missing right, and not the server's words, into the `CRMSynced` condition (measured in a test account: the write is refused with 403 for a token that has only the three other rights and goes through with a wider one; a text of 4096 characters is accepted as the explanation; a person who had unsubscribed earlier is left alone; HubSpot's own name of the scope is not yet measured). The record of the write is an `crm.outcome_update` with the body "crm newsletter subscription set". A request whose first tick was a consent is unchanged: the newsletter answer stays in the form. New optional status fields (the CRDs chart first); `crm.enabled` with kind `notice` renders (it was refused).

- CRM copy: a look for the contact after the copy. The CRM can accept a submission and make no contact (measured), and nothing showed it. Now, when the CRM copy is on, the controller looks for the contact by the person's address 5 minutes after the copy was accepted, then again after a gap that is half the time since the copy (at most an hour), until 24 hours after the copy. A contact found is stored in the new `status.crm.contactSeenAt` and the looks stop; one not found sets `CRMSynced` to False with reason `ContactNotSeen` and the message "the CRM accepted the copy at <time>; no contact was found by the person's address <N> minutes later". The look is a read: nothing is sent again, no failure is counted, no audit record is written. No look is made after an outcome write (it proves the contact), once the retention cleanup has begun, for a request being deleted, or with the copy off. New optional status fields `contactSeenAt` and `contactCheckedAt` (no values key; the CRDs chart must be upgraded before the controller).

- AccessRequest: consent texts (new required setting `processing.kind`: `notice` or `consent`, stored with the record; with the CRM copy on, a `notice` is copied without ever claiming consent to process and with no legal part in the form; a newsletter tick of a notice is its own step after the copy, see the entry below) with versions (`accessRequest.consent`, off by default; the render with it off is unchanged). A request
  records, unchangeably, the version id, the SHA-256 and the time of the text each consent was given to (`spec.consent`, on the submission
  and the request; the request's immutability rule covers it). The texts live in the values, in several languages, old versions are kept; the
  form reads the offered ones from `GET .../config` and names the one it showed; a version that is not offered, or a newsletter consent that
  is not offered, is refused with `409` and the code `ConsentTextChanged` or `ConsentNotOffered`. The HubSpot webhook takes the same version
  ids. The CRM copy sends the recorded text; new optional `crm.hubspot.newsletterConsentVersionProperty` (the outcome update writes the
  newsletter text's version on the contact); `crm.hubspot.processingConsentText` stays as
  the fallback for requests filed before, and is no longer required with the feature on. Deploy the form that reads the config first; see the README.

## 0.24.0

- UserLifecycle: when a person leaves, their GroupMemberships are also found by the id of the account (`spec.accountId`,
  `spec.expectedUserId`, and `status.userId` as an observation), not only by the label; another account's objects are never
  deleted, also with a matching label. New condition reason `MembershipUndecided`, new GroupMembership `status.userIdObservedAt`.
  `MembershipUndecided` is said after grants that came back (which name the undecided memberships as well). An identity resource whose deletion is in progress is not deleted
  again and no longer writes a record at every pass; the time of the last deletion is written only when something is deleted, and a deletion that is refused again does not change the status.
  A read of the open sessions that fails no longer holds up the deletion of grants: the pass goes on, `GrantsRemoved` is not `True`, and the pass ends with an error.
  A refusal that is tried again and does not change (same object, same status and reason) is recorded once in the audit trail, not on every try.
- GroupMembership: memberships can be bound to an account id (`spec.accountId`, instead of `username`). The person is found by
  the id, also after a rename. Exactly one of the two; passed on to the KeycloakUserGroupMembership, and a provider whose CRD
  lacks the field is refused with an error, never joined by name. New `status.username` (what the account is called now,
  empty until reported), new column. Deleting a GroupMembership no longer takes the person out of the group while another one,
  not being deleted, declares the same membership and is a Member (the object goes, the membership stays, no leave record):
  needs the right to `patch` the KeycloakUserGroupMembership, only for the `krateo.io/deletion-policy: orphan` annotation.
  Existing objects stay valid as they are.

## 0.23.0

- UserLifecycle: ending a person's access for good, the first part (people of the identity provider). All of it is off by default and
  the chart renders what it did before. New values `userLifecycle.accessMark` (the person's namespaces get a label before anything is
  deleted, and lose it when the person is Active again; needs `namespaceSelector`, `ownerAnnotation` and the admission policies; adds `list` and `patch` on
  namespaces, only with it on), `userLifecycle.admissionPolicy` (two native ValidatingAdmissionPolicies: the controller writes only the
  mark and the trigger annotation, nobody else writes the mark, nobody deactivates themselves), `userLifecycle.search`
  (`labelled`, or `everywhere`: every binding of the cluster, matched by subject or label), `userLifecycle.sharedBindings` (`delete`,
  or `report`: a binding that names others too is never touched, only named; `report` is to become the default later) and
  `userLifecycle.sessionLifetimeSeconds` and `userLifecycle.sessionEndMarginSeconds`. The bindings are searched again at least ten seconds after the last deletion; one that came
  back is deleted again and the namespace's trigger annotation changes so that the policies look again, with a Warning after five passes.
  New condition `GrantsRemoved` (`NothingLeft`, `Working`, `SharedBindings`, `MarkMissing`, `Limited`, `NameNotMapped`, and the reasons of
  `NamesChecked`), `status.left`, `status.leftTotal`, `status.grantsRemovedObservedGeneration`, `status.accessEndsBy` and
  `status.deactivatedAt` (`deactivatedAt` is the one change that is written with every setting at its default, for a Deactivated object; `accessEndsBy` is written only with a session lifetime above zero, and `accountDisabledSeenAt` only with that or another end-of-access setting on). One log line per pass while it is False, `grants not
  removed`, with `reason`, `ageSeconds` and `uid`, for an alert on an hour. New audit actions `access.mark.set` and `access.mark.remove`.
  With any of these on, `GrantsRemoved` is not `True` before ten minutes have passed since the account was disabled, and in that time the names are asked again (an answer counts 30 seconds at most); after it one fresh answer is needed. Authn is asked about one question a second for all people together; with many people leaving at once the end is reported a few minutes later, nobody is skipped. authn 0.90.0 or later is recommended, not required. New statuses `identityResourceUsernames` and `lastMarkSetAt` (the time of the last mark, written before it is set, like `lastGrantDeletedAt` for deletions). Going back to an earlier release: its CRD does not know the field and drops it; nothing else changes.
  The time an account was disabled (`status.accountDisabledAt`, with `status.accountID`) is stored at once, right after the disabling, whatever the settings are.
  See [end-of-access.md](end-of-access.md).
- Built with Go 1.26.12 and golang.org/x/net v0.64.0.
- CI: a manual workflow `hubspot-live` (workflow_dispatch only, needs the typed confirmation `test-account`) that runs a check program against a HubSpot developer test account with two keys held as repository secrets. It only exists on the default branch so that GitHub offers it; the program is on the branch it is started on, and on a branch without it the workflow fails at its first step. It never runs on a push, a pull request, a tag or a schedule.

## 0.22.0

- UserLifecycle: one person can have two usernames, the identity provider's and the platform's (authn makes `alicesmith` of
  `Alice.Smith`, and gives a name only to the first of two people it would fit). `spec.username` is the provider's. Where access
  requests are on, the controller asks authn whether the platform's name belongs to exactly this account, by issuer and id, and removes
  the grants under it only then. New condition `NamesChecked`, new status `platformUsernames`, `platformUsernamesDeterminedAt`,
  `platformUsernamesComplete`. What cannot be told apart is not deleted, and the de-provisioning is then not reported as complete; neither
  is it when the provider has no account of that username and none was disabled before. `status.accountID` pins the
  deactivation to one account: if the username later leads to another one, that one is left alone (`AccountChanged`), and the
  account it began with is found by its id: one that was renamed is disabled all the same. An account that is deleted after it was disabled does not end the search: authn is asked with the
  noted id. A binding or an identity resource is deleted only as it was when it was found (uid and resourceVersion). Without authn nothing changes. Needs no new
  right: the permission is the one of the access requests (`usernameCheck`); authn 0.46.0 or later. authn writes a record for every question,
  so an answer is used for an hour while the deactivation is not finished and for a day once it is (after thirty days only a
  grant that is there again leads to a question); authn is asked again after an error,
  when the object changes, after the account is disabled, and right before a grant is deleted. The names leave the status when the user is
  Active again.
- UserLifecycle: an account that somebody enabled during a deactivation is disabled again, as before, and now its sessions are ended
  again too.
- UserLifecycle: `status.deprovisionedAt` is removed when the user is Active again. It used to stay, so a second deactivation showed
  the date of the first.
- AccessRequest mail: when the token endpoint or the SMTP server refuses the sign-in and the secret begins or ends with white space, the
  `ConfirmationEmail` condition and the log say so (never the value). The white space is sent as part of the secret, since a password may
  contain it; up to 0.19.0 it was cut off.

## 0.21.0 and before

- AccountInvitation (#129): an administrator invites a person with one object; the controller creates the account, joins the
  groups, has the mail sent and sees the first sign-in, and withdraws on deletion. Off by default. New values
  `accountInvitation.enabled` (needs `accessRequest.enabled`), `allowedGroups` and `protectedGroups`. Kyverno policies stamp
  `access.krateo.io/invited-by`, admit only `accessRequest.deciders`, refuse groups outside the allowed ones and protected ones
  (the deciders' groups always), and let anybody except the controller change only `access.krateo.io/resend`. With the feature
  off the main chart renders what it did before. The steps it shares with access requests are in `internal/provisioning`,
  without a change in behaviour. New e2e `hack/e2e-accountinvitation.sh`; `hack/e2e-gated-actions.sh` also covers creating and
  deleting invitations.
- AccessRequest mail sender: provider-neutral (unreleased; BREAKING for installs that set `accessRequest.smtp.tenantId`). The
  sender did Microsoft 365 XOAUTH2 or unauthenticated plain, with a Microsoft host default, token URL built from `tenantId`
  and a Microsoft scope in the code. Now: `smtp.host` has no default and is required with `accessRequest.enabled`;
  `smtp.mode` adds `basic` (SMTP AUTH user and password, PLAIN or LOGIN, over TLS only: credentials are never sent on an
  unencrypted connection); new `smtp.tls` (`starttls` default, or `implicit`), `smtp.username` (the mailbox when empty) and
  `smtp.token.url` / `smtp.token.scope` (any OAuth2 client-credentials endpoint, required with `xoauth2`); `smtp.secretRef` is
  the client secret (`xoauth2`) or the password (`basic`). `tenantId`, the Microsoft token URL and scope are gone from the
  code: an empty `tenantId` (the old default) is still accepted and ignored; a non-empty one with `xoauth2` and no
  `token.url` is refused at render, with the `token.url` and `token.scope` it used to derive as the replacement. To keep a
  Microsoft 365 install working, set `host: smtp.office365.com`, `token.url: https://login.microsoftonline.com/<tenant>/oauth2/v2.0/token`
  and `token.scope: https://outlook.office365.com/.default`. The controller's env: `SMTP_CLIENT_SECRET_FILE` is now `SMTP_SECRET_FILE`;
  `SMTP_TENANT_ID` is gone; new `SMTP_TLS`, `SMTP_USERNAME`, `SMTP_TOKEN_URL`, `SMTP_TOKEN_SCOPE`. A missing required
  setting is refused at render and at startup, naming it. `smtp.token.url` must be https (the client secret is posted to it); `smtp.tls: implicit` with mode `plain` is refused. New `smtp.caBundle` (`configMap`, `key`): a private CA for the SMTP server and the token endpoint, trusted in addition to the system roots and re-read on every send; verification is never skipped. New e2e `hack/e2e-smtp-tls.sh` (basic auth over STARTTLS against a server with a private CA, with negative runs without the bundle and with a wrong host name). The Secret is mounted at `.../smtp/secret` (was `client-secret`).
- AccessRequest: the CRM copy is provider-neutral (BREAKING for a values file that switched on `accessRequest.hubspot.enabled`; the copy was opt-in
  and never switched on in a deployment, so nothing stored changes). Values: `accessRequest.hubspot` is now
  `accessRequest.crm`: `enabled` (default false), `provider` (`hubspot`, required when enabled) and `crm.hubspot` with every
  former key except `enabled` (`portalId`, `formGuid`, `formsUrl`, `apiUrl`, `processingConsentText`,
  `newsletterSubscriptionTypeId`, `newsletterConsentText`, `pageUri`, `pageName`, `tokenSecretRef`, `externalSecret`) and the new
  `formUsernameProperty`. `formsUrl` has no default (it is the Forms API host of the HubSpot account's data region, so the product
  carries no regional endpoint): it is required with the provider, refused empty at render, and a controller without it does not start. The old key with `enabled: true` is refused at render with a message naming `accessRequest.crm.hubspot`; the old block with `enabled` false or absent (every earlier release's `values.yaml` carries it, `enabled: false`) is inert, so an upgrade that carries old values still renders. Retention stays
  required with the copy. The controller talks to a CRM through one interface (`internal/clients/crm`: copy a request, record the
  outcome, clean up at retention) and a provider factory; HubSpot is the first implementation and everything HubSpot-specific
  is behind it. Names: `status.hubspot` -> `status.crm` (with `provider`; `formSubmittedAt` -> `copiedAt`), condition
  `HubSpotSynced` -> `CRMSynced`, reason `HubSpotCleanupPending` -> `CRMCleanupPending`, audit actions `hubspot.form_submit`
  -> `crm.request_copy`, `hubspot.contact_update` -> `crm.outcome_update`, `accessrequest.hubspot_cleanup` ->
  `accessrequest.crm_cleanup` (each record carries the provider in `krateo.audit.crm.provider`, audit v0.23.0: `hubspot`, the same token as the
  `provider` value; the bodies are provider-neutral, e.g. `crm request copied`), the controller env `IDENTITY_LIFECYCLE_AR_HUBSPOT_*` -> `IDENTITY_LIFECYCLE_AR_CRM_*` /
  `IDENTITY_LIFECYCLE_AR_CRM_HUBSPOT_*`. With the copy off the controller never writes `status.crm` (tested). Unchanged, as the
  HubSpot inbound adapter: the intake's `POST /request-access/api/v1/hubspot` webhook, `accessRequest.intake.hubspotWebhook`,
  `spec.hubspotContactId`. The default render (copy off) is byte-for-byte what it was. The CRD change (`status.hubspot` removed,
  `status.crm` added) is named in the upgrade arm.
- AccessRequest: the HubSpot form may require a username. New value `accessRequest.crm.hubspot.formUsernameProperty` (default empty;
  a HubSpot internal property name, lower case, at most 100 characters): set, the form submission carries `spec.username` in that
  property, and a retention cleanup that keeps the contact (subscribed or pre-existing) clears it in the same write as the
  `krateo_demo_*` properties. An archived contact is unchanged, the audit record stays uid only, and the decision-time write still
  sets `krateo_demo_username`. Empty: the submission and the cleared set are byte-for-byte what they were.
- AccessRequest: the HubSpot copy goes with the request. `accessRequest.hubspot.enabled` now REQUIRES `accessRequest.retention.afterDecision`
  (the render refuses it otherwise, naming both keys; no opt-out). At the window, before the request is deleted, the controller finds
  the contact by email at that time and: ARCHIVES it (HubSpot's recycle bin, not the GDPR purge) when this request's own form
  submission created it (createdate not before `status.hubspot.formSubmittedAt`) and it is not subscribed to
  `newsletterSubscriptionTypeId`; otherwise (existing before, subscribed, or creation not shown) keeps it and CLEARS its
  `krateo_demo_*` properties; no contact: done. Recorded in `status.hubspot.retentionDoneAt`/`retentionResult` and the audit record
  `accessrequest.hubspot_cleanup` (uid only, no email). HubSpot unreachable: the request is kept (`RetentionBlocked`, reason
  `HubSpotCleanupPending`) and retried on a doubling backoff. The token needs `crm.objects.contacts.read`/`write` and communication
  preferences read. New values `accessRequest.hubspot.externalSecret` (`enabled`, `storeRef.kind|name`, `remoteKey`,
  `refreshInterval`; off by default): the token Secret as an `external-secrets.io/v1` ExternalSecret. E2E `hack/e2e-hubspot-retention.sh`.
- UserLifecycle: moving a user from `Deactivated` back to `Active` enables the account at the identity provider again, but only
  if this UserLifecycle disabled it (`status.accountDisabledAt`, set when the disable write was sent, cleared once the account is
  enabled). A lifecycle Active from creation, or one whose account was already disabled by someone else, never enables anything.
  Event `IdentityProviderUserEnabled`, audit action `reactivate.user`, condition `AccountEnabled`; an account that is gone gives
  a Warning event `IdentityProviderUserNotFound` and `AccountEnabled=False`/`UserNotFound`, no retry. The enable is not held back
  by the audit sink (it is an un-revocation). Grants, memberships, identity resources and client grants are NOT restored.
  Upgrade: a lifecycle deactivated by an older release has no record and is not guessed: back to Active it leaves the account and reports `AccountEnabled=False`/`NoDisableRecord` (also when the account was already disabled by someone else). New `Gateway.Enable`, e2e `hack/e2e-reactivate.sh`. No new chart values.
- AccessRequest: retention of decided requests (`accessRequest.retention.afterDecision`, a Go duration, **off by default**).
  A request is deleted, permanently, that long after its approval or rejection, but only once its decision is confirmed in
  the audit trail: the controller emits `accessrequest.decision` and `accessrequest.retention_delete` records and waits for
  the OTLP exporter to report the endpoint accepted each (`status.audit.decisionRecordedAt`); otherwise the request is kept,
  past its window, with the condition `RetentionBlocked`, a Warning event and a counter. A pending request is never deleted;
  the join GroupMembership, the Keycloak user and the username stay; HubSpot's copy is not touched. New: `status.audit`,
  the audit exporter's acknowledgements (`internal/auditing/ack.go`), the metrics `krateo_accessrequest_retention_deleted_total`
  and `..._blocked_total`, and e2e `hack/e2e-retention.sh` (with a retention-off control). The controller's Role gets `delete`
  on accessrequests and `patch` on their status only when the value is set. A request decided before this is turned on is
  recorded first, then deleted.
- AccessRequest: the controller watches the GroupMemberships its requests made and wakes the request when one's phase or
  `status.member` changes (mapped by the `access.krateo.io/access-request` annotation, in the requests' namespace; the
  membership has no ownerReference to the request on purpose). Before, a membership that turned Member was noticed only
  at the next poll (`controller.pollInterval`, 3m by default), so the set-password email went out that late. A membership
  refused at admission (phase `NotAdmitted`) wakes the request too. Without the GroupMembership controller the membership
  cache is restricted to the requests' namespace; the `groupmemberships` list/watch right is cluster-wide already.
- GroupMembership: when the API server refuses to create the KeycloakUserGroupMembership (Forbidden or Invalid, e.g. a
  namespace not admitted by the KOG's admission policy, missing RBAC, or validation), the GroupMembership reports phase `NotAdmitted` and an `Admitted=False`
  condition (reason `NotAdmitted`, a type the runtime never overwrites; `True` once the object exists), carrying the refusal verbatim, and raises a Warning event `KOGObjectNotAdmitted`. It still
  retries with backoff and clears once admitted. An AccessRequest waiting on it reports `Ready=False` reason
  `GroupMembershipNotAdmitted` at once (not only after 5 minutes), naming the GroupMembership; no email is sent meanwhile.
  Before, the GroupMembership stayed `Pending`/`NotMember` with only `Synced=False` carrying the create error, and the
  AccessRequest said only "phase Pending".
- Audit: every `membership.join` and `membership.leave` record carries `krateo.audit.membership.group`, the group's full
  path (audit library v0.21.0). The path is `spec.group` when it starts with `/`, else `status.groupPath`, else the path on the KOG object; a leave uses the
  path recorded on the object. When neither is a path the key is omitted, not marked. The action names now come from the
  audit library's constants. An adoption still writes no join record.
