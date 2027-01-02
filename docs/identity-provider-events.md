# The identity provider's events in the audit trail

`identity-lifecycle events` reads the events an identity provider keeps for a realm (Keycloak's user events) and writes each
one as an audit record with the event's own time. Every sign-in to every application of the realm can then be found in the
audit trail, the failed ones too, and so can the other things a person does to their own account: a changed password,
a removed credential, a reset asked for, an address verified, a profile changed.

With `eventsReader.adminEvents.enabled` it also reads the realm's **admin events**: what an administrator changes in the provider's
console, and what a program changes through its admin API. See [Changes made by administrators](#changes-made-by-administrators). That
switch is off by default. While it is off such a change is not in the audit trail, and its absence does not mean that nothing was changed.

It is off by default (`eventsReader.enabled`), has a Deployment of its own with a ServiceAccount of its own, and shares nothing
with the controller. Everything is set through the values `eventsReader.*`.

## What it does

- It asks the provider's admin API for the stored events of each listed realm, oldest first, every `poll` (30 s), and writes a
  record for each. The record's time is the **event's** time, not the time of reading.
- **First start:** it also reads what the provider has already stored, in the order of time, and logs one line
  `backfill from <first event> to <now>`. `maxAgeDays` limits how far back (default 0: everything the provider still holds).
  Records can therefore arrive weeks old; the audit store takes them.
- It writes at most `batchSize` (500) records at a time and never a batch that spans more than `maxBatchDays` (30) days. After
  each batch it **waits until the collector has accepted the records**; only then does it store its position.
- The position of each realm is the time of the newest event dealt with and the ids of the events dealt with in the last
  `overlap` (5 minutes) before it. Every pass starts at the beginning of that window, so an event the provider stores late is still
  seen, and an event already written is passed over by its id.
- A provider or a collector that is away: nothing is skipped. The reader tries again from its stored position, with a back-off
  from 2 seconds to 5 minutes. Its probes do not fail for waiting or for slow answers; only a loop that holds the lease and has not moved
  for a quarter of an hour is restarted.
- **Questions that keep failing:** for a record the reader asks the provider about an account or a group. If that fails (an error, a
  refusal, or no answer within a minute), the event and the ones after it wait while the provider otherwise answers. Then the record is
  written without the answer: it has the id, and no name, path or groups, and names are not added later. It is logged once an hour and
  every such record is counted (`..._lookups_given_up_total`). How long the reader waits:
  - **10 minutes** for the first account or group that fails.
  - **A minute**, which is a few tries, for every other one that fails less than an hour after the last one was given up.
  - **Not at all** for the same account or group, until an hour after its last failure. It is still asked for, and one answer ends this.
  - **Not at all** for a whole kind of question (names, groups of an account, paths of groups, administrators of the other realm), for an
    hour, when three different ones in a row were waited for and given up with no answer of that kind in between. One answer ends this too.

  So different failing accounts do wait one after the other, a minute each: **1,000 of them hold the reader up for about 17 hours**, or for
  about 34 hours if every single try also takes its full minute. More than about 60 new ones an hour, for as long as that lasts, are more
  than the reader can work off, and it falls further behind. Nothing is lost by that as long as the provider keeps its events for longer
  than the reader is behind; what the provider deletes before it was read is missing from the trail. So alert on `behind_seconds`, well
  below the realm's retention (see [What it needs](#what-it-needs), 4). Each reader (a realm, and one kind of its events) waits for
  itself, and a restart forgets what was learned.

  A provider that does not answer the question for the events themselves is waited for, however long it takes, and that time is not
  counted. What was learned stays, and what was being waited for gets a few more tries afterwards (at most three times), so a read that
  fails now and then does not start the waiting over.
  **When this metric rises for every event,** and the log line says status 403, the service account of the reader's client has lost
  `view-users` of the realm's management client (`realm-management`; in the realm `master` it is `master-realm`): give it again.
- The client secret is read from its file again each time a new token is asked for (every 30 seconds at most), so a secret that was changed
  in the provider and in the Secret takes effect without restarting the reader (the Secret's volume follows the Secret within the kubelet's
  sync time, a minute or so).
- The position never goes past the reader's own clock. An event dated ahead of that clock is held back, and given up after an hour (counted,
  logged by id and type); its id stays in the position so that it is not tried again, but the position does not move into the future.
  On a first start with nothing stored the position is where the reading started, never the clock's "now".
- One reader runs at a time: the Deployment has one replica with the `Recreate` strategy, and a Lease (`eventsReader.leaseName`) keeps
  a second copy from reading if one ever starts. A reader that loses the lease stops.

## What is written

| Provider event | Action | Outcome | Actor | About | Besides |
|---|---|---|---|---|---|
| LOGIN | `idp.signin` | success | the person | | the broker's alias if the person came through one |
| LOGIN_ERROR | `idp.signin` | denied | the person, if the provider knows the account | | error code |
| CODE_TO_TOKEN_ERROR | `idp.signin` | failure | the person, if known | | error code |
| IDENTITY_PROVIDER_LOGIN_ERROR, IDENTITY_PROVIDER_FIRST_LOGIN_ERROR, IDENTITY_PROVIDER_POST_LOGIN_ERROR, IDENTITY_PROVIDER_RESPONSE_ERROR | `idp.signin` | failure | none (the account is usually not known) | | error code, the broker's alias |
| LOGOUT | `idp.signout` | success | the person | | |
| UPDATE_CREDENTIAL / REMOVE_CREDENTIAL | `idp.account.credential_set` / `credential_removed` | success | the person | the same | type: password, otp, webauthn, webauthn-passwordless, recovery-authn-codes, other |
| SEND_RESET_PASSWORD | `idp.account.reset_requested` | success | none (anybody can ask) | the account | |
| UPDATE_EMAIL / VERIFY_EMAIL | `idp.account.email_changed` / `email_verified` | success | the person | the same | never the address |
| UPDATE_PROFILE | `idp.account.profile_changed` | success | the person | the same | the **names** of the changed fields, never a value |
| EXECUTE_ACTIONS_ERROR, EXECUTE_ACTION_TOKEN_ERROR, RESET_PASSWORD_ERROR | `idp.account.setup_link_used` | failure | the person, if known | the same | error code |
| FEDERATED_IDENTITY_LINK | `idp.account.provider_linked` | success | the person | the same | the alias of the outside provider (required) |
| FEDERATED_IDENTITY_LINK_ERROR | `idp.account.provider_linked` | failure | the person, if known | the same, if known | error code, the alias if the event has one |
| FEDERATED_IDENTITY_OVERRIDE_LINK | `idp.account.provider_unlinked` | success | the person | the same | the alias (required); see below |
| REMOVE_FEDERATED_IDENTITY | `idp.account.provider_unlinked` | success | the person | the same | the alias (required) |
| REGISTER | `idp.account.created` | success | the new account | the same | the alias of the outside provider when the account came through one (the event's `register_method` is `broker`), none for self-registration |
| IMPERSONATE | `idp.account.impersonated` | success | the administrator, with their realm if it is another one | the account they opened a session as | |
| REGISTER_ERROR | `idp.account.created` | failure (denied when registration is switched off: `registration_disabled`) | none | none | error code |

Every other `..._ERROR` of the types above is the same action with outcome `failure` and the error code. Every record carries the
provider's own event id and type, the realm, the application (`client_id`), when the provider saw one the exact address, and, when the
event names a session, the **hash** of the session id (`session_sha256`, made with the audit library's own function so that the sign-in
service's record of the same sign-in carries the same value; the id itself is never written).

**One event, one record.** A link that replaces an older one of the same account to the same outside provider is two events of the provider:
FEDERATED_IDENTITY_OVERRIDE_LINK (the old link was removed) and, when the new link worked, FEDERATED_IDENTITY_LINK. The first is one
`provider_unlinked` record and the second one `provider_linked` record. The second event does not always follow: if adding the new link
fails, only the first is stored. The trail then shows an **unlink without a following link**: the old link was removed and the new one failed.

**A session an administrator opened as somebody else.** The provider stores IMPERSONATE only if the realm lists that type. It is not a type
the realm must store: without it the reader works, and such a session has no record of its own. With the admin events on, the reader says so in its log once. Everything that happens later in the session
is recorded as the person's, and names the administrator beside it (`krateo.audit.identity_provider.impersonator.id` and `.name`). The
provider states the administrator's realm in the IMPERSONATE event only. Both records carry the same `session_sha256`: the record
`idp.account.impersonated` with that value says which realm the administrator is from (`actor_realm`; none when it is this realm).

What gets **no** record, and is counted per type (`identity_provider_events_skipped_total`) and named in one log line per type
and hour: older copies of a credential event the provider still writes (UPDATE_PASSWORD, UPDATE_TOTP, REMOVE_TOTP); a successful
CODE_TO_TOKEN (the LOGIN is the sign-in); the success of a step of a sign-in through an outside provider
(IDENTITY_PROVIDER_LOGIN, _FIRST_LOGIN, _POST_LOGIN, _RESPONSE: the provider writes the LOGIN beside them, so the attempt would be two
records; their failures are the only event of a refused attempt and are recorded); token retrieval of an outside account, the mail that
carries a link to one, and the start of a client-initiated link; a success of a link, an unlink or an account made through an outside
provider that does not name the provider, and a success that names no account (the audit schema requires both; the events are counted as
`no_provider_alias` and `no_account`, never given a made-up value); a set-up or reset link that worked (the provider writes no event for it, and the credential
and address events that follow say what was done); SEND_VERIFY_EMAIL; any type that is not in the table.

**Sign-ins to an application that writes its own audit records** (the portal, for example) are not left out. The provider's record
(`idp.signin`) and the application's own record are two records of one sign-in, seen from two places. Tell them apart by
`client_id` and the action, and do not add them up.

The sign-in method is not stated for a password or a code: the provider's event holds a credential type only where the
authenticator sets one (a security key, recovery codes), and a brokered sign-in states `external_idp`. Whether a second
factor was used is in the sign-in service's own record.

### What never reaches a record or a log

- What somebody **typed** as a user name. The provider stores it in the event's details, also on success; the reader never takes a name from
  an event. The person's name is looked up by the account's id and is the name **at the time of reading**; for an account that is gone only
  the id is written, and the actor class is marked as not established.
- Tokens, codes, cookies, session ids (only their hash is written), redirect addresses and everything else in an event's details that is
  not on the allow-list. The allow-list is four things: the outside provider's alias (`identity_provider`), whether an account came through
  one (`register_method`), the credential type (`credential_type`), and the **names** that follow `previous_` and `updated_` in a profile change.
- The person's name or id **at the outside provider**, and the one an old link had: in no field, also not in a detail or an error code. A test
  puts a marker in every such place of every event of the table and searches the whole of every record for it.
- E-mail addresses: neither the old nor the new one.
- The log lines hold the realm, the event's type and id, counts and error texts of the reader itself; never an event's details, and never
  the address of a question to the provider, which holds the account's id.
  The unit tests plant such values in the events and search the records and the log output for them, with a control that shows the search
  finds a value that is there.

## What it needs

1. **The audit plane** (`extraEnv`: `OTEL_ENABLED` and an OTLP endpoint). The reader does not start without it: its only output is the audit
   trail.
2. **A client in each realm** (`eventsReader.realms[]`) with a service account, with these roles of the realm's management client and nothing else:
   - `view-events`, to read the stored events;
   - `view-users`, because the person's name is looked up by id (`GET /users/{id}`), which Keycloak allows only with `view-users` or
     `manage-users` (`query-users` is not enough). This is the price of naming the person: the reader can read every account's attributes. It
     reads only the name, and it never writes anything. With the admin events on it also reads the groups of a new account and the paths of
     groups, which the same role allows.

   It also needs the client scope `kc-admin-api` as a default scope (Keycloak 26.8.2 and later answers 401 to the admin API without it). The
   realm chart (`krateo-keycloak-realm`, `eventsReaderClient`) makes the client, its Secret, its roles and the scope.
3. **A realm that stores the types** (`realm.events.enabled` and `realm.events.types`). The realm chart refuses to render when
   `eventsReaderClient` is on and the realm does not store a type the reader writes a record for.
4. **Retention**: the reader sees what the provider still holds. Events the provider has already deleted are not found, and nothing says that
   they were there: after an outage or a delay longer than the realm's retention they are missing without a sign of their own. So alert
   on `identity_provider_events_behind_seconds` and `identity_provider_admin_events_behind_seconds` well below the retention, with enough
   time left to find the cause and to catch up: at a third of it, for example.

## What it needs in the cluster

Its Role gives it `get` and `update` on **one ConfigMap** (the positions) and **one Lease**, both by name, and nothing else. The chart makes
both objects (a reader cannot be limited to creating one by name), and keeps them when the release is uninstalled: a new install would
otherwise read everything again and write every record a second time.

## What is left, said honestly

- **A record can be written twice.** If the process dies after the collector accepted a batch and before the position is stored, the next
  start writes the same events again, with the **same event id**. At most one batch (500) can be doubled that way. An outage of the collector doubles nothing by itself, however long it lasts: a batch that
  still waits to be sent is not handed over a second time. Only a batch the collector took without its answer arriving, or one the process
  could not finish before it was stopped, can be sent again. One realm and one event id are one event: readers of the audit trail
  count **distinct** event ids per realm; nothing in the trail depends on a record being unique.
- **An event the provider stores later than `overlap` after its own time is not found.** The window is 5 minutes by default.
- **A provider that stores more than ten thousand events in the overlap window** cannot have all their ids kept (the ConfigMap holds 1 MiB).
  The limits are 10,000 ids for the ordinary events and, apart from them, 5,000 for the admin events; the realms share each in equal parts
  (two realms: 5,000 and 2,500 each). Switching the admin events on takes nothing from the ordinary ones. Above its limit the reader
  **shortens the window** instead of dropping ids: it keeps the newest ids that fit (whole milliseconds), stores the earliest time a pass may start at, counts it
  (`identity_provider_events_window_shortened_total`) and logs it. Nothing is written twice for that; what is given up is only that an
  event stored late with a time before the shortened window is not found. A burst of 20,000 failed sign-ins in five minutes is handled
  this way.
- An event whose time is ahead of the reader's clock by more than 5 minutes is not written (the audit library refuses it). The reader
  holds it, and everything after it, back and tries again on each pass; after an hour it gives that event up (counted and logged) and goes on.
- While the admin events are off: when an administrator removes a person's link to an outside provider, the provider writes an admin event
  only, so that removal is not in the trail (a person removing their own link is an ordinary event and is). The same holds for an account
  that an administrator creates.

## Changes made by administrators

`eventsReader.adminEvents.enabled: true` adds the admin events of every realm under `eventsReader.realms`, read with the same client and the
same two roles. They have a position of their own in the same object, so the switch can be turned on long after the reader: the first start
then reads what the provider still holds, as far back as `maxAgeDays`, and the ordinary events go on where they were.

| Operation in the provider | Action | Outcome |
|---|---|---|
| CREATE | `idp.admin.create` | success |
| UPDATE | `idp.admin.update` | success |
| DELETE | `idp.admin.delete` | success |
| ACTION (a password set, a mail sent, a sign-out) | `idp.admin.action` | success |

The provider stores changes that were made. A change it **refused** is not stored, so it is not in the trail.

**What a record says:** who (the account's id, and its name at the time of reading), when, the kind of thing (`resource_type`, for example
`GROUP_MEMBERSHIP`) and which one (`resource_path`, for example `users/<id>/groups/<id>`), the address, and the provider's event id. When the
change is about a person, the record has the person's id and name; when it is about a group, the group's id and path.

**What it never says:** the content of the change. The provider can store it (`includeRepresentation`); the reader doesn't read that field,
nor the event's details, which hold names and addresses. So the record says that somebody's profile was changed, not what was written there.

**To find:**

| Question | Search for |
|---|---|
| What did this administrator change? | the account's id as the actor, actions `idp.admin.*` |
| Who gave this person a right? | the person's id as the affected account, kinds `GROUP_MEMBERSHIP`, `REALM_ROLE_MAPPING`, `CLIENT_ROLE_MAPPING` |
| Who changed this group? | the group's id |
| Who was signed in as somebody else? | action `idp.account.impersonated`, and for what happened in the session the administrator's id as the impersonator |

**An account that is created together with its groups.** The provider writes one event for the account and none for the groups. The reader asks
for the groups and writes them into the same record as `groups_at_reading`. That is what was there when the event was **read**, not
necessarily what was set at its creation. If the account is gone by then, the record says that the groups are not known.

### Persons and programs

The provider doesn't say whether an account is a person's or a program's. Every change is recorded, whoever made it. A program that is
listed under `adminEvents.programs` is recorded as a program; of everybody else the record says that the kind of the actor is **not known**.
An entry has the two ids the provider gave the program's client and the client's service account, and both must fit. An entry that no longer
fits costs nothing but the label: the changes are still recorded. Three signs show such an entry:

- `identity_provider_admin_events_program_seen{program}` stays 0;
- one log line a day after the start names every listed program that has made no change since. That is a hint, not an error: a program may
  have had nothing to change;
- one warning when a listed account was used with another client.

### The realm whose administrators can act everywhere

An administrator of `administrationRealm` (Keycloak: `master`) can change every other realm. The record then has that realm in `actor_realm`.
For the name the reader needs a client **there**: list the realm under `eventsReader.realms` like any other. Without it the record has the
administrator's id and realm, and no name. A name that can't be looked up there is waited for like every other. With it the reader also reads the events of that realm itself, such as the sign-ins
of its administrators and the making of a realm. The realm has to store its events for that; Keycloak's `master` stores none unless told to.
The realm chart does both with `masterEvents.enabled`.

### When the events are missing

| What happened | How it shows |
|---|---|
| The realm doesn't store its events (admin or ordinary) any more. The provider answers as before, with the old events only | `identity_provider_admin_events_storing{realm,events}` is 0; a warning at once and then every hour; one more when it stores again |
| The stored admin events were cleared | `identity_provider_admin_events_missing{realm}` is above 0 and `..._removals_total{realm}` goes up; a warning. The reader compares the events of its window (`overlap`) that are younger than `keptDays` (1). Set that to no more than the realm's retention; 0 switches the look off |

The reader sees what is stored at the time of a read. What it has read stays in the audit trail.

### A large import

Each new person costs questions to the provider: the name and the groups. One read asks at most `maxLookups` (2000) and then writes what it
has; the next read goes on right behind it. Asking whether the provider answers at all, before a question is given up, counts too. The
position never passes an event that isn't written, so an import of thousands of people only takes longer, and the metrics of "behind"
show it.

## Telling that it is behind

- Metric `identity_provider_events_behind{realm}`: 1 when the reader has not read the realm's stored events to their end for
  `behindAfter` (10 minutes), else 0. `identity_provider_events_behind_seconds{realm}` is the time itself.
- A warning line in its log every five minutes while it is behind, and `GET /status` on the pod's http port: one entry per realm with
  `behind`, `lagSeconds` and the time of the position.
- Other counters: `identity_provider_events_written_total`, `..._skipped_total{realm,type,reason}` (reasons: `duplicate_of_another_type`, `no_record_on_success`, `not_in_table`, and the two an operator should watch, `no_provider_alias` and `no_account`: a success of a link, an unlink or an account made through an outside provider that names no provider, or an account action that names no account, which the schema would refuse), `..._refused_total{reason}`,
  `..._omitted_keys_total`, `..._flush_failures_total`, `..._source_failures_total`, `..._future_time_total`.
- The admin events have the same metrics under their own names, `identity_provider_admin_events_*`. There `type` is the operation and the kind
  together, for example `CREATE_GROUP_MEMBERSHIP`, and `GET /status` has an entry of its own for them (`events: admin`).
