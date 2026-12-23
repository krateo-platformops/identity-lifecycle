# The identity provider's events in the audit trail

`identity-lifecycle events` reads the events an identity provider keeps for a realm (Keycloak's user events) and writes each
one as an audit record with the event's own time. Every sign-in to every application of the realm can then be found in the
audit trail, the failed ones too, and so can the other things a person does to their own account: a changed password,
a removed credential, a reset asked for, an address verified, a profile changed.

**Changes made by administrators in the identity provider are NOT in these records in this version** (the provider's admin events are not
read). The absence of such a change from the audit trail does not mean that nothing was changed.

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
  from 2 seconds to 5 minutes. Its probes do not fail for waiting; only a loop that holds the lease and has not moved for a
  quarter of an hour is restarted.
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

Every other `..._ERROR` of the types above is the same action with outcome `failure` and the error code. Every record carries the
provider's own event id and type, the realm, the application (`client_id`) and, when the provider saw one, the exact address.

What gets **no** record, and is counted per type (`identity_provider_events_skipped_total`) and named in one log line per type
and hour: older copies of a credential event the provider still writes (UPDATE_PASSWORD, UPDATE_TOTP, REMOVE_TOTP); a successful
CODE_TO_TOKEN (the LOGIN is the sign-in); the success of a step of a sign-in through an outside provider
(IDENTITY_PROVIDER_LOGIN, _FIRST_LOGIN, _POST_LOGIN, _RESPONSE: the provider writes the LOGIN beside them, so the attempt would be two
records; their failures are the only event of a refused attempt and are recorded); linking, unlinking and token retrieval of an outside
account (no action exists for them in this version); a set-up or reset link that worked (the provider writes no event for it, and the credential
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
- Tokens, codes, cookies, session ids, redirect addresses and everything else in an event's details that is not on the
  allow-list. The allow-list is three things: the broker's alias (`identity_provider`), the credential type (`credential_type`), and the
  **names** that follow `previous_` and `updated_` in a profile change.
- E-mail addresses: neither the old nor the new one.
- The log lines hold the realm, the event's type and id, counts and error texts of the reader itself; never an event's details.
  The unit tests plant such values in the events and search the records and the log output for them, with a control that shows the search
  finds a value that is there.

## What it needs

1. **The audit plane** (`extraEnv`: `OTEL_ENABLED` and an OTLP endpoint). The reader does not start without it: its only output is the audit
   trail.
2. **A client in each realm** (`eventsReader.realms[]`) with a service account, with these roles of the realm's management client and nothing else:
   - `view-events`, to read the stored events;
   - `view-users`, because the person's name is looked up by id (`GET /users/{id}`), which Keycloak allows only with `view-users` or
     `manage-users` (`query-users` is not enough). This is the price of naming the person: the reader can read every account's attributes. It
     reads only the name and whether the account is a program's, and it never writes anything.

   It also needs the client scope `kc-admin-api` as a default scope (Keycloak 26.8.2 and later answers 401 to the admin API without it). The
   realm chart (`krateo-keycloak-realm`, `eventsReaderClient`) makes the client, its Secret, its roles and the scope.
3. **A realm that stores the types** (`realm.events.enabled` and `realm.events.types`). The realm chart refuses to render when
   `eventsReaderClient` is on and the realm does not store a type the reader writes a record for.
4. **Retention**: the reader sees what the provider still holds. Events the provider has already deleted are not found.

## What it needs in the cluster

Its Role gives it `get` and `update` on **one ConfigMap** (the positions) and **one Lease**, both by name, and nothing else. The chart makes
both objects (a reader cannot be limited to creating one by name), and keeps them when the release is uninstalled: a new install would
otherwise read everything again and write every record a second time.

## What is left, said honestly

- **A record can be written twice.** If the process dies after the collector accepted a batch and before the position is stored, the next
  start writes the same events again, with the **same event id**. At most one batch (500) can be doubled that way. The same can happen after an outage of the collector: the exporter's own retry may deliver a batch late, after the reader has already sent it again. The contract is the same: one realm and one event id are one event, and readers of the audit trail count distinct ids. Readers of the audit trail
  count **distinct** event ids per realm; nothing in the trail depends on a record being unique.
- **An event the provider stores later than `overlap` after its own time is not found.** The window is 5 minutes by default.
- **A provider that stores more than about ten thousand events in the overlap window** (shared between the realms) cannot have all their ids
  kept (a ConfigMap holds 1 MiB; ten thousand ids take about 650 KB). The reader then **shortens the window** instead of dropping ids: it
  keeps the newest ids that fit (whole milliseconds), stores the earliest time a pass may start at, counts it
  (`identity_provider_events_window_shortened_total`) and logs it. Nothing is written twice for that; what is given up is only that an
  event stored late with a time before the shortened window is not found. A burst of 20,000 failed sign-ins in five minutes is handled
  this way.
- An event whose time is ahead of the reader's clock by more than 5 minutes is not written (the audit library refuses it). The reader
  holds it, and everything after it, back and tries again on each pass; after an hour it gives that event up (counted and logged) and goes on.
- Admin events (what administrators change) are not read yet. One consequence for linked accounts: when an administrator removes a
  person's link to an outside provider, the provider writes an admin event only, so that removal is not visible to the reader (a person
  removing their own link is an ordinary event and is).

## Telling that it is behind

- Metric `identity_provider_events_behind{realm}`: 1 when the reader has not read the realm's stored events to their end for
  `behindAfter` (10 minutes), else 0. `identity_provider_events_behind_seconds{realm}` is the time itself.
- A warning line in its log every five minutes while it is behind, and `GET /status` on the pod's http port: one entry per realm with
  `behind`, `lagSeconds` and the time of the position.
- Other counters: `identity_provider_events_written_total`, `..._skipped_total{type,reason}`, `..._refused_total{reason}`,
  `..._omitted_keys_total`, `..._flush_failures_total`, `..._source_failures_total`, `..._future_time_total`.
