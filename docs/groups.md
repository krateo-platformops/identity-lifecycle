# Groups service

> Before you switch the groups service on, install the portal version that reads the scope github.com/krateo-platformops/identity-lifecycle/audit/action. An older portal doesn't show the changes made through this service on its Audit page.

`identity-lifecycle groups` is a small HTTP service for the identity provider's own groups: list them, read one, change a description, create and delete groups, add and remove people. There is no object per group in Kubernetes and no copy of a group anywhere: every answer is read live from the provider.

It is off by default. The chart renders it from the `groups` values block (`helm/identity-lifecycle/templates/groups.yaml`): its own Deployment, ServiceAccount, ClusterRole, Services, NetworkPolicy and, where the chart routes, an HTTPRoute. It shares nothing with the controller.

## Chart

`groups.enabled: true` needs `provider`, `allowedOrigin`, the Keycloak client (`keycloak.url`, `realm`, `clientId`, `clientSecretRef`; the realm chart `krateo-keycloak-realm` can make the client, with the defaults clientId `identity-lifecycle-groups` and the Secret `identity-lifecycle-groups-idp`, key `clientSecret`; the values here stay empty) and the audit plane (`extraEnv` `OTEL_ENABLED` and an OTLP endpoint): the render fails without them. The client's secret is a Secret in the release namespace, mounted, never read through the API. `protected` lists the groups nobody changes here; it is required (an empty list protects nothing, so the render and the service both refuse it) and is passed to the service as a JSON array. Verification of the identity provider's certificate cannot be switched off. The group authn adds after a second factor (`krateo:loa:2`) and the 5 minutes are constants, not settings; `secondFactor.acr` is a setting. `token.audience` must be listed in authn's `audienceExchange.audiences`, and `effectiveWithinSeconds` should equal authn's token lifetime.

**The route a change needs.** The page reads through the portal's backend, inside the cluster. A change goes from the browser straight to this service, so it needs a route on the portal's address: `groups.route.enabled: true` with `groups.route.hostname`, or, where the gateway routes by path, a route of your own for `groups.prefix`. Without it the lists are shown and no change arrives. `allowedOrigin` is exactly the portal's address, with `https://` and without a slash at the end; a change with another `Origin` is answered with 403.

The ClusterRole holds only: `create` on `subjectaccessreviews`; `list` on `rolebindings` and `clusterrolebindings`; `list` and `delete` on `groupmemberships`; `list` on the keycloak-config-kog group, subgroup and membership kinds. A Role in the release's namespace adds `get` and `update` on the 16 Leases `<name>-groups-changes-00` to `-15`, by name, which the chart makes (see [One change after the other](#one-change-after-the-other)). The NetworkPolicy admits only the route's Gateway pods (`route.parentRef`) and `networkPolicy.extraFrom` on the http port. `extraFrom` must also list the portal's backend (snowplow): it reads from inside the cluster, not through the Gateway, so with the Gateway alone every read is blocked.

The rights people need are RBAC on `identity.krateo.io`, resources `groups` and `groups/people` (verbs `get`, `list`, `create`, `update`, `delete`); no object stands behind them.

## Who may call

| Call | Token |
|---|---|
| Read (`GET`) | a session token, or one made for this service |
| Change (`POST`, `PATCH`, `DELETE`) | only a token from authn's `POST /exchange` made for this service's audience, carrying the second-factor group, with an `auth_time` at most 5 minutes old |

**Full group names are required.** With a provider that has groups inside groups, a change needs a token with at least one group that starts with `/` and none that is bare (`krateo:*` groups are ignored); otherwise a new `/team/admins` would count as `admins` in a role binding. Without them every change is refused with 403 `full_names_needed` (before anything is read or changed), and the list and the detail say `can: {change: false, reason: "full_names_needed"}`. A transition mode that sends both forms is refused too. In the realm chart set `groupsFullPath: true`, and write the role bindings with full paths.

Checked by the service itself: issuer `krateo.io`, no `act` claim, `principal` is `human`. Keys come from authn's JWKS, RS256 only. A change also needs an `Origin` equal to the portal's address.

Rights are a `SubjectAccessReview` with the token's username and groups on the API group `identity.krateo.io`, resources `groups` and `groups/people`.

## Order of a change

token, origin, rate limit, full group names, rights, second factor, input, the turn of the group (see below), protected, from the installation's settings, in use, then (for a delete) the people count, then the audit INTENT (all of them, see below), for a delete the people once more, the change, the audit RESULT. If an intent is not accepted by the audit exporter the change is not made. A refusal is one record (see Audit records).

## One change after the other

The changes of one group are made one after the other, from the first read of the group to the end of the change: adding and taking out a person, the description, the deletion, and creating a group inside it. So a deletion either comes first, and who was to be added gets 404, or it finds the person and is refused with 409 `people_changed`. Reads never wait, and a new group at the top needs no turn.

It holds across copies of the service (`groups.replicas`, and the two of a rolling update): a change holds a Kubernetes Lease while it runs, with client-go's leader election. The chart makes 16 Leases, and a group's id always leads to the same one, so two groups can wait for each other now and then. The Leases stay, free, when nothing is changed.

- A change waits 15 s at most for its turn. Then it is refused with 503 `provider_unavailable` and `Retry-After: 5`; nothing was read, recorded or changed. The same when the Leases cannot be read or written.
- A change has its turn for what it reads (30 s at most), the audit intents (10 s) and the change itself (60 s), not longer. A browser that goes away while the group is read gives it back at once; a change that has begun is finished. The answer to a change is sent for as long as all this may take (123 s with the wait); a read is answered within 60 s.
- A copy that dies in the middle of a change keeps the changes of its groups waiting for 12 s: its Lease runs out. A copy that cannot renew its Lease ends its change before that.

What stays open:

- What is changed directly at the identity provider, by the GroupMembership controller, by keycloak-config-kog, by the end of a person's access or by a sign-in rule does not go through this service and has no turn. A deletion therefore reads the people once more right before the delete call: when somebody is there whom its records do not name, it is refused with 409 `people_changed`, and the intents already written get a result with the outcome `failure`. Somebody added that way after this read, in the moment until the identity provider has deleted the group, loses the group without being named. So does everybody in a group that is created inside it that way after the service looked for groups inside.
- A Lease does not stop a process that was frozen for longer than 12 s in the middle of a change and then goes on.
- During the update from a version without these Leases, and the way back, a copy of that version does not wait.

## Providers

`keycloak`: Keycloak's own admin API only. The client needs the roles `manage-users` and `view-identity-providers` and the `kc-admin-api` default client scope. `scim` (flat groups, any provider) comes in a later stage.

## Running it by hand

```
identity-lifecycle groups \
  --provider keycloak --prefix /identity/v1/groups \
  --allowed-origin https://portal.example.com \
  --token-jwks-url http://authn.krateo-system.svc.cluster.local:8082/.well-known/jwks.json \
  --idp-base-url https://keycloak.example.com --idp-realm example \
  --idp-client-id groups --idp-client-secret-file /path/to/secret \
  --protected '["/admins","/devs"]' \
  --lease-prefix groups-changes --lease-namespace default
```

It needs a Kubernetes API (`KUBECONFIG` or in-cluster) that answers `SubjectAccessReview` and lists role bindings, cluster role bindings, `GroupMembership` and the keycloak-config-kog kinds. The Leases `groups-changes-00` to `-15` must exist, or your own account must be allowed to create them. Changes are refused (503) unless `OTEL_ENABLED=true` and the audit exporter accepts records. Every flag has an `IDENTITY_LIFECYCLE_GROUPS_<NAME>` environment variable.

## Details that decide a refusal

- Realm: a keycloak-config-kog object or a GroupMembership of another realm than the service's does not make a group or a membership "declared" here, and is never ended by this service.
- Ids: `{id}` and `{personId}` match `^[A-Za-z0-9-]{1,64}$`, otherwise `not_found` / `person_not_found`; an answer for another id, or a person with no username, is a provider error (503).
- A binding counts for a group only when it names the group's full path exactly (`/projects`, not `projects`).
- A GroupMembership with a bare legacy group name is for the path in `status.groupPath`; while that is empty it is declared for every group with that last part.
- Usernames are compared without case (Keycloak stores them in lower case).
- A sign-in rule that names the group but is not understood is reported with `match: other` and no conditions, and blocks the deletion.
- A change runs on a context of its own (60 s), not on the browser's. Only when it was SENT and then a timeout, a cut connection or a 5xx came, the answer is 503 with `causes[0].reason` `OutcomeUnknown`. No admin token, no connection, or a clear 4xx from the provider (a 403 means the service's client lacks a role; it is logged with its status) is a plain 503: nothing was changed.
- Deleting reads every person of the group first (by id and username); if they cannot all be read nothing is deleted. More than 10,000 people: 409 `too_many_people`.
- A Rule cause's message is only the conditions (`department = orders and region = eu`), `everyone`, or `a rule of another kind`.
- If ending an access request's membership object succeeds and the removal from the group then fails, it is logged and a repeated call finishes the job.
- The request's `traceparent` is taken over for the audit records; inbound baggage is ignored.
- People list: `limit` 1 to 500, default 100.
- A GroupMembership counts as declared when it belongs to a Helm release (label `app.kubernetes.io/managed-by: Helm` or annotation `meta.helm.sh/release-name`). Any other one, from an access request or applied by hand with `kubectl`, is not declared: it is deleted when an administrator takes the person out.
- What is declared: any `KeycloakGroup` or `KeycloakSubGroup` of the service's realm in ANY namespace, whoever made it (the installation, a tenant platform's chart, another blueprint), and the memberships likewise. The group's detail has `declaredBy` (kind, name, namespace); the 403 `from_installation_settings` names the objects in `causes[]` (reason = kind, field = namespace/name) and the sentence says "declared by KeycloakGroup ns/name: change it there". The served version of the keycloak-config-kog kinds is looked up through the REST mapper, never configured: only when the kind is not served at all is nothing declared; any other lookup error is a 503 and nothing is changed.
- A disabled person, when the chart runs with `userLifecycle.providerGroups.enabled` (`--refuse-disabled`, `IDENTITY_LIFECYCLE_GROUPS_REFUSE_DISABLED`): adding them is 409 `person_disabled` (the sentence is in `details.causes` too: reason `PersonDisabled`, field `username`), and a list of people carries `disabled: true` for them (the field is absent otherwise). Taking them out stays allowed. An account is disabled only when the provider says so.
- Adding a person: the body is `{"username": "...", "personId": "..."}`; `personId` is optional. When it is given and the username signs in to another account, the answer is 409 `person_changed` and nothing is changed. A person who is in the group already is answered 200 with `alreadyMember: true` (the field is absent otherwise): nothing is written at the provider and no `membership.join` is recorded. The service reads the person's direct groups before it records the intent.
- Reserved names: when any part of a group's full name starts with `krateo:` or `system:` (any case), authn refuses the whole sign-in of everybody in it. Adding a person and creating inside is 403 `reserved_group`; creating such a name is 422 `invalid_name`, also when `nameRule` allows it; taking a person out stays allowed so that someone locked out can be repaired (`allows`: `removePeople`, `describe`, `delete`). Hard-coded, not a setting; a protected group stays protected.
- `membership_changed` (409): the person's GroupMembership was made again under its name since it was listed. Only the object that was listed is ended, so nothing was changed; read the group again. It has no causes.
- `outcome_unknown` (503) is its own code and carries no `Retry-After`; `provider_unavailable` on a change always means nothing was changed, and keeps `Retry-After`.
- Refusals of tokens are recorded with the true actor from the verified token: its class (`human`, `agent`, `service`; left out when the token does not say, never `human` instead), for a delegated token the outermost actor as the user, the signed chain and the person. The issuer is checked before any name is taken: a token of another issuer leaves no name. The audit library's new denial reasons (`group_names_not_full`, `human_required`, `group_too_large`) are kept in the service's own record until the library that declares them is released.
- A 429 leaves no audit record: one log line per person and minute says how many requests were refused.
- Refusing a protected or reserved group when adding or taking out a person: the person is looked up first (3 s at most) so that the refusal record says who it was about (username and the provider's id). The refusal never depends on it: a person who does not exist, or a provider that does not answer, only leaves the person out of the record. Records of joins and leaves carry the provider's person id.

## Audit records (audit library v0.25.0)

The service writes under its own scope `github.com/krateo-platformops/identity-lifecycle/audit/action`, writer class `action`; the controllers keep `github.com/krateo-platformops/identity-lifecycle/audit`. Whoever reads the records reads both. No Kubernetes object is named in a record, because there is none; the identity provider is in `server.address`.

- Actions: `group.create`, `group.describe` (a change of the description), `group.delete`, `membership.join`, `membership.leave`. The actor is the person.
- A refused READ is one record, `group.read`: a result, outcome `denied`, with the denial reason (`not_administrator`, `human_required` or `step_up_required`); a read that is answered leaves none. The group is named only when the service knows it at the refusal: a refusal of the token or of the rights comes before the group is looked up. At most 10 such records per person and group in an hour are written, per replica; further ones are a log line without names. A 429 leaves no record here either.
- Two records per change with ONE `krateo.audit.request_id` (the library's `audit.NewRequestID`, one per change, never from the client): the intent (`record_phase` `intent`, written before, no outcome) and the result (`result`, outcome `success`, `failure` or `unknown`; `unknown` = the call was sent and no answer came). The change is made only when the exporter has acknowledged the intent, matched by `Event.RecordKey()` (request id, phase, action, person's id). The request's trace context is handed to the library, so the records carry the trace of the click.
- The group is in `krateo.audit.membership.group` as a full path with the leading slash, on every record. The person is `affected_user.uid` (the provider's id) and `affected_user.name`.
- Deleting a group with people: one intent `group.delete` with `krateo.audit.group.member_count`, one intent `membership.leave` per person, ALL acknowledged, then the deletion, then ONE result `group.delete` with the number again. If one intent is not acknowledged nothing is deleted and a result with outcome `failure` closes the intents. At most 10,000 people (more: 409 `too_many_people`).
- A refusal is one record: a result, outcome `denied`, a denial reason, no intent. Only a refusal that has a reason is recorded: `group_protected` (also reserved names), `group_declared`, `group_in_use`, `group_changed`, `group_too_large`, `group_names_not_full`, `not_administrator`, `human_required`, `step_up_required`, `origin_not_allowed`. One refusal is recorded without a denial reason, because the audit library has none for it: `person_disabled`. `person_changed` leaves no record. An input error before anything was sent (a bad name, an unknown group) leaves no record; neither does a 429. A person is recorded only when the service found them: a person who does not exist, or an identity provider that does not answer, leaves the person (and their id) out; what was typed is not a fact.
- Who is the actor: a delegated token (`act`) names the agent in `user.name`, with the person in `on_behalf_of`; `user.roles` are the groups of the principal in `user.name`, so they are left empty there. A service's token, or a delegated one, on a change is `human_required` (`401`) whatever its audience; only a person's token that was not made for this service is `step_up_required`.
- Logs name no person: the one counted line of refused requests (`refused`, `people`, `window`) carries numbers only. Identities belong in audit records. A kind of keycloak-config-kog that the cluster does not serve is logged once per kind (a wrong `groupMemberships.kog.group` would otherwise switch the protection of declared groups off silently).
- The audit export queue of the service holds 12,050 records (`AuditQueueSize`: 10,000 people, the group, and room for other changes at the same time): what does not fit is counted as not sent and never acknowledged, which would make the deletion fail. A record that waits is sent later: after a receiver was away, the intents and the results of that time arrive late, a change that was not made with the outcome `failure`. At a stop the service ends the open requests (123 s) and then sends what waits (15 s). `TestTenThousandIntentsAreAllAcknowledged` logs the time and the memory it takes.

## The portal's access: Endpoint and network peer

The portal's groups page reads this service through a Krateo Endpoint (snowplow RESTActions, `endpointRef`). With `groups.endpoint.enabled` (off by default) the chart creates it: a Secret named `<release>-groups-endpoint` (or `groups.endpoint.name`) in the release's namespace with the key `server-url` only: the in-cluster address of the Service with its port (`http://<release chart name>-groups.<namespace>.svc:80`). There are no credentials: snowplow passes the person's own token on, and the service decides. The routes live under `groups.prefix`, which the RESTAction adds to `server-url`.

Snowplow calls from inside the cluster, not through the Gateway, so the NetworkPolicy has to name it: `groups.networkPolicy.snowplow.enabled` adds it as a peer (the pods of `namespace`, default the release's, that carry every one of `podLabels`, default `app.kubernetes.io/name: snowplow`). It is the same as an `extraFrom` entry for it.

The counters are on port 9091 (the Service `<release>-groups-metrics`), which the NetworkPolicy does not open, so where network policies are enforced they are not scraped until the scraper is named: `groups.networkPolicy.metrics.enabled` adds it as a peer of its own, on the `metrics` port only (never the http port), with `namespace` (default the release's) and `podLabels` (required: an empty selector would name every pod of the namespace). Off by default. The intake has the same gap and the same value under `accessRequest.intake.networkPolicy.metrics`.
