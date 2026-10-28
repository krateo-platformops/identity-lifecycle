# Keycloak Gateway — live verification

The `idp.Keycloak` gateway (`internal/clients/idp/keycloak.go`) is covered by
unit tests against a fake HTTP server (`keycloak_test.go`, default build) and by
a live integration test against a real Keycloak admin REST API
(`keycloak_integration_test.go`, `//go:build integration`).

The integration test is excluded from the default build and from CI (no live
Keycloak there). Run it on demand against any Keycloak that has a
service-account client with `realm-management` `manage-users` + `view-users`.

## What it proves

The deprovision path the controller drives, end to end:

1. a real user session is opened (client direct-access grant);
2. `IsDisabled` reports the account **active** (`enabled=true`);
3. `Logout` revokes the session — session count drops to **0**;
4. `Disable` flips `enabled=false` (`PUT /admin/realms/{realm}/users/{id}`);
5. `IsDisabled` now reports the account **disabled**;
6. a second `Disable` is a no-op (idempotent).

The test re-enables the user on cleanup, so it is rerunnable.

## Running it

```sh
export KC_BASE_URL=http://localhost:18080
export KC_REALM=c4
export KC_CLIENT_ID=identity-lifecycle
export KC_CLIENT_SECRET=<client secret>
export KC_TEST_USERNAME=mario.rossi
export KC_TEST_PASSWORD=<password>
go test -tags integration -run TestKeycloakGateway_Live -v ./internal/clients/idp/
```

With the env unset the test `t.Skip`s, so `go test -tags integration ./...`
stays green on a machine with no Keycloak.

## Last run

Verified 2026-10-28 against Keycloak 26.0 (`start-dev`), realm `c4`,
confidential service-account client `identity-lifecycle`. Result: `PASS`
(~10s). The user profile must be complete (email + first/last name +
`emailVerified`) for the direct-access grant that opens the session, otherwise
Keycloak returns `invalid_grant: Account is not fully set up` — a fixture
detail of this test, not a gateway concern (the gateway never opens sessions,
only disables accounts and revokes sessions).
