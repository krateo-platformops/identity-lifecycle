# Contributing

## Releases

identity-lifecycle releases, that is merging to main and cutting tags, are done by the
repository owner, the keycloak-provider-kog session. Other sessions open pull requests and
request review; they do not merge, tag or release.

The reason: two releases (0.6.1 and 0.6.3) were merged and tagged without the owner's checks,
and 0.6.1 shipped a default-on NetworkPolicy that failed to render under the installer's path
routing (fixed in 0.6.2).

The checks the owner runs before tagging:

- the chart's helm-unittest suite
- `make lint-charts`
- `check-schema-global`
- the access-request chart check (`hack/access-request-chart-check.sh`)
- a render of the chart with the installer's values (path mode: `route.enabled: false`)

The end-to-end suites (`.github/workflows/e2e-*.yaml`, except `e2e-kind`, which tests a published chart after the release) run on the pull request, and
by hand (`workflow_dispatch`) on the commit that gets the tag; they do not run on every push to main, where the content is the one the pull request
tested. `lint`, `test` and `security` do run on every push to main. Before tagging, every workflow of the commit must have a successful run on that exact
commit; start the missing ones by hand on main's tip and wait for them.
