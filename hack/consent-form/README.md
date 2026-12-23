# Consent form run

For the form's real run against this service on a disposable cluster. It reuses the installation that
`hack/e2e-accessrequest.sh` builds (Keycloak, Kyverno, authn, the SMTP sink, the CRM copy on) and
does not install anything of its own. The texts are examples, not consent wording; the first tick is
kind `consent` (a CRM copy of a `notice` is refused).

## Which commit, which image

It belongs to the commit that holds this directory (the head of the branch it is handed over on): the chart
the run installs is this tree's `helm/identity-lifecycle`, and the image must be built from the same
commit, the way `.github/workflows/e2e-accessrequest.yaml` does it:

    docker build -t identity-lifecycle:e2e .
    kind create cluster --name e2e --kubeconfig "$KUBECONFIG" --wait 120s
    kind load docker-image identity-lifecycle:e2e --name e2e

then `EXPECT_CONTEXT=kind-e2e IMAGE=identity-lifecycle:e2e`, with the other inputs
(`REALM_RENDERED`, `AUTHN_CHARTS`, ...) as that workflow prepares them.

## Install and hold

Run `hack/e2e-accessrequest.sh` as its header says, with one more variable:

    CONSENT_FORM_HOLD=<an empty directory> hack/e2e-accessrequest.sh

Add `CONSENT_FORM_HOLD_AT=start` to hold right after the installation (the e2e rows are not run, and the
run ends when the hold ends); without it the hold comes after all the rows, which takes much longer. Either way, with the
consent feature OFF at that point, it copies the chart and
the values it used into that directory, prints the commands below and **waits** with the intake's
port-forward open at `http://localhost:18090` (the form's backend address). It ends when
`<directory>/stop` exists. The mail sink and the other ports are the ones the run prints.

## The three cases

Run `hack/consent-form/switch.sh <n>` with `CONSENT_FORM_DIR=<that directory>` and the cluster's
`KUBECONFIG`. Each call is one `helm upgrade` (both pods roll, the port-forward follows) and prints
what `GET /request-access/api/v1/config` now offers.

| n | values | what the form sees |
|---|--------|--------------------|
| 1 | `values-1-normal.yaml` | text `2026-12` in English and Italian (accents, apostrophes), newsletter `2026-12`; a submit with the ids it showed is accepted (202) |
| 2 | `values-2-new-version.yaml` | open the form under 1, switch to 2, submit: `409 {"code":"ConsentTextChanged","fields":["processingConsentVersion"]}`; reload and the form offers `2026-12.1` (the old text stays listed in the catalog, but is not offered) |
| 3 | `values-3-newsletter-away.yaml` | open the form under 1, switch to 3, submit with the newsletter ticked: `409 {"code":"ConsentNotOffered","fields":["consentNewsletter"]}`; reload and the form no longer shows the newsletter |

Go back to 1 between the cases. The answers' sentences are `the consent text has changed, please read it
again` and `this consent is not offered`; the form shows its own wording for each code.

## The three cases as a script

`hack/consent-form/cases.sh` (with `CONSENT_FORM_DIR` and `KUBECONFIG` set) switches through the three cases and sends
the requests with curl: it expects 202 for a normal request in both languages, 409 `ConsentTextChanged` on
`processingConsentVersion` for the text that was open when the new version became current (and 202 with the new id), and
409 `ConsentNotOffered` on `consentNewsletter` once the newsletter is gone (and 202 without it). It prints PASS or FAIL
lines and leaves its example submissions behind.

With `CONSENT_FORM_HOLD_AT=start` and without `CONSENT_FORM_HOLD_EXIT=1`, the e2e goes on with all its rows after the
hold ends (`touch <dir>/stop`), after putting the installation back to the values it was installed with (consent off).
With `CONSENT_FORM_HOLD_EXIT=1` it ends there.

## Request limit

The chart's default is 10 requests a minute and a burst of 5 per client address, and every browser behind
the port-forward is one address. The held installation already runs with the e2e values (600 a minute, burst
100, see `accessRequest.intake.ratePerMinute` and `burst`), so a form test does not meet the limit. To set
it for the held installation only, put the keys in a file and pass it to the next switch:
`EXTRA_VALUES=<file> hack/consent-form/switch.sh 1`, with a file such as

    accessRequest:
      intake:
        ratePerMinute: 10
        burst: 5

to run under the chart's own limit. Nothing outside the held installation changes.

## Notes

- Every accepted submit leaves a request with a record (`spec.consent`: kind, version, the text's
  SHA-256, time): `kubectl -n krateo-access-requests get accessrequestsubmission -o yaml`.
- The CRM provider in this installation points at an address that does not answer: a copy is held
  and retried, and never blocks the form or the request.
