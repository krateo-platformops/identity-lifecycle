# hubspot-live

A program that shows, against a real HubSpot **developer test account**, what the controller's own HubSpot client code
(`internal/clients/crm/hubspot`) does at the retention cleanup, and removes everything it created. It runs only through
the workflow `hubspot-live` (`workflow_dispatch`), never on a push or a schedule.

## Safety

- The first call is `GET /account-info/2026-09/details`. The program continues only when `accountType` is exactly
  `DEVELOPER_TEST`. Any other type, a missing field, an error or an unreachable endpoint ends it before any other call.
- People are made up. Their addresses are `krateo-live-<run>-<label>-<n>@<domain>`, the domain being `example.com`, or the
  value of `HUBSPOT_TEST_DOMAIN` when that is a reserved example or test domain (`example.*`, `.test`, `.invalid`,
  `.localhost`). If HubSpot refuses an address under it, the program stops and says so; it never falls back to another
  address.
- The permanent delete is only ever sent with an object id (the client refuses anything that is not a numeric id).
- The token is read from `HUBSPOT_TEST_TOKEN`, written to a mode 0600 temporary file for the provider, and never printed.

## Configuration

| name | kind | purpose |
|---|---|---|
| `HUBSPOT_TEST_TOKEN` | repository secret | token (private app or service key) of the test account, with the rights below |
| `HUBSPOT_TEST_TOKEN_CONTROLLER` | repository secret, optional | a second token with only the rights the controller needs; the controller's own calls use it, the set-up uses the first |
| `HUBSPOT_TEST_PORTAL_ID` | repository variable, optional | the program refuses a different portal |
| `HUBSPOT_TEST_SUBSCRIPTION_TYPE_ID` | repository variable, optional | the newsletter subscription type; without it the first active type of the account is used |
| `HUBSPOT_TEST_DOMAIN` | repository variable, optional | reserved example or test domain for the made-up addresses |

A test account is made in HubSpot (Development, Testing, Test accounts); the token is made there. Test accounts expire
after 90 days without API calls.

## What it does

Set-up: the four contact properties the controller writes, three forms (legal consent type `explicit_consent_to_process`,
`none`, `legitimate_interest`), made by the API. Then, with the controller's real client:

1. archive: a new person's copy, the outcome, the cleanup (archived), a second cleanup, an erase of the archived id;
2. erase: the same with `contactRemoval: erase`; what HubSpot answers to a second erase and to an unknown id;
3. a contact that existed before: kept and its properties emptied, with both settings;
4. a newsletter subscriber: kept and cleared with both settings, then unsubscribed and removed;
5. an erased person requesting again with the same address;
6. a matrix of submissions (no `legalConsentOptions`; a newsletter answer alone; `legitimateInterest` alone and with a
   newsletter answer) against the three forms: whether HubSpot takes each, and the subscription status and legal basis
   afterwards, with the rule that only a ticked newsletter may lead to a subscription;
7. the rights of the controller's token: each endpoint it uses, with the status and the scopes a 403 names.

Clean-up: every contact made (erased by id), the forms (archived, HubSpot deletes them after 3 months), the properties.

## Rights of the key

Statements are to be confirmed by the run: `crm.objects.contacts.read`, `crm.objects.contacts.write` (find, update,
archive, permanent delete), communication preferences read, and for the set-up only `crm.schemas.contacts.write`,
`crm.schemas.contacts.read` and `forms`. The report lists, per endpoint, the status and the scopes a 403 names.
