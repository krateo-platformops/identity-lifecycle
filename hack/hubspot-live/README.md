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

## Keys and account (once, by a person)

Only a person can make these, in the HubSpot UI:

1. A HubSpot **developer test account** (Development, Testing, Test accounts, from a standard account; up to 10 per standard
   account; per HubSpot's documentation a test account expires after 90 days without API calls). Sandboxes are refused on
   purpose: a sandbox belongs to a production account and may hold copies of real contacts.
2. Two keys in it. Legacy private apps cannot be created since 26 October 2026 (HubSpot's documentation), so they are
   **service keys** (Development, Keys, Service keys; a Bearer token like `pat-na1-...`, object-specific scopes). HubSpot's
   documentation says nothing about whether a developer test account offers service keys: the first thing to see when the
   account is made.
   - the **set-up key**: `crm.objects.contacts.read`, `crm.objects.contacts.write`, `crm.schemas.contacts.read`,
     `crm.schemas.contacts.write`, `forms`, and the communication-preferences rights to read and unsubscribe
     (`communication_preferences.read`, and `communication_preferences.write` for the unsubscribe step); it also needs to read the account type
     (`GET /account-info/2026-09/details`, scope `oauth` EXPECTED). It only prepares and tidies up.
   - the **product key**: exactly the rights the controller's documentation demands, `crm.objects.contacts.read`,
     `crm.objects.contacts.write` and `communication_preferences.read`, and nothing else. The controller's real provider code
     runs with this key only. If the run shows that it is not enough (a 403 names the missing scope), that is a finding about
     the documentation, not a reason to widen the key.

| name | kind | purpose |
|---|---|---|
| `HUBSPOT_TEST_TOKEN` | repository secret | the set-up key |
| `HUBSPOT_TEST_TOKEN_PRODUCT` | repository secret | the product key (required; the program refuses without it, and refuses a product key of another account) |
| `HUBSPOT_TEST_PORTAL_ID` | repository variable, optional | the program refuses a different portal |
| `HUBSPOT_TEST_SUBSCRIPTION_TYPE_ID` | repository variable, optional | the newsletter subscription type; without it the first active type of the account is used |
| `HUBSPOT_TEST_DOMAIN` | repository variable, optional | reserved example or test domain for the made-up addresses |

## What it does

Set-up: the four contact properties the controller writes, three forms (legal consent type `explicit_consent_to_process`,
`none`, `legitimate_interest`), made by the API. Then, with the controller's real client:

1. archive: a new person's copy, the outcome, the cleanup (archived), a second cleanup, an erase of the archived id;
2. erase: the same with `contactRemoval` `erase` for both decisions; what HubSpot answers to a second erase and to an unknown id; a contact archived by hand
   before the cleanup, found by address (not found) and by its stored id (the recycle bin);
3. a contact that existed before: kept and its properties emptied, with both settings;
3b. the two settings by decision (`afterRejection: erase`, `afterApproval: keep`): the question asked before the copy and its stored answer
   (absent or present); a new person rejected (erased) and approved (kept, properties emptied); a person there before (kept); a person
   whose earlier contact is in the recycle bin, which cannot be found by address, so the answer is absent: what the form does then (a new
   contact, or the old one restored; if restored its createdate is old and the date rule keeps it) is measured in a row of its own;
4. a newsletter subscriber: kept and cleared with both settings, then unsubscribed and removed;
5. an erased person requesting again with the same address;
6. a matrix of submissions (no `legalConsentOptions`; a newsletter answer alone; `legitimateInterest` alone and with a
   newsletter answer) against the three forms: whether HubSpot takes each, and the subscription status and legal basis
   afterwards, with the rule that only a ticked newsletter may lead to a subscription;
7. the notice cells (`notice.go`): a request whose first tick is a notice, not a consent, with the copy to the CRM on. Cells: no legal part
   in the submission; every `legitimateInterest.legalBasis` value the Forms API documents (`CUSTOMER`, `LEAD`) and one it does not (a
   control: it must be refused), on a form without a legal part and on a legitimate-interest form; no subscription type at all; a
   consent block without communications; a text of 4096 characters with umlauts, accents and line breaks, and 4097 as a control; a
   person who already has a contact; the same person submitting twice; and, after a submission with no legal part, the contact's legal
   basis set afterwards by the product key. That last cell does what the product would do: after the form (no legal part) and the contact,
   it reads `hs_legal_basis` (does HubSpot fill something itself?), then sends ONE update with the outcome's own properties plus
   `hs_legal_basis`, with the product key, reads it back and names the missing scope from a 403. The property's definition (every option
   string in full, and the read-only flag) is printed FIRST, before any contact is made; if it is read-only the cell is over and says so.
   A further section, "existing legal basis kept", makes a contact that already has another basis, sends the form for the same address in
   the variants a, b1, c1 and c2, and reads the basis again: a variant that changes it is unusable. Three controls run FIRST: (i) `consentToProcess` true with no
   newsletter, which must be seen as a consent (where it is seen is printed; if it is seen nowhere, HubSpot shows no consent to process at
   all and the most important line of the run says so: no cell may then say "consent: no", only "not visible"); (ii) a newsletter tick only,
   which HubSpot refuses by design (printed, not checked); (iii) both, the control for a subscription. Before them, control (0) makes a
   contact only through the contacts API and reads it in both subscription APIs: the legacy v3 lines that say SUBSCRIBED there (it may mean
   only "has not opted out") are not counted as a subscription in any cell, whereas a 2026-09 line or a v3 line that differs always counts. They also measure how long each trace takes to become visible (polled up to 120 s);
   every other cell waits at least twice the longest time measured, and at least 8 s. The first line of the section prints what a status
   update without a legal basis answers (accepted or refused); it draws no conclusion about the account's data privacy setting, which
   somebody looks up in the real account. Each cell ends with one line: contact made yes/no; a consent shown by
   HubSpot anywhere (a contact property about consent, a subscription status whose legal basis is `CONSENT_WITH_NOTICE` or
   `PROCESS_AND_STORE`; every other basis found that is not in the documented list is printed); a subscription (any type, either
   subscription API, and the controller's own check); where the notice text is stored (the status explanation, a contact property, the
   form's submission read back, or "stored nowhere readable": only a length and the start of a hash are printed, never the text); and the
   verdict: yes, no or UNDECIDED. UNDECIDED as soon as one read was not answered (property list, contact properties, either status API,
   the controller's own check: a 403, 429, 5xx or transport error; a 404 counts as "none" only for an API that answered 200 in a control)
   or a control was blind; the missing scope is named from the 403. Only "yes" is proof: HubSpot recorded no consent and nobody is
   subscribed without a tick. A consent or a subscription found is "no" whatever else was not read. At the end a row per cell says whether it is usable, and one row lists the usable ones;
8. the rights of the product key: each endpoint the controller uses, with the status and the scopes a 403 names.

The first real check is that a contact known to be subscribed is reported as subscribed by the controller's own check; if not,
the removal scenarios are skipped. At the start the program removes what an earlier run that was killed left (contacts under its
own address pattern and a reserved domain, forms with its name prefix, properties carrying its marker); it also tidies up when a
scenario fails or panics. A contact left in HubSpot's recycle bin cannot be found by address and stays there.

Clean-up: every contact made (erased by id), the forms (archived, HubSpot deletes them after 3 months), the properties.

## Paths and their end dates (READ, HubSpot's versioning page)

Date-based API versions are released every six months, "Supported" after six months and "Unsupported" 18 months after general availability.
`2026-09` (released September 2026) is therefore supported to about March 2028 (EXPECTED from the 18 months), `2026-03` to about
September 2027. The paths used: the subscription status `/communication-preferences/2026-09/statuses/` and the account type
`/account-info/2026-09/details` (dated, so with an end date); `/crm/v3/objects/contacts/...` including `gdpr-delete` (legacy semantic
versions, which HubSpot says are "still supported and available at their previous URLs", no end date found; dated equivalents exist,
for instance `/crm/objects/2026-09/contacts/gdpr-delete`).
9. "page context": the same body is sent with each part of the page context (`pageUri`, `pageName`) on its own, with both, and with a
   `pageUri` of another reserved name, and the controller's own copy path is sent with no context. For each the answer and the contact
   search (two minutes) are printed, and which sends got no contact. The controller's configuration for the run has no page context.
10. "newsletter under a notice, by the status API": a form with no legal part, then the subscription set through the status API with the basis
   `CONSENT_WITH_NOTICE` and the newsletter text as the explanation, with the set-up key and with the product key (a refusal names the
   missing right). Afterwards: the controller's own check, `hs_legal_basis`, any consent shown by a contact property, the bases found. And a
   person who unsubscribed earlier: does the same call subscribe them again.
11. every removal scenario runs on its own made-up contacts, whatever another one found.
12. sections: `HUBSPOT_LIVE_SECTIONS` is a comma list of `context`, `removal`, `rights`, `legal`, `noticeprobes`, `notice`, `subscribers` (a refused person who ticked the newsletter: kept, own fields emptied, watched, removed after the unsubscribe; and the sequence that erases a refused subscriber's contact and makes it again, with the refusal written by the real outcome update and the row "the product key reads hs_marketable_status"; 6 addresses), `readback` (what can still be read after a cleanup; 3 made-up addresses), `freshsubscriber` (a measurement of an alternative to keeping a subscriber: erase, make the contact again, subscribe again; 2 made-up addresses), `marketable` (does a contact count as a marketing contact: 4 made-up addresses); empty means the small run
    (`context,removal,rights`, about 21 made-up addresses). Every address is counted and the program stops, the clean-up still running,
    when the next one would be the 51st. Addresses per section: `context` and `removal` and `rights` together about 21 (see their rows),
    `notice` 4, the others as their rows say. The workflow passes the list from its optional input `sections`. (`noticeprobes` is what this list called `notice` until 0.25.0: the probes of item 7.)
13. the errors of a status answer (`errors[]`) are printed by shape (category, subCategory, status, the keys of the context, the message
    with addresses and ids hidden) where the status answer is read raw; the controller's own check is not changed by it.
14. section `notice` (4 made-up addresses): the controller's OWN provider code, with the product key, for a request whose first tick is a
    notice: (a) a person who did not tick the newsletter: the copy is a form with no legal part, the contact is there, the controller's check
    says "not subscribed", HubSpot shows no consent (`hs_legal_basis` empty), there is no newsletter step, the outcome update sets the legal
    basis of the contact (only because the answer stored before the copy is "absent"), and a rejection ERASES the contact; (b) a person who
    ticked: the same copy, then the newsletter step (a read, then one write with the basis `CONSENT_WITH_NOTICE` and the newsletter text as
    its explanation), the controller's check now says subscribed with that basis, the explanation read back, the step run again reads
    first and sends nothing, and a rejection KEEPS the contact and clears our properties; (c) a person who had unsubscribed before the
    request: the step leaves them alone (no write) and they are still unsubscribed afterwards; (d) a newsletter text of 4096 characters as the
    explanation (HubSpot's reference gives no maximum length). If the product key gets a 403 for the subscription read or write, the row says
    "RIGHT MISSING" and names the right (`communication_preferences.write` is not one of the three documented rights: it is the fourth, needed
    only for a notice with the newsletter), and the rows that follow show the step with the SET-UP key, each labelled so.
15. section `readback` (3 made-up addresses; a measurement, only rows, a yes is never a failure): what can still be read from HubSpot after a
    cleanup, once for a person who STAYS (approved, keep: the properties the controller wrote are emptied), once for a person who is
    ERASED (rejected, erase), and once for a REFUSED person who ticked the newsletter under a notice (the newsletter step subscribes them;
    the refusal is written to the contact by the real outcome update, and the cleanup asks for the sequence (result `makeagain`): the provider's steps are run in the controller's order, the contact is erased by id and made again by a form with a first name, a last name and the address, and the address is subscribed again (controls say subscribed before and after); the history of the new contact is read as for the erased person). (a) the history: the contact is read with `propertiesWithHistory` for `krateo_demo_use_case`,
    `krateo_demo_username`, `krateo_demo_access`, `krateo_demo_decided_at` and `phone` (a made-up number set on the contact, as the live forms
    have no phone field), before the cleanup (the current value has to be there: a control) and after it (the current value of the four
    properties has to be empty for the person who stays: a control); the row says whether an old value is still in the history, and how many
    entries. After the erase the same read by object id says what HubSpot answers, and the contact is looked for by address and by id.
    (b) the submitted form: the list of the form's submissions (`GET /form-integrations/v1/submissions/forms/{formGuid}`, HubSpot documents the scope `forms` or `forms-uploaded-files` for it; the newest 300 are read) is searched for the made-up address, before and after the cleanup;
    the row says whether the submission is listed and with how many fields (their names, never values). With a 403 the row says "not checkable with these rights" and no other right is asked for. The log has counts, yes/no and property names
    only: no value, no address, no id, no account number.
16. section `freshsubscriber` (2 made-up addresses; a MEASUREMENT of an alternative, nothing of it is in the product, only contacts this request created are erased): after `keptsubscriber` the old values of company, country and use case are still in the contact's history and the form submission is still listed; after an erase both are gone. Person A (ticked, refused): subscribed, then erased for good by id (seconds until the contact is not found, by address and by id, read every 5 s up to 3 minutes), the subscription of the address while the contact is not there, the contact made again with only a name and the address (set-up key: how many seconds until HubSpot takes the address, with which answers meanwhile, whether it is a new id), the newsletter step with the product key (result, write, which key; a missing right is named), subscribed again, and whether history and the old form submission are empty. Person B (had unsubscribed before): the same, and a control that the person does NOT become subscribed; a FAIL means that an erase takes the unsubscribe with it.
17. the removal under erase erases by id: the erase may take time to show, so the contact is read by address and by id every 5 s for up to 3 minutes and the row says how many seconds each took; only a contact still found after that is a FAIL. An opt-out of all mail is made with the unsubscribe-from-all call of the communication preferences API (`POST /communication-preferences/2026-09/statuses/{address}/unsubscribe-all?channel=EMAIL`, scope `communication_preferences.write`); if HubSpot does not take it the row says NOT MEASURED and the case is covered by the stand-in only.
18. section `marketable` (3 made-up addresses; a MEASUREMENT, nothing of it is in the product): HubSpot's knowledge base says that a contact made by the forms tool is a marketing contact by default, one made by an integration or the API is not, and that marketing mail goes only to marketing contacts. The section reads the account's list of contact properties and lists every one that speaks of the marketing status (name, label, type, whether a value can be written, values); none means that the status cannot be measured in this account. Person A is made again by a form submission with only a name and the address right after the erase (the answer, the seconds until a contact is there, a new id), person B through the contacts API with the product key (comparison), person C is a new address submitted by the form (control). Each: the status properties and the fields the creation sets by itself (lifecycle stage, lead status, source) at once and after 60 s, subscribed after the newsletter step, the history of company, country and use case, and what the list of form submissions shows.
