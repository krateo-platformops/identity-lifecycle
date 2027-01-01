# AccessRequest: rejection reason, Conflict retry, deletion

How the AccessRequest controller treats three situations a decider meets. The setting names are
the chart values under `accessRequest` (see the README for the full list).

## The reject reason

A decider may give a reason with a rejection: `spec.rejectReason`, an optional plain-text string of
at most 500 characters. It is part of the decision:

```sh
kubectl -n $NS patch accessrequest <name> --type merge \
  -p '{"spec":{"decision":"Rejected","rejectReason":"outside the supported regions"}}'
```

The decided-by validating policy admits it only when ALL of these hold; otherwise the update is
refused with a message naming `spec.rejectReason`:

| Rule | Refused example |
|---|---|
| A request is never filed with a reason | a create carrying `rejectReason` |
| It exists only while `spec.decision` is `Rejected` (empty for `Pending` and `Approved`) | approving with a reason; approving a rejected request without clearing it |
| It is set only in the same update that changes the decision, and only by a decider (a member of `accessRequest.deciders`, never a ServiceAccount) | adding or editing a reason on a request that is already `Rejected`; a non-decider |
| It changes afterwards only with a decision change | an edit that leaves the decision as it is |

To change a reason, change the decision (for example reject again after reopening); to take it
back, change the decision away from `Rejected` and clear the reason in that update.

The controller copies it to `status.rejectReason` while the request is `Rejected` and the decision
is attributed (stamped), so a client shows it where it shows Decided; an unattributed rejection is
not acted on and shows no reason.

**Not sent to the requester.** A rejected request gets no email (documented behaviour), so the reason is shown to deciders in the portal and never reaches the requester. An optional rejection email, mentioned in the issue, is intentionally not implemented.

## The Conflict state and its retry

**What it is.** An approved request is a `Conflict` (`status.phase`) when its username is not
available: an identity-provider user already holds it, authn's username check says so, or the
create answered `409` because the name was taken in between. Nothing is written, and Ready is
False with reason `UsernameTaken` and the cause in its message.

**Why it was not retried properly.** A Conflict was never terminal in code: every reconcile
re-checks the name live. But the re-check only came with the regular poll (`controller.pollInterval`,
default 3m), at that one fixed pace for ever, with nothing in the status saying that it was being
retried, how often, or that it had stopped being worth watching. The only signal was a single Event
at the first Conflict.

**What it does now.** The re-check is paced by a bounded exponential backoff with jitter, through
the reconciler's own requeue (the poll-interval hook), so no goroutine is involved:

| Value (`accessRequest.conflictRetry`) | Default | Meaning |
|---|---|---|
| `backoffBase` | `30s` | the first delay; each attempt doubles it |
| `backoffMax` | `10m` | the delay never exceeds it |
| `maxAttempts` | `8` | the re-checks counted before giving up the fast retries |

Each delay is a random point in the upper half of its backoff, so requests that conflicted together
do not re-check together. An attempt is counted only when its delay is due: an extra reconcile (a
watch event) neither spends one nor moves the next. The checks stay live reads of the identity
provider and authn, never the cache; the backoff paces them and decides nothing.

While attempts remain, Ready keeps reason `UsernameTaken` and its message ends with
`re-check n of N, next at <time>`. The status shows the state:

```yaml
status:
  phase: Conflict
  conflict:
    attempts: 3          # re-checks counted so far
    maxAttempts: 8
    nextAttemptAt: "..." # the next backed-off re-check; absent once exhausted
    exhaustedAt: "..."   # set when the attempts ran out
```

**Exhausted.** When the last attempt finds the name still taken, the request says so and stays
there, visibly:

- Ready is False with reason **`ConflictRetriesExhausted`** (the message names the last cause);
- `status.conflict.exhaustedAt` is set and `nextAttemptAt` is cleared;
- one Warning Event with reason `ConflictRetriesExhausted` is recorded;
- `status.phase` stays `Conflict`.

Exhausted ends the backed-off retries, not the checking: the regular poll still re-checks, so a
name that is freed later provisions the request on its own, and `status.conflict` is then removed.
A username the rules refuse (`InvalidUsername`) can never become valid, so it is a Conflict that is
not retried and has no `status.conflict`.

## Deleting a request

A decider has `delete` on `accessrequests` (the deciders Role grants it when `accessRequest.deciders`
is set), and the decided-by policy lets a decider delete **only a Rejected request** (reopen or
remove it): a Pending or an Approved request is decided, not deleted. What deleting does and does not
do (the controller treats any deletion the same way, whoever makes it):

**It does:**

- remove the request and its status. The controller's finalizer is released without any call to Keycloak, authn or the mail
  server: on deletion Observe reports no external resource there, so the runtime removes the finalizer and the object goes. The
  one exception is a request whose copy is in the CRM (`accessRequest.crm.enabled`, which requires retention): its finalizer
  stays until the CRM copy is cleaned up, with the same cleanup that retention runs (see below). A request that was never
  copied, a CRM that is off, and a copy already cleaned up are released at once, as before.
- free the email address. The one-request-per-address guard is the request's own name, derived from
  the address (`ar-<first 32 hex of sha256(lowercased email)>`): the submission reconciler reads it
  live (uncached) and drops a submission while it exists. Once it is gone, the same address can
  submit and confirm again, and a new `Pending` request is filed. This is how a rejected request
  is reopened.

**It does not:**

- delete the Keycloak user, remove it from its group, or revoke a credential. A user created by an
  approval stays; deprovision it with a `UserLifecycle`. If the address had been approved, a new
  request for the same username is a `Conflict` on that user (the controller never adopts a user
  that this request did not create).
- send any email, to the requester or anyone else.
- leave the CRM contact as it is, if the copy is on: the contact is cleaned up by the request's decision (archived, erased or kept
  with our properties cleared, by `accessRequest.crm.hubspot.contactRemoval`), before the finalizer comes off. If the CRM does not
  answer, the request is kept (condition `CRMSynced` False, reason `CRMCleanupPending`, naming what it waits for) and retried on a
  growing delay; it goes when the cleanup is done and recorded in the audit trail. From a margin before the end of the retention window
  (twice the CRM client's longest write, so that a write begun just before has ended), and from the moment a cleanup has begun, the
  request's other work writes nothing more to that copy (an outcome update, or a copy not yet sent; condition `CRMSynced` False,
  reason `HandedOver`, no failure counted). The cleanup itself begins exactly at the end of the window, never later, and finds
  nothing for a copy that never got through. The apiserver is read again just before each CRM write, so a contact the cleanup archived
  or erased is not written to or created anew. With the copy on, the controller refuses to start when the retention window is not
  longer than twice that margin. The two writers of the request's status do not overwrite each other: a write carries what its own pass changed.
- keep the decision's record: afterwards the rejection or approval survives only in your
  apiserver audit log and, where it is on, HubSpot.

These are proven by tests: an Approved and a Rejected request deleted, with no CRM copy, make no call to any service
and lose only the finalizer (`internal/controllers/accessrequest/deletion_test.go`), and the freed
address files again. `hack/e2e-accessrequest.sh` checks the same on a cluster.

## Retention after a decision

With `accessRequest.retention.afterDecision` set, a decided request is deleted after the window, permanently, once the
audit records of its decision and of its deletion are accepted ([what that means](../README.md#what-accepted-by-the-audit-trail-means)); otherwise it is kept
with `RetentionBlocked`. The record of the decision carries a request id that is noted in `status.audit.decisionRequestId` before
it is written, so a record written again is the same record. The finalizer path above is the same: the deletion is an ordinary one. See the README
section "Retention of decided requests (data protection)".

With the CRM copy on (`accessRequest.crm.enabled`, which requires retention), the retention sweep asks the provider to clean the
copy up **before** it deletes the request, the request being the only link to it. HubSpot (the first provider): a contact the
request's own copy created (HubSpot held no contact for the address just before the copy, an answer the controller stores with the request before it sends the copy, `status.crm.contactBeforeCopy`; and the contact's creation date is not before the copy) and that is not subscribed to the newsletter is archived (HubSpot's recycle bin, `crm.hubspot.contactRemoval` `archive`, the default), deleted permanently by object id (`erase`, not restorable), or kept (`keep`), chosen by the request's decision (`afterRejection`, `afterApproval`); a decision that cannot be read clearly keeps the contact; any other contact
is kept and its `krateo_demo_*` properties (and `crm.hubspot.formUsernameProperty`, when set) cleared; none found is done. The
result is `status.crm.retentionResult` and the audit record `accessrequest.crm_cleanup`. The CRM unreachable keeps the request
(`RetentionBlocked`, reason `CRMCleanupPending`) and retries on a doubling backoff. That cleanup is the retention's own and is not part of the ordinary deletion described above.
