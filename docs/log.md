# Log

## Next release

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
