# Log

## Next release

- Audit: every `membership.join` and `membership.leave` record carries `krateo.audit.membership.group`, the group's full
  path (audit library v0.21.0). The path is `spec.group` when it starts with `/`, else `status.groupPath`, else the path on the KOG object; a leave uses the
  path recorded on the object. When neither is a path the key is omitted, not marked. The action names now come from the
  audit library's constants. An adoption still writes no join record.
