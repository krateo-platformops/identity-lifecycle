package v1alpha1

// NotedNoAccount: this deactivation is about no account, because the identity provider had none of the username, in this realm, when it
// was looked for (status.accountNotFound). A note of another username or realm than the spec's does not count.
func (mg *UserLifecycle) NotedNoAccount() bool {
	n, hook := mg.Status.AccountNotFound, mg.Spec.IdentityProvider
	return n != nil && hook != nil && mg.Status.AccountID == "" && n.Username == mg.Spec.Username && n.Realm == hook.Realm
}

// ConditionsSayNoAccount reads the same from a status that has no note (written by a release without the field, or stored under a CRD
// without it): every pass that found an account has noted its id beside NamesChecked. IdentityNotChecked says nothing of the account.
//
// ifKnown: it is so only where the identity provider can say which accounts it has, because NotAsked and OwnerUnknown are written
// where it cannot as well.
func (mg *UserLifecycle) ConditionsSayNoAccount() (none, ifKnown bool) {
	s := &mg.Status
	if s.AccountNotFound != nil || s.AccountID != "" || s.DeactivatedAt == nil || mg.Spec.IdentityProvider == nil {
		return false, false
	}
	switch s.GetCondition(TypeNamesChecked).Reason {
	case ReasonAccountNotFound, ReasonAccountChanged:
		return true, false
	case ReasonNamesNotAsked, ReasonOwnerUnknown:
		// Without an identity provider no sign-out is recorded.
		return s.SessionsLoggedOutAt != nil, true
	}
	return false, false
}
