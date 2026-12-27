#!/usr/bin/env bash
# A namespace that carries the name of a person who never signed in. Sourced by hack/e2e-accessrequest.sh (not in the upgrade arm),
# never run alone: it needs the authn of that run, which says who holds a username.
step "16. a person who never signed in: the namespace that carries the name is named, not marked"
# The lifecycles below name the client Secret that the run made in krateo-system, which the identity provider settings must name.
helm upgrade il "$W/identity-lifecycle" -n krateo-system --reuse-values --wait --timeout 5m \
  --set-json 'identityProvider.secretNamespaces=["krateo-system"]' \
  --set userLifecycle.search=everywhere --set userLifecycle.sessionLifetimeSeconds=3600 --set userLifecycle.admissionPolicy.enabled=true \
  --set-json 'userLifecycle.accessMark={"enabled":true,"namespaceSelector":{"example.com/tenant":"true"},"ownerAnnotation":"example.com/tenant-username","label":"example.com/access","value":"none","triggerAnnotation":"example.com/rechecked-at"}' \
  > "$W/ou.log" 2>&1 && pass "the access mark is on" || { fail "upgrade with the access mark"; tail -5 "$W/ou.log"; }
A -X POST "$KC/admin/realms/$REALM/users" -d '{"username":"e2enever","enabled":true,"email":"e2enever@e2e.example.invalid","emailVerified":true,"firstName":"Test","lastName":"Person"}'
expect "$(kcusers e2enever)" "1" "the account of a person who never signed in"
kubectl create ns never-ns >/dev/null
kubectl label ns never-ns example.com/tenant=true >/dev/null
kubectl annotate ns never-ns example.com/tenant-username=e2enever >/dev/null
kubectl apply -f - >/dev/null <<YAML
apiVersion: identity.krateo.io/v1alpha1
kind: UserLifecycle
metadata:
  name: e2enever
spec:
  username: e2enever
  state: Deactivated
  identityProvider:
    type: keycloak
    baseURL: http://keycloak.idp.svc.cluster.local:8080
    realm: $REALM
    clientID: identity-lifecycle
    clientSecretRef:
      name: $ILC_SECRET_NAME
      namespace: krateo-system
      key: $ILC_SECRET_KEY
YAML
ou_cond() { kubectl get userlifecycle e2enever -o jsonpath="{.status.conditions[?(@.type==\"GrantsRemoved\")].$1}" 2>/dev/null; }
ou_is() { kubectl annotate userlifecycle e2enever example.com/woken="$(date +%s%N)" --overwrite >/dev/null; [ "$(ou_cond status)/$(ou_cond reason)" = "$1" ]; }
ou_marked() { kubectl get ns never-ns -o json | jq -r '.metadata.labels["example.com/access"] // "-"'; }
waitFor 300 ou_is False/NamespaceOwnerUnproven && pass "GrantsRemoved is False, reason NamespaceOwnerUnproven" || fail "GrantsRemoved: $(ou_cond status)/$(ou_cond reason): $(ou_cond message)"
expect "$(ou_cond message | grep -c never-ns)" "1" "the message names the namespace"
expect "$(ou_marked)" "-" "the namespace is not marked"
expect "$(kubectl get events -A -o json | jq '[.items[] | select(.reason == "NamespaceOwnerUnproven" and .involvedObject.name == "e2enever")] | length')" "1" "one Warning event"
kubectl --as=an-administrator --as-group=system:masters label ns never-ns example.com/access=none >/dev/null \
  && pass "an administrator sets the mark by hand" || fail "the mark could not be set by hand"
waitFor 450 ou_is True/NothingLeft && pass "marked by hand: GrantsRemoved is True" || fail "GrantsRemoved: $(ou_cond status)/$(ou_cond reason): $(ou_cond message)"

step "16b. authn does not answer while a person leaves whose name a namespace carries, then answers again"
A -X POST "$KC/admin/realms/$REALM/users" -d '{"username":"e2eaway","enabled":true,"email":"e2eaway@e2e.example.invalid","emailVerified":true,"firstName":"Test","lastName":"Person"}'
expect "$(kcusers e2eaway)" "1" "the account of the second person"
away_enabled() { A "$KC/admin/realms/$REALM/users?username=e2eaway&exact=true" | jq -r '.[0].enabled'; }
expect "$(away_enabled)" "true" "control: the account is enabled"
kubectl create ns away-ns >/dev/null
kubectl label ns away-ns example.com/tenant=true >/dev/null
kubectl annotate ns away-ns example.com/tenant-username=e2eaway >/dev/null
kubectl create ns away-grants >/dev/null
kubectl -n away-grants create rolebinding away --clusterrole=view --user=e2eaway >/dev/null
authn_down
expect "$(kubectl -n krateo-system get pods -l app.kubernetes.io/name=authn -o name | wc -l | tr -d ' ')" "0" "authn does not answer"
kubectl apply -f - >/dev/null <<YAML
apiVersion: identity.krateo.io/v1alpha1
kind: UserLifecycle
metadata:
  name: e2eaway
spec:
  username: e2eaway
  state: Deactivated
  identityProvider:
    type: keycloak
    baseURL: http://keycloak.idp.svc.cluster.local:8080
    realm: $REALM
    clientID: identity-lifecycle
    clientSecretRef:
      name: $ILC_SECRET_NAME
      namespace: krateo-system
      key: $ILC_SECRET_KEY
YAML
aw_cond() { kubectl get userlifecycle e2eaway -o jsonpath="{.status.conditions[?(@.type==\"GrantsRemoved\")].$1}" 2>/dev/null; }
aw_is() { [ "$(aw_cond status)/$(aw_cond reason)" = "$1" ]; }
waitFor 90 sh -c "[ \"\$(kubectl get userlifecycle e2eaway -o jsonpath='{.status.accountDisabledAt}')\" != '' ]"
expect "$(away_enabled)" "false" "without authn the account is disabled all the same"
waitFor 90 aw_is False/IdentityNotChecked && pass "without authn: GrantsRemoved is False, reason IdentityNotChecked" || fail "GrantsRemoved: $(aw_cond status)/$(aw_cond reason): $(aw_cond message)"
expect "$(aw_cond message | grep -c away-ns)" "0" "without authn the namespace is not named"
authn_up
# Nothing is touched from here on: the status becomes right by itself.
waitFor 450 aw_is False/NamespaceOwnerUnproven && pass "authn is back: GrantsRemoved is False, reason NamespaceOwnerUnproven" || fail "GrantsRemoved: $(aw_cond status)/$(aw_cond reason): $(aw_cond message)"
expect "$(aw_cond message | grep -c away-ns)" "1" "authn is back: the message names the namespace"
expect "$(kubectl -n away-grants get rolebinding -o name | wc -l | tr -d ' ')" "0" "authn is back: the binding is gone"
expect "$(kubectl get ns away-ns -o json | jq -r '.metadata.labels["example.com/access"] // "-"')" "-" "authn is back: the namespace is not marked"
kubectl delete userlifecycle e2eaway --wait --timeout=120s >/dev/null 2>&1
kubectl delete ns away-ns away-grants --wait --timeout=120s >/dev/null 2>&1

kubectl delete userlifecycle e2enever --wait --timeout=120s >/dev/null 2>&1
kubectl delete ns never-ns --wait --timeout=120s >/dev/null 2>&1
helm rollback il -n krateo-system --wait --timeout 5m > "$W/ou-back.log" 2>&1 && pass "back to the values before the access mark" || { fail "rollback"; tail -5 "$W/ou-back.log"; }
