// Package v1alpha1 contains the UserGroup, GroupMappingRule and GroupScope kinds of the identity v1alpha1 API group:
// the objects an administrator writes to manage identity-provider groups, their members and the rules
// that put people into them. The kinds name nothing of the identity provider behind them.
// +kubebuilder:object:generate=true
// +groupName=identity.krateo.io
// +versionName=v1alpha1
package v1alpha1

import (
	"reflect"

	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/scheme"
)

// Package type metadata.
const (
	Group   = "identity.krateo.io"
	Version = "v1alpha1"
)

var (
	// SchemeGroupVersion is group version used to register these objects
	SchemeGroupVersion = schema.GroupVersion{Group: Group, Version: Version}

	// SchemeBuilder is used to add go types to the GroupVersionKind scheme
	SchemeBuilder = &scheme.Builder{GroupVersion: SchemeGroupVersion}
)

var (
	UserGroupKind             = reflect.TypeOf(UserGroup{}).Name()
	UserGroupGroupKind        = schema.GroupKind{Group: Group, Kind: UserGroupKind}.String()
	UserGroupGroupVersionKind = SchemeGroupVersion.WithKind(UserGroupKind)

	GroupScopeKind             = reflect.TypeOf(GroupScope{}).Name()
	GroupScopeGroupVersionKind = SchemeGroupVersion.WithKind(GroupScopeKind)

	GroupMappingRuleKind             = reflect.TypeOf(GroupMappingRule{}).Name()
	GroupMappingRuleGroupKind        = schema.GroupKind{Group: Group, Kind: GroupMappingRuleKind}.String()
	GroupMappingRuleGroupVersionKind = SchemeGroupVersion.WithKind(GroupMappingRuleKind)
)

func init() {
	SchemeBuilder.Register(&UserGroup{}, &UserGroupList{}, &GroupMappingRule{}, &GroupMappingRuleList{}, &GroupScope{}, &GroupScopeList{})
}
