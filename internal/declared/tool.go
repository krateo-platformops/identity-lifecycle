package declared

import metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

// marks are the labels and annotations by which deployment tools know the objects they apply, and apply again when one is gone.
var marks = []struct{ key, tool string }{
	{"meta.helm.sh/release-name", "Helm"},
	{"argocd.argoproj.io/instance", "Argo CD"},
	{"argocd.argoproj.io/tracking-id", "Argo CD"},
	{"kustomize.toolkit.fluxcd.io/name", "Flux"},
	{"helm.toolkit.fluxcd.io/name", "Flux"},
}

const managedBy = "app.kubernetes.io/managed-by"

// throughPlatform as the value of managedBy only says that somebody created the object through the platform: nothing applies it again.
const throughPlatform = "krateo"

// By names what makes an object again after it is deleted: the deployment tool whose mark it carries (whatever
// app.kubernetes.io/managed-by names is one, but for throughPlatform; this repository sets it on no object it deletes), or the object
// that controls it.
// Empty: nothing says so. The period of the invitations and the deletion of what names a deleted account both ask this one function.
func By(o metav1.Object) string {
	for _, m := range marks {
		if o.GetLabels()[m.key] != "" || o.GetAnnotations()[m.key] != "" {
			return m.tool
		}
	}
	for _, tool := range []string{o.GetLabels()[managedBy], o.GetAnnotations()[managedBy]} {
		if tool != "" && tool != throughPlatform {
			return tool
		}
	}
	for _, r := range o.GetOwnerReferences() {
		if r.Controller != nil && *r.Controller {
			return r.Kind + " " + r.Name
		}
	}
	return ""
}
