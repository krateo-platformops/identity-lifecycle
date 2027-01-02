package declared

import (
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestBy(t *testing.T) {
	yes, no := true, false
	label := func(k, v string) metav1.ObjectMeta { return metav1.ObjectMeta{Labels: map[string]string{k: v}} }
	annotation := func(k, v string) metav1.ObjectMeta { return metav1.ObjectMeta{Annotations: map[string]string{k: v}} }
	owned := func(controller *bool) metav1.ObjectMeta {
		return metav1.ObjectMeta{OwnerReferences: []metav1.OwnerReference{{Kind: "Example", Name: "first", Controller: controller}}}
	}
	both := owned(&yes)
	both.Labels = map[string]string{"app.kubernetes.io/managed-by": "example", "kustomize.toolkit.fluxcd.io/name": "x"}
	platform := map[string]string{"app.kubernetes.io/managed-by": "krateo"}
	platformRelease, platformTool, platformOwned := annotation("meta.helm.sh/release-name", "x"), annotation("app.kubernetes.io/managed-by", "example"), owned(&yes)
	platformRelease.Labels, platformTool.Labels, platformOwned.Labels = platform, platform, platform
	for name, c := range map[string]struct {
		obj  metav1.ObjectMeta
		want string
	}{
		"nothing":                              {metav1.ObjectMeta{}, ""},
		"another label":                        {label("app.kubernetes.io/name", "x"), ""},
		"an empty mark":                        {label("app.kubernetes.io/managed-by", ""), ""},
		"managed by Helm":                      {label("app.kubernetes.io/managed-by", "Helm"), "Helm"},
		"managed by another tool":              {label("app.kubernetes.io/managed-by", "example"), "example"},
		"through the platform":                 {metav1.ObjectMeta{Labels: platform}, ""},
		"through the platform, by annotation":  {annotation("app.kubernetes.io/managed-by", "krateo"), ""},
		"through the platform, and a release":  {platformRelease, "Helm"},
		"through the platform, and a tool":     {platformTool, "example"},
		"through the platform, and controlled": {platformOwned, "Example first"},
		"the platform's name in capitals":      {label("app.kubernetes.io/managed-by", "Krateo"), "Krateo"},
		"a Helm release":                       {annotation("meta.helm.sh/release-name", "x"), "Helm"},
		"Argo CD, by label":                    {label("argocd.argoproj.io/instance", "x"), "Argo CD"},
		"Argo CD, by annotation":               {annotation("argocd.argoproj.io/tracking-id", "x"), "Argo CD"},
		"Flux, a kustomization":                {label("kustomize.toolkit.fluxcd.io/name", "x"), "Flux"},
		"Flux, a release":                      {label("helm.toolkit.fluxcd.io/name", "x"), "Flux"},
		"controlled by another object":         {owned(&yes), "Example first"},
		"owned, and not controlled":            {owned(&no), ""},
		"owned, and nothing is said":           {owned(nil), ""},
		"the tool comes before the rest":       {both, "Flux"},
	} {
		if got := By(&c.obj); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}
