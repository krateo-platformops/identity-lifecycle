package idpevents

import (
	"context"
	"errors"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	corev1client "k8s.io/client-go/kubernetes/typed/core/v1"
)

// fakeConfigMaps is one ConfigMap behind the two calls the store makes. It can answer a conflict to an update.
type fakeConfigMaps struct {
	corev1client.ConfigMapInterface
	cm        *corev1.ConfigMap
	conflicts int
	updates   int
}

func (f *fakeConfigMaps) Get(_ context.Context, name string, _ metav1.GetOptions) (*corev1.ConfigMap, error) {
	if f.cm == nil || f.cm.Name != name {
		return nil, apierrors.NewNotFound(schema.GroupResource{Resource: "configmaps"}, name)
	}
	return f.cm.DeepCopy(), nil
}

func (f *fakeConfigMaps) Update(_ context.Context, cm *corev1.ConfigMap, _ metav1.UpdateOptions) (*corev1.ConfigMap, error) {
	f.updates++
	if f.conflicts > 0 {
		f.conflicts--
		return nil, apierrors.NewConflict(schema.GroupResource{Resource: "configmaps"}, cm.Name, errors.New("changed"))
	}
	f.cm = cm.DeepCopy()
	return cm, nil
}

func TestThePositionIsKeptPerRealmInOneConfigMapAndSurvivesAConflict(t *testing.T) {
	cms := &fakeConfigMaps{cm: &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "positions"}}, conflicts: 2}
	s := &KubeStore{ConfigMaps: cms, Name: "positions"}
	ctx := context.Background()
	if _, found, err := s.Load(ctx, "example"); err != nil || found {
		t.Fatalf("a realm never read has no position: %v %v", found, err)
	}
	want := Position{Time: 1234, IDs: []Seen{{ID: "a", Time: 1200}, {ID: "b", Time: 1234}}}
	if err := s.Save(ctx, "example", want); err != nil {
		t.Fatal(err)
	}
	if err := s.Save(ctx, "other", Position{Time: 5}); err != nil {
		t.Fatal(err)
	}
	if cms.updates != 4 {
		t.Fatalf("two conflicts and two saves are 4 updates, got %d", cms.updates)
	}
	got, found, err := s.Load(ctx, "example")
	if err != nil || !found || got.Time != 1234 || len(got.IDs) != 2 || got.IDs[1] != (Seen{ID: "b", Time: 1234}) {
		t.Fatalf("%+v %v %v", got, found, err)
	}
	if other, _, _ := s.Load(ctx, "other"); other.Time != 5 {
		t.Fatalf("the other realm's position was touched: %+v", other)
	}
}

func TestAMissingPositionObjectIsAnErrorThatSaysTheChartMakesIt(t *testing.T) {
	s := &KubeStore{ConfigMaps: &fakeConfigMaps{}, Name: "positions"}
	_, _, err := s.Load(context.Background(), "example")
	if err == nil || !strings.Contains(err.Error(), "chart") {
		t.Fatalf("got %v", err)
	}
}

func TestAStoredPositionOfAnotherVersionOrOfNoSenseIsRefusedNotIgnored(t *testing.T) {
	for name, raw := range map[string]string{"version": `{"v":2,"t":1}`, "garbage": `not json`} {
		cms := &fakeConfigMaps{cm: &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "p"}, Data: map[string]string{"example": raw}}}
		if _, found, err := (&KubeStore{ConfigMaps: cms, Name: "p"}).Load(context.Background(), "example"); err == nil || found {
			t.Fatalf("%s: found=%v err=%v", name, found, err)
		}
	}
}
