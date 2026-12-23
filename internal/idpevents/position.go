package idpevents

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"sync"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	corev1client "k8s.io/client-go/kubernetes/typed/core/v1"
	"k8s.io/client-go/util/retry"
)

// Seen is an event the reader has dealt with: written, or deliberately not written.
type Seen struct {
	ID   string `json:"i"`
	Time int64  `json:"t"`
}

// Position is how far one realm has been read: the time (milliseconds) of the newest event dealt with, and the ids of
// every event dealt with in the overlap window before it. A restart asks the provider again from the start of the
// window and passes over these ids, so an event is not written twice.
type Position struct {
	Version int    `json:"v"`
	Time    int64  `json:"t"`
	IDs     []Seen `json:"ids"`
	// From, when above zero, is the earliest time a pass may start at: the window was shortened because it held more
	// events than the position can keep, so the pass does not start before the oldest id that was kept.
	From int64 `json:"f,omitempty"`
}

const positionVersion = 1

// A PositionStore keeps one Position per realm.
type PositionStore interface {
	// Load returns the stored position; found is false when there is none (the first start of this realm).
	Load(ctx context.Context, realm string) (pos Position, found bool, err error)
	// Save stores the position.
	Save(ctx context.Context, realm string, pos Position) error
}

// realmKeyRe is what a realm name may look like to be a key of a ConfigMap.
var realmKeyRe = regexp.MustCompile(`^[-._a-zA-Z0-9]{1,253}$`)

// ValidRealmKey reports whether realm can be the key of its position in the ConfigMap.
func ValidRealmKey(realm string) bool { return realmKeyRe.MatchString(realm) }

// KubeStore keeps the positions in the data of one ConfigMap, a key per realm. The ConfigMap is made by the chart: the
// reader has the right to read and update that one object and no other.
type KubeStore struct {
	ConfigMaps corev1client.ConfigMapInterface
	Name       string
}

// Load implements PositionStore.
func (s *KubeStore) Load(ctx context.Context, realm string) (Position, bool, error) {
	cm, err := s.ConfigMaps.Get(ctx, s.Name, metav1.GetOptions{})
	if err != nil {
		if apierrors.IsNotFound(err) {
			return Position{}, false, fmt.Errorf("the position object %q does not exist (the chart makes it)", s.Name)
		}
		return Position{}, false, err
	}
	raw, ok := cm.Data[realm]
	if !ok {
		return Position{}, false, nil
	}
	var p Position
	if err := json.Unmarshal([]byte(raw), &p); err != nil {
		return Position{}, false, fmt.Errorf("the stored position of the realm cannot be read: %w", err)
	}
	if p.Version != positionVersion {
		return Position{}, false, fmt.Errorf("the stored position has version %d, this reader knows %d", p.Version, positionVersion)
	}
	return p, true, nil
}

// Save implements PositionStore.
func (s *KubeStore) Save(ctx context.Context, realm string, pos Position) error {
	pos.Version = positionVersion
	raw, err := json.Marshal(pos)
	if err != nil {
		return err
	}
	return retry.RetryOnConflict(retry.DefaultRetry, func() error {
		cm, err := s.ConfigMaps.Get(ctx, s.Name, metav1.GetOptions{})
		if err != nil {
			return err
		}
		if cm.Data == nil {
			cm.Data = map[string]string{}
		}
		cm.Data[realm] = string(raw)
		_, err = s.ConfigMaps.Update(ctx, cm, metav1.UpdateOptions{})
		return err
	})
}

// MemStore is a PositionStore in memory, for tests. Its Save can be made to fail.
type MemStore struct {
	mu      sync.Mutex
	m       map[string]Position
	SaveErr error
	Saves   int
}

// Load implements PositionStore.
func (s *MemStore) Load(_ context.Context, realm string) (Position, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.m[realm]
	if !ok {
		return Position{}, false, nil
	}
	p.IDs = append([]Seen(nil), p.IDs...)
	return p, true, nil
}

// Save implements PositionStore.
func (s *MemStore) Save(_ context.Context, realm string, pos Position) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.SaveErr != nil {
		return s.SaveErr
	}
	if s.m == nil {
		s.m = map[string]Position{}
	}
	pos.IDs = append([]Seen(nil), pos.IDs...)
	s.m[realm] = pos
	s.Saves++
	return nil
}

// Get returns the stored position of realm, for a test.
func (s *MemStore) Get(realm string) (Position, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.m[realm]
	return p, ok
}
