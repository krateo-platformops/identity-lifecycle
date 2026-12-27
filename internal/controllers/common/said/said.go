// Package said remembers what was last said about an object, so that it is said once.
package said

import (
	"sync"

	"k8s.io/apimachinery/pkg/types"
)

// Said is the last message said about each object, for the life of the process. A condition alone does not do: the pass that
// follows the one that wrote it can still read the object as it was before. A nil *Said remembers nothing.
type Said struct {
	mu   sync.Mutex
	last map[types.UID]string
}

// First records msg as said about the object and reports whether it was not the last thing said about it.
func (s *Said) First(uid types.UID, msg string) bool {
	if s == nil {
		return true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.last[uid] == msg {
		return false
	}
	if s.last == nil {
		s.last = map[types.UID]string{}
	}
	s.last[uid] = msg
	return true
}

// Forget drops what was said about the object: the next message is said again, also the same one.
func (s *Said) Forget(uid types.UID) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.last, uid)
}
