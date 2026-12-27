package ctwatch

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

// stateVersion is the current state file format.
const stateVersion = 1

// SeenCert records a certificate that has already been reported.
type SeenCert struct {
	FirstSeen time.Time `json:"first_seen"`
	NotAfter  time.Time `json:"not_after"`
}

// LogState records how far a CT log has been read.
type LogState struct {
	// Next is the index of the next entry to read.
	Next      uint64    `json:"next"`
	UpdatedAt time.Time `json:"updated_at"`
}

// State is the small JSON file that lets ctwatch report each certificate
// only once and resume log tailing where it stopped.
type State struct {
	Version int                 `json:"version"`
	Seen    map[string]SeenCert `json:"seen"`
	Logs    map[string]LogState `json:"logs"`

	path string
}

// LoadState reads the state file at path. A missing file yields an empty
// state and fresh == true, which callers use to establish a baseline
// instead of reporting every existing certificate.
func LoadState(path string) (state *State, fresh bool, err error) {
	s := &State{Version: stateVersion, Seen: map[string]SeenCert{}, Logs: map[string]LogState{}, path: path}
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return s, true, nil
	}
	if err != nil {
		return nil, false, err
	}
	if err := json.Unmarshal(data, s); err != nil {
		return nil, false, fmt.Errorf("state file %s is corrupt: %w", path, err)
	}
	if s.Version != stateVersion {
		return nil, false, fmt.Errorf("state file %s has unsupported version %d", path, s.Version)
	}
	if s.Seen == nil {
		s.Seen = map[string]SeenCert{}
	}
	if s.Logs == nil {
		s.Logs = map[string]LogState{}
	}
	s.path = path
	return s, false, nil
}

// IsSeen reports whether a certificate with this key was recorded.
func (s *State) IsSeen(key string) bool {
	_, ok := s.Seen[key]
	return ok
}

// MarkSeen records c and reports whether it was new.
func (s *State) MarkSeen(c Cert, now time.Time) bool {
	if prev, ok := s.Seen[c.Key]; ok {
		if c.NotAfter.After(prev.NotAfter) {
			prev.NotAfter = c.NotAfter
			s.Seen[c.Key] = prev
		}
		return false
	}
	s.Seen[c.Key] = SeenCert{FirstSeen: now.UTC(), NotAfter: c.NotAfter.UTC()}
	return true
}

// Prune forgets certificates that expired more than grace ago, so the file
// does not grow forever, and returns how many were removed. Callers must
// ignore certificates that expired before the same cutoff, otherwise a
// search source would report them again.
func (s *State) Prune(now time.Time, grace time.Duration) int {
	cutoff := now.Add(-grace)
	removed := 0
	for key, seen := range s.Seen {
		if !seen.NotAfter.IsZero() && seen.NotAfter.Before(cutoff) {
			delete(s.Seen, key)
			removed++
		}
	}
	return removed
}

// Save writes the state atomically (temporary file and rename). The file is
// created with permissions 0600 on Unix.
func (s *State) Save() error {
	if s.path == "" {
		return errors.New("state has no file path")
	}
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	dir := filepath.Dir(s.path)
	tmp, err := os.CreateTemp(dir, ".ctwatch-state-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() {
		if tmpName != "" {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, s.path); err != nil {
		return err
	}
	tmpName = ""
	return nil
}
