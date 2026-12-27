package ctwatch

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestStateLifecycle(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	s, fresh, err := LoadState(path)
	if err != nil || !fresh {
		t.Fatalf("LoadState(missing) = %v, fresh %v", err, fresh)
	}
	now := time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC)
	a := Cert{Key: "a1", NotAfter: now.Add(48 * time.Hour)}
	if !s.MarkSeen(a, now) {
		t.Error("first MarkSeen should report a new certificate")
	}
	if s.MarkSeen(a, now.Add(time.Hour)) {
		t.Error("second MarkSeen should not")
	}
	if !s.IsSeen("a1") || s.IsSeen("b2") {
		t.Error("IsSeen")
	}
	// A renewal reported under the same key extends the remembered expiry.
	s.MarkSeen(Cert{Key: "a1", NotAfter: now.Add(96 * time.Hour)}, now)
	if got := s.Seen["a1"].NotAfter; !got.Equal(now.Add(96 * time.Hour)) {
		t.Errorf("NotAfter = %v", got)
	}
	s.MarkSeen(Cert{Key: "old", NotAfter: now.Add(-40 * 24 * time.Hour)}, now)
	s.Logs["https://ct.example.net/log/"] = LogState{Next: 42, UpdatedAt: now}
	if removed := s.Prune(now, 30*24*time.Hour); removed != 1 || s.IsSeen("old") {
		t.Errorf("Prune removed %d", removed)
	}
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}

	loaded, fresh, err := LoadState(path)
	if err != nil || fresh {
		t.Fatalf("LoadState = %v, fresh %v", err, fresh)
	}
	if !loaded.IsSeen("a1") || loaded.Logs["https://ct.example.net/log/"].Next != 42 {
		t.Errorf("round trip lost data: %+v", loaded)
	}
	if !loaded.Seen["a1"].FirstSeen.Equal(now) {
		t.Errorf("first seen %v", loaded.Seen["a1"].FirstSeen)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Errorf("permissions %v", perm)
		}
	}
	// No temporary files are left behind.
	entries, _ := os.ReadDir(filepath.Dir(path))
	if len(entries) != 1 {
		t.Errorf("directory contains %d entries", len(entries))
	}
	// Saving again replaces the file.
	loaded.MarkSeen(Cert{Key: "c3"}, now)
	if err := loaded.Save(); err != nil {
		t.Fatal(err)
	}
	again, _, err := LoadState(path)
	if err != nil || !again.IsSeen("c3") {
		t.Fatalf("second save: %v", err)
	}
}

func TestStateErrors(t *testing.T) {
	dir := t.TempDir()
	corrupt := filepath.Join(dir, "corrupt.json")
	if err := os.WriteFile(corrupt, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadState(corrupt); err == nil || !strings.Contains(err.Error(), "corrupt") {
		t.Errorf("corrupt file: %v", err)
	}
	future := filepath.Join(dir, "future.json")
	if err := os.WriteFile(future, []byte(`{"version": 99}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadState(future); err == nil || !strings.Contains(err.Error(), "version 99") {
		t.Errorf("future version: %v", err)
	}
	empty := filepath.Join(dir, "empty.json")
	if err := os.WriteFile(empty, []byte(`{"version": 1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	s, _, err := LoadState(empty)
	if err != nil || s.Seen == nil || s.Logs == nil {
		t.Errorf("minimal file: %v %+v", err, s)
	}
	if err := (&State{}).Save(); err == nil {
		t.Error("Save without path succeeded")
	}
	missingDir, _, _ := LoadState(filepath.Join(dir, "no", "such", "dir", "state.json"))
	if err := missingDir.Save(); err == nil {
		t.Error("Save into a missing directory succeeded")
	}
}
