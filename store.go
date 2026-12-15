package aiauth

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
)

// Store persists credentials keyed by provider ID.
type Store interface {
	// Get returns the stored credential, or (nil, nil) when there is none.
	Get(provider string) (*Credential, error)
	// Put inserts or replaces the credential for c.Provider.
	Put(c *Credential) error
	// Delete removes the credential for provider. Deleting a missing entry is not an error.
	Delete(provider string) error
}

// MemoryStore keeps credentials in memory. It is safe for concurrent use and
// is lost when the process exits.
type MemoryStore struct {
	mu    sync.Mutex
	items map[string]Credential
}

// NewMemoryStore returns an empty in-memory store.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{items: map[string]Credential{}}
}

func (s *MemoryStore) Get(provider string) (*Credential, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.items[provider]
	if !ok {
		return nil, nil
	}
	return c.clone(), nil
}

func (s *MemoryStore) Put(c *Credential) error {
	if c == nil || c.Provider == "" {
		return errors.New("aiauth: credential has no provider")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.items[c.Provider] = *c
	return nil
}

func (s *MemoryStore) Delete(provider string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.items, provider)
	return nil
}

// FileStore keeps credentials in a JSON file with mode 0600. Writes are atomic
// (temp file and rename). The file contains secrets, so keep it out of version control.
type FileStore struct {
	path string
	mu   sync.Mutex
}

// NewFileStore returns a store backed by the file at path. The file and its
// parent directory are created on first write.
func NewFileStore(path string) *FileStore {
	return &FileStore{path: path}
}

// DefaultFileStorePath returns <user config dir>/aiauth/auth.json.
func DefaultFileStorePath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "aiauth", "auth.json"), nil
}

// Path returns the file this store reads and writes.
func (s *FileStore) Path() string { return s.path }

func (s *FileStore) load() (map[string]Credential, error) {
	items := map[string]Credential{}
	b, err := os.ReadFile(s.path)
	if errors.Is(err, fs.ErrNotExist) {
		return items, nil
	}
	if err != nil {
		return nil, err
	}
	if len(bytes.TrimSpace(b)) == 0 {
		return items, nil
	}
	if err := json.Unmarshal(b, &items); err != nil {
		return nil, fmt.Errorf("aiauth: parse %s: %w", s.path, err)
	}
	return items, nil
}

func (s *FileStore) save(items map[string]Credential) error {
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(items, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".auth-*.json") // created with mode 0600
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // no-op after a successful rename

	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil { // flush before rename so a crash cannot leave an empty file
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, s.path)
}

func (s *FileStore) Get(provider string) (*Credential, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	items, err := s.load()
	if err != nil {
		return nil, err
	}
	c, ok := items[provider]
	if !ok {
		return nil, nil
	}
	return c.clone(), nil
}

func (s *FileStore) Put(c *Credential) error {
	if c == nil || c.Provider == "" {
		return errors.New("aiauth: credential has no provider")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	items, err := s.load()
	if err != nil {
		return err
	}
	items[c.Provider] = *c
	return s.save(items)
}

func (s *FileStore) Delete(provider string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	items, err := s.load()
	if err != nil {
		return err
	}
	if _, ok := items[provider]; !ok {
		return nil
	}
	delete(items, provider)
	return s.save(items)
}
