package credentials

// SealedKV stores secrets in an AES-256-GCM encrypted file on disk using a
// caller-supplied 32-byte Data Encryption Key (DEK) held only in memory.
//
// Unlike EncryptedKV (which derives its AES key from server.key on disk),
// SealedKV never reads a static plaintext key file: callers unwrap the DEK
// from a platform-appropriate root of trust at startup (for example,
// systemd-creds / TPM2 on Linux, PAM + Argon2id on non-TPM Linux hosts,
// Keychain/Secure Enclave on macOS, or DPAPI/TPM on Windows) and pass the
// 32-byte key into NewSealedKV.
//
// File format:
//
//	[12-byte nonce][AES-256-GCM ciphertext of JSON map[string]map[string]string]

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"

	"golang.org/x/crypto/hkdf"
)

const maxDEKFileBytes = 4096

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// SealedKV implements KVReader and KVWriter backed by an AES-256-GCM encrypted
// file keyed by an in-memory 32-byte DEK.
type SealedKV struct {
	secretsPath string
	key         []byte // 32-byte derived AES-256 key (held in memory only)
	mu          sync.RWMutex
}

// NewSealedKV creates a SealedKV backed by secretsPath and keyed from dek.
// dek must be at least 32 bytes (typically a 32-byte random DEK unwrapped at
// service startup). The input slice is domain-separated via HKDF-SHA256 and
// copied internally so callers may zero their buffer immediately.
func NewSealedKV(secretsPath string, dek []byte) (*SealedKV, error) {
	if secretsPath == "" {
		return nil, errors.New("sealed_kv: secretsPath is required")
	}
	if len(dek) < 32 {
		return nil, fmt.Errorf("sealed_kv: DEK must be at least 32 bytes (got %d)", len(dek))
	}
	salt := sha256.Sum256([]byte("agentkms-sealed-kv-v1"))
	r := hkdf.New(sha256.New, dek, salt[:], []byte("agentkms-sealed-kv-aes256gcm"))
	derived := make([]byte, 32)
	if _, err := io.ReadFull(r, derived); err != nil {
		return nil, fmt.Errorf("sealed_kv: HKDF key derivation failed: %w", err)
	}
	return &SealedKV{
		secretsPath: secretsPath,
		key:         derived,
	}, nil
}

// NewSealedKVFromFile loads raw DEK bytes from dekPath (e.g. a systemd
// $CREDENTIALS_DIRECTORY/cache-dek tmpfs file), constructs a SealedKV, and
// zeroes the temporary buffer before returning.
func NewSealedKVFromFile(secretsPath, dekPath string) (*SealedKV, error) {
	f, err := os.Open(dekPath)
	if err != nil {
		return nil, fmt.Errorf("sealed_kv: reading DEK file %q: %w", dekPath, err)
	}
	defer f.Close()

	raw, err := io.ReadAll(io.LimitReader(f, maxDEKFileBytes+1))
	if err != nil {
		zeroBytes(raw)
		return nil, fmt.Errorf("sealed_kv: reading DEK file %q: %w", dekPath, err)
	}
	defer zeroBytes(raw)
	if len(raw) > maxDEKFileBytes {
		return nil, fmt.Errorf("sealed_kv: DEK file %q exceeds %d bytes", dekPath, maxDEKFileBytes)
	}
	return NewSealedKV(secretsPath, raw)
}

// Close zeroes the in-memory encryption key. Subsequent calls will fail.
func (s *SealedKV) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	zeroBytes(s.key)
	s.key = nil
}

// GetSecret implements KVReader.
func (s *SealedKV) GetSecret(_ context.Context, path string) (map[string]string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	all, err := s.loadAllLocked()
	if err != nil {
		return nil, err
	}
	fields, ok := all[path]
	if !ok {
		return nil, fmt.Errorf("%w: path %q not found", ErrCredentialNotFound, path)
	}
	out := make(map[string]string, len(fields))
	for k, v := range fields {
		out[k] = v
	}
	return out, nil
}

// SetSecret implements KVWriter.
func (s *SealedKV) SetSecret(_ context.Context, path string, fields map[string]string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	all, err := s.loadAllLocked()
	if err != nil && !errors.Is(err, errFileNotFound) {
		return err
	}
	if all == nil {
		all = make(map[string]map[string]string)
	}
	copied := make(map[string]string, len(fields))
	for k, v := range fields {
		copied[k] = v
	}
	all[path] = copied
	return s.saveAllLocked(all)
}

// DeleteSecret implements KVWriter.
func (s *SealedKV) DeleteSecret(_ context.Context, path string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	all, err := s.loadAllLocked()
	if err != nil {
		if errors.Is(err, errFileNotFound) {
			return nil
		}
		return err
	}
	delete(all, path)
	return s.saveAllLocked(all)
}

// ListPaths implements KVWriter.
func (s *SealedKV) ListPaths(_ context.Context) ([]string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	all, err := s.loadAllLocked()
	if err != nil {
		if errors.Is(err, errFileNotFound) {
			return nil, nil
		}
		return nil, err
	}
	paths := make([]string, 0, len(all))
	for p := range all {
		paths = append(paths, p)
	}
	return paths, nil
}

func (s *SealedKV) loadAllLocked() (map[string]map[string]string, error) {
	if len(s.key) != 32 {
		return nil, errors.New("sealed_kv: store is closed")
	}
	if _, err := os.Stat(s.secretsPath); errors.Is(err, os.ErrNotExist) {
		return nil, errFileNotFound
	} else if err != nil {
		return nil, fmt.Errorf("sealed_kv: stat %q: %w", s.secretsPath, err)
	}
	ciphertext, err := os.ReadFile(s.secretsPath)
	if err != nil {
		return nil, fmt.Errorf("sealed_kv: reading %q: %w", s.secretsPath, err)
	}
	plaintext, err := aesgcmDecrypt(s.key, ciphertext)
	if err != nil {
		return nil, fmt.Errorf("sealed_kv: decryption failed (wrong DEK or corrupted file): %w", err)
	}
	defer zeroBytes(plaintext)

	var all map[string]map[string]string
	if err := json.Unmarshal(plaintext, &all); err != nil {
		return nil, fmt.Errorf("sealed_kv: parsing decrypted data: %w", err)
	}
	return all, nil
}

func (s *SealedKV) saveAllLocked(all map[string]map[string]string) error {
	if len(s.key) != 32 {
		return errors.New("sealed_kv: store is closed")
	}
	if err := os.MkdirAll(filepath.Dir(s.secretsPath), 0o700); err != nil {
		return fmt.Errorf("sealed_kv: creating parent dir: %w", err)
	}
	plaintext, err := json.Marshal(all)
	if err != nil {
		return fmt.Errorf("sealed_kv: marshalling: %w", err)
	}
	defer zeroBytes(plaintext)

	ciphertext, err := aesgcmEncrypt(s.key, plaintext)
	if err != nil {
		return fmt.Errorf("sealed_kv: encryption failed: %w", err)
	}
	tmpPath := s.secretsPath + ".tmp"
	f, err := os.OpenFile(tmpPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("sealed_kv: opening temp file: %w", err)
	}
	if _, err := f.Write(ciphertext); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return fmt.Errorf("sealed_kv: writing temp file: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return fmt.Errorf("sealed_kv: fsync temp file: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("sealed_kv: closing temp file: %w", err)
	}
	if err := os.Rename(tmpPath, s.secretsPath); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("sealed_kv: atomic rename failed: %w", err)
	}
	return nil
}
