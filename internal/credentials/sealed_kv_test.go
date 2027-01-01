package credentials

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestSealedKV_RoundTripAndWrongKey(t *testing.T) {
	dir := t.TempDir()
	storePath := filepath.Join(dir, "cache.enc")

	dek := make([]byte, 32)
	if _, err := rand.Read(dek); err != nil {
		t.Fatal(err)
	}
	kv, err := NewSealedKV(storePath, dek)
	if err != nil {
		t.Fatalf("NewSealedKV: %v", err)
	}

	ctx := context.Background()
	if err := kv.SetSecret(ctx, "kv/data/secrets/desktop/host/login/item1", map[string]string{
		"label": "Test Item",
		"value": "hello",
	}); err != nil {
		t.Fatalf("SetSecret: %v", err)
	}

	got, err := kv.GetSecret(ctx, "kv/data/secrets/desktop/host/login/item1")
	if err != nil {
		t.Fatalf("GetSecret: %v", err)
	}
	if got["value"] != "hello" {
		t.Fatalf("want hello, got %q", got["value"])
	}

	// Overwrite existing secret
	if err := kv.SetSecret(ctx, "kv/data/secrets/desktop/host/login/item1", map[string]string{
		"label": "Test Item",
		"value": "updated",
	}); err != nil {
		t.Fatalf("SetSecret overwrite: %v", err)
	}
	got, err = kv.GetSecret(ctx, "kv/data/secrets/desktop/host/login/item1")
	if err != nil || got["value"] != "updated" {
		t.Fatalf("expected updated, got %v err=%v", got, err)
	}

	paths, err := kv.ListPaths(ctx)
	if err != nil || len(paths) != 1 {
		t.Fatalf("ListPaths: got %v, err=%v", paths, err)
	}

	// Wrong DEK must fail decryption
	wrongDEK := make([]byte, 32)
	_, _ = rand.Read(wrongDEK)
	kvWrong, err := NewSealedKV(storePath, wrongDEK)
	if err != nil {
		t.Fatalf("NewSealedKV wrong: %v", err)
	}
	if _, err := kvWrong.GetSecret(ctx, "kv/data/secrets/desktop/host/login/item1"); err == nil {
		t.Fatal("expected decryption failure with wrong DEK")
	}

	// Delete and verify not found
	if err := kv.DeleteSecret(ctx, "kv/data/secrets/desktop/host/login/item1"); err != nil {
		t.Fatalf("DeleteSecret: %v", err)
	}
	if _, err := kv.GetSecret(ctx, "kv/data/secrets/desktop/host/login/item1"); !errors.Is(err, ErrCredentialNotFound) {
		t.Fatalf("expected ErrCredentialNotFound, got %v", err)
	}

	// Close zeroes key and blocks all operations
	kv.Close()
	if _, err := kv.ListPaths(ctx); err == nil {
		t.Fatal("expected ListPaths error after Close")
	}
	if _, err := kv.GetSecret(ctx, "kv/data/secrets/desktop/host/login/item1"); err == nil {
		t.Fatal("expected GetSecret error after Close")
	}
	if err := kv.SetSecret(ctx, "kv/data/secrets/desktop/host/login/item1", map[string]string{"k": "v"}); err == nil {
		t.Fatal("expected SetSecret error after Close")
	}
	if err := kv.DeleteSecret(ctx, "kv/data/secrets/desktop/host/login/item1"); err == nil {
		t.Fatal("expected DeleteSecret error after Close")
	}
}

func TestSealedKV_FromFileAndValidation(t *testing.T) {
	dir := t.TempDir()
	if _, err := NewSealedKV("", make([]byte, 32)); err == nil {
		t.Fatal("expected error for empty secretsPath")
	}
	if _, err := NewSealedKV(filepath.Join(dir, "x.enc"), []byte("too-short")); err == nil {
		t.Fatal("expected error for short DEK")
	}
	if _, err := NewSealedKVFromFile(filepath.Join(dir, "x.enc"), filepath.Join(dir, "nonexistent")); err == nil {
		t.Fatal("expected error for missing DEK file")
	}

	oversized := make([]byte, maxDEKFileBytes+10)
	bigFile := filepath.Join(dir, "big.dek")
	if err := os.WriteFile(bigFile, oversized, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewSealedKVFromFile(filepath.Join(dir, "x.enc"), bigFile); err == nil {
		t.Fatal("expected error for oversized DEK file")
	}

	dekFile := filepath.Join(dir, "dek")
	dek := make([]byte, 32)
	_, _ = rand.Read(dek)
	if err := os.WriteFile(dekFile, dek, 0o600); err != nil {
		t.Fatal(err)
	}
	kv, err := NewSealedKVFromFile(filepath.Join(dir, "store.enc"), dekFile)
	if err != nil {
		t.Fatalf("NewSealedKVFromFile: %v", err)
	}
	if err := kv.SetSecret(context.Background(), "kv/data/secrets/a/b", map[string]string{"k": "v"}); err != nil {
		t.Fatalf("SetSecret: %v", err)
	}
}

func TestSealedKV_ConcurrentAccess(t *testing.T) {
	dir := t.TempDir()
	dek := make([]byte, 32)
	_, _ = rand.Read(dek)
	kv, err := NewSealedKV(filepath.Join(dir, "concurrent.enc"), dek)
	if err != nil {
		t.Fatal(err)
	}
	defer kv.Close()

	ctx := context.Background()
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			p := fmt.Sprintf("kv/data/secrets/item-%d", n)
			if err := kv.SetSecret(ctx, p, map[string]string{"v": fmt.Sprintf("%d", n)}); err != nil {
				t.Errorf("SetSecret %d: %v", n, err)
				return
			}
			got, err := kv.GetSecret(ctx, p)
			if err != nil {
				t.Errorf("GetSecret %d: %v", n, err)
				return
			}
			if got["v"] != fmt.Sprintf("%d", n) {
				t.Errorf("mismatch for %d: %v", n, got)
			}
		}(i)
	}
	wg.Wait()
}
