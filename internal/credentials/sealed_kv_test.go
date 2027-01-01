package credentials

import (
	"context"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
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
	if err := kv.SetSecret(ctx, "kv/data/secrets/desktop/host/login/item1", map[string]string{"value": "hello"}); err != nil {
		t.Fatalf("SetSecret: %v", err)
	}

	got, err := kv.GetSecret(ctx, "kv/data/secrets/desktop/host/login/item1")
	if err != nil {
		t.Fatalf("GetSecret: %v", err)
	}
	if got["value"] != "hello" {
		t.Fatalf("want hello, got %q", got["value"])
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

	// Close zeroes key and blocks further reads
	kv.Close()
	if _, err := kv.ListPaths(ctx); err == nil {
		t.Fatal("expected error after Close")
	}
}

func TestSealedKV_FromFileAndShortDEK(t *testing.T) {
	dir := t.TempDir()
	if _, err := NewSealedKV(filepath.Join(dir, "x.enc"), []byte("too-short")); err == nil {
		t.Fatal("expected error for short DEK")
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
