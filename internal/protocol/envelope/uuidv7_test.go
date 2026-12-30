package envelope

import (
	"testing"
	"time"
)

func TestNewUUIDv7AndValidate(t *testing.T) {
	t1 := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	t2 := t1.Add(5 * time.Millisecond)

	id1, err := NewUUIDv7At(t1)
	if err != nil {
		t.Fatalf("NewUUIDv7At(t1) error: %v", err)
	}
	id2, err := NewUUIDv7At(t2)
	if err != nil {
		t.Fatalf("NewUUIDv7At(t2) error: %v", err)
	}
	if err := ValidateUUIDv7(id1); err != nil {
		t.Fatalf("ValidateUUIDv7(%q) error: %v", id1, err)
	}
	if err := ValidateUUIDv7(id2); err != nil {
		t.Fatalf("ValidateUUIDv7(%q) error: %v", id2, err)
	}
	if !(id1 < id2) {
		t.Fatalf("expected time-ordered UUIDv7: %s < %s", id1, id2)
	}
	// Official ADR0647 fixture UUIDv7 must validate cleanly.
	if err := ValidateUUIDv7("01920000-0000-7000-8000-000000000001"); err != nil {
		t.Fatalf("ADR0647 UUIDv7 fixture rejected: %v", err)
	}
}

func TestValidateUUIDv7RejectsNonV7(t *testing.T) {
	invalid := []string{
		"",
		"not-a-uuid",
		"550e8400-e29b-41d4-a716-446655440000", // UUIDv4
		"01920000-0000-7000-0000-000000000001", // invalid variant
		"01920000-0000-7000-8000-00000000000g", // invalid hex
	}
	for _, v := range invalid {
		if err := ValidateUUIDv7(v); err == nil {
			t.Errorf("expected ValidateUUIDv7(%q) to fail", v)
		}
	}
}
