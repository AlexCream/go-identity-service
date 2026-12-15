package sessioncleanup

import (
	"context"
	"errors"
	"testing"
	"time"
)

type fakeStore struct {
	pending int64
	calls   int
	cutoffs []time.Time
	err     error
}

func (s *fakeStore) DeleteStale(_ context.Context, cutoff time.Time, limit int) (int64, error) {
	s.calls++
	s.cutoffs = append(s.cutoffs, cutoff)

	if s.err != nil {
		return 0, s.err
	}

	n := s.pending
	if n > int64(limit) {
		n = int64(limit)
	}

	s.pending -= n

	return n, nil
}

func TestRunOnceDeletesInBatchesUntilEmpty(t *testing.T) {
	now := time.Date(2026, 11, 13, 12, 0, 0, 0, time.UTC)
	store := &fakeStore{pending: 25}

	cleaner := &Cleaner{
		Store:     store,
		Retention: 7 * 24 * time.Hour,
		BatchSize: 10,
		Now:       func() time.Time { return now },
	}

	if got := cleaner.RunOnce(context.Background()); got != 25 {
		t.Fatalf("RunOnce borro %d, se esperaban 25", got)
	}

	// 10 + 10 + 5: el lote incompleto indica que ya no queda nada.
	if store.calls != 3 {
		t.Fatalf("se esperaban 3 lotes, hubo %d", store.calls)
	}

	want := now.Add(-7 * 24 * time.Hour)
	for _, cutoff := range store.cutoffs {
		if !cutoff.Equal(want) {
			t.Fatalf("cutoff %v, se esperaba %v", cutoff, want)
		}
	}
}

func TestRunOnceDefaultsToSevenDays(t *testing.T) {
	now := time.Date(2026, 11, 13, 12, 0, 0, 0, time.UTC)
	store := &fakeStore{}

	cleaner := &Cleaner{Store: store, Now: func() time.Time { return now }}
	cleaner.RunOnce(context.Background())

	if want := now.Add(-7 * 24 * time.Hour); !store.cutoffs[0].Equal(want) {
		t.Fatalf("cutoff %v, se esperaba %v", store.cutoffs[0], want)
	}
}

func TestRunOnceStopsOnError(t *testing.T) {
	store := &fakeStore{pending: 100, err: errors.New("db caida")}

	cleaner := &Cleaner{Store: store, BatchSize: 10}

	if got := cleaner.RunOnce(context.Background()); got != 0 {
		t.Fatalf("RunOnce borro %d, se esperaban 0", got)
	}

	if store.calls != 1 {
		t.Fatalf("se esperaba 1 intento, hubo %d", store.calls)
	}
}
