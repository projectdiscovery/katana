package queue

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSnapshotListsPendingAndHandedOutItems(t *testing.T) {
	for _, strategy := range []string{"depth-first", "breadth-first", "priority"} {
		t.Run(strategy, func(t *testing.T) {
			q, err := New(strategy)
			require.NoError(t, err)
			q.EnableTracking()
			for i, name := range []string{"a", "b", "c"} {
				q.Push(name, i)
			}

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			items := q.PopWithContext(ctx)
			first := <-items

			// the popping goroutine may already hold the next item while it waits
			// for a receiver: it is handed out, so it is active and not pending
			pending, active := q.Snapshot()
			require.Contains(t, active, first)
			require.NotContains(t, pending, first)
			require.ElementsMatch(t, []interface{}{"a", "b", "c"}, append(append([]interface{}{}, pending...), active...),
				"every item is pending or active, none is lost or repeated")

			q.DoneItem(first)
			_, active = q.Snapshot()
			require.NotContains(t, active, first, "a finished item is no longer active")
		})
	}
}

func TestSnapshotWithoutTrackingHasNoActiveItems(t *testing.T) {
	q, err := New("breadth-first")
	require.NoError(t, err)
	q.Push("a", 0)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	first := <-q.PopWithContext(ctx)
	require.Equal(t, "a", first)

	pending, active := q.Snapshot()
	require.Empty(t, pending)
	require.Empty(t, active)
	q.Done()
}
