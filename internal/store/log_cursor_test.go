package store

import (
	"strconv"
	"sync"
	"testing"

	"github.com/g-kari/dependabot-alert-notice/internal/model"
)

func TestLogCursorConcurrentAppend(t *testing.T) {
	var s Store
	ch := s.SubscribeLogs()
	var wg sync.WaitGroup
	for id := 1; id <= 128; id++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			s.AddLog(model.LogEntry{Message: strconv.Itoa(id)})
		}(id)
	}
	rows := s.ListLogs()
	wg.Wait()
	s.UnsubscribeLogs(ch)
	for range ch {
		rows = append(rows, s.LogsFrom(len(rows))...)
	}
	if len(rows) != 128 {
		t.Fatalf("got %d rows", len(rows))
	}
	seen := make(map[string]bool)
	for _, row := range rows {
		if seen[row.Message] {
			t.Fatal("duplicate row")
		}
		seen[row.Message] = true
	}
}
