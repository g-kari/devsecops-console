package web

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestResolutionProofIsLocalReadOnlyAndRequiresEvidence(t *testing.T) {
	s, db := newFindingsAPITestServer(t)
	id, _ := seedConsoleTrivy(t, db)
	before := nativeSnapshot(t, db)
	h := s.Handler()
	for _, remote := range []bool{false, true} {
		r := httptest.NewRequest("GET", "http://localhost:8999/findings/"+id, nil)
		r.RemoteAddr = "127.0.0.1:12345"
		if remote {
			r.Header.Set("Forwarded", "for=example")
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		body := w.Body.String()
		if w.Code != 200 || strings.Contains(body, "解消の証拠あり") || strings.Contains(body, "解消の証拠 · 証拠不足") == remote {
			t.Fatalf("unexpected proof remote=%t status=%d", remote, w.Code)
		}
		if !remote {
			for _, label := range []string{"GitHub 修正 PR", "対象 SHA の CI", "本番への配備", "Trivy 再検査", "元の観測に環境の記録なし"} {
				if !strings.Contains(body, label) {
					t.Errorf("missing %s", label)
				}
			}
		}
	}
	if before != nativeSnapshot(t, db) {
		t.Fatal("read changed evidence")
	}
}
