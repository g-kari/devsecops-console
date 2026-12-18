package guardduty

import "testing"

func TestSeverityRanges(t *testing.T) {
	for _, c := range []struct {
		value float64
		want  string
	}{
		{0, "UNKNOWN"}, {1, "LOW"}, {3.9, "LOW"}, {4, "MEDIUM"}, {6.9, "MEDIUM"}, {7, "HIGH"}, {8.9, "HIGH"}, {9, "CRITICAL"}, {10, "CRITICAL"}, {11, "UNKNOWN"},
	} {
		if got := severity(c.value); got != c.want {
			t.Errorf("severity(%v)=%q, want %q", c.value, got, c.want)
		}
	}
}
