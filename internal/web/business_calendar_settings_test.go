package web

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/g-kari/dependabot-alert-notice/internal/config"
	"github.com/g-kari/dependabot-alert-notice/internal/model"
	"github.com/g-kari/dependabot-alert-notice/internal/webauth"
)

func TestBusinessCalendarSettingsRender(t *testing.T) {
	s, st, _ := newTestServer(t)
	t.Cleanup(func() { _ = st.Close() })
	s.cfg.BusinessCalendar = config.BusinessCalendar{Timezone: "UTC", Holidays: []string{"2026-12-25", "2027-01-01"}}
	s.cfg.ConfigRevision = 7
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/settings", nil))
	body := w.Body.String()
	for _, piece := range []string{
		`href="#business-calendar"`, `id="business-calendar" tabindex="-1"`,
		`action="/settings/business-calendar"`, `name="timezone"`, `value="UTC"`,
		`name="holidays"`, "2026-12-25\n2027-01-01",
	} {
		if !strings.Contains(body, piece) {
			t.Errorf("settings missing %q (status %d)", piece, w.Code)
		}
	}
	_, form, _ := strings.Cut(body, `action="/settings/business-calendar"`)
	form, _, _ = strings.Cut(form, "</form>")
	for _, piece := range []string{`name="revision" value="7"`, `name="csrf_token"`} {
		if !strings.Contains(form, piece) {
			t.Errorf("calendar form missing %q", piece)
		}
	}
}

func TestBusinessCalendarSettingsSave(t *testing.T) {
	old := config.BusinessCalendar{Timezone: "UTC", Holidays: []string{"2026-12-25", "2027-01-01"}}
	for _, tc := range []struct {
		name         string
		form         url.Values
		query        string
		cookie       bool
		want         int
		wantZone     string
		wantHolidays []string
	}{
		{"save valid", url.Values{"timezone": {"Asia/Tokyo"}, "holidays": {"2027-01-11\r\n2027-02-11"}}, "", true, 303, "Asia/Tokyo", []string{"2027-01-11", "2027-02-11"}},
		{"omit holidays", url.Values{"timezone": {"America/New_York"}}, "", true, 303, "America/New_York", old.Holidays},
		{"omit timezone", url.Values{"holidays": {"2027-02-11"}}, "", true, 303, old.Timezone, []string{"2027-02-11"}},
		{"clear holidays", url.Values{"holidays": {""}}, "", true, 303, old.Timezone, nil},
		{"default timezone", url.Values{"timezone": {""}}, "", true, 303, "", old.Holidays},
		{"duplicates normalized", url.Values{"holidays": {" 2027-01-11 \r\n\n2027-01-11\n2027-02-11"}}, "", true, 303, old.Timezone, []string{"2027-01-11", "2027-02-11"}},
		{"invalid timezone atomic", url.Values{"timezone": {"Invalid/Timezone"}, "holidays": {"2027-01-11"}}, "", true, 400, old.Timezone, old.Holidays},
		{"local zone ambiguous", url.Values{"timezone": {"Local"}}, "", true, 400, old.Timezone, old.Holidays},
		{"invalid date atomic", url.Values{"timezone": {"Asia/Tokyo"}, "holidays": {"2027-02-29"}}, "", true, 400, old.Timezone, old.Holidays},
		{"noncanonical date", url.Values{"holidays": {"2027-2-01"}}, "", true, 400, old.Timezone, old.Holidays},
		{"duplicate timezone field", url.Values{"timezone": {"UTC", "Asia/Tokyo"}}, "", true, 400, old.Timezone, old.Holidays},
		{"duplicate holidays field", url.Values{"holidays": {"2027-01-11", "2027-01-12"}}, "", true, 400, old.Timezone, old.Holidays},
		{"query only no change", url.Values{}, "?timezone=Asia%2FTokyo", true, 400, old.Timezone, old.Holidays},
		{"stale revision", url.Values{"revision": {"1"}, "timezone": {"Asia/Tokyo"}}, "", true, 409, old.Timezone, old.Holidays},
		{"duplicate revision", url.Values{"revision": {"7", "8"}, "timezone": {"Asia/Tokyo"}}, "", true, 400, old.Timezone, old.Holidays},
		{"missing CSRF", url.Values{"timezone": {"Asia/Tokyo"}}, "", false, 403, old.Timezone, old.Holidays},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, st, _ := newTestServer(t)
			t.Cleanup(func() { _ = st.Close() })
			s.cfg.BusinessCalendar = old
			s.cfg.ConfigRevision = 7
			s.cfg.NotificationInterval = time.Hour
			s.cfg.Evaluator.AutoEval = true
			s.cfgPath = filepath.Join(t.TempDir(), "config.yaml")
			if err := config.Save(s.cfgPath, s.cfg); err != nil {
				t.Fatal(err)
			}
			before, err := os.ReadFile(s.cfgPath)
			if err != nil {
				t.Fatal(err)
			}
			form := tc.form
			if !form.Has("revision") {
				form.Set("revision", "7")
			}
			reqCookie := httptest.NewRecorder()
			s.Handler().ServeHTTP(reqCookie, httptest.NewRequest(http.MethodGet, "/settings", nil))
			cookies := reqCookie.Result().Cookies()
			if len(cookies) == 0 {
				t.Fatal("missing settings cookie")
			}
			form.Set("csrf_token", cookies[0].Value)
			req := httptest.NewRequest(http.MethodPost, "/settings/business-calendar"+tc.query, strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			if tc.cookie {
				req.AddCookie(cookies[0])
			}
			w := httptest.NewRecorder()
			s.Handler().ServeHTTP(w, req)
			if w.Code != tc.want {
				t.Errorf("status=%d want=%d, %s", w.Code, tc.want, w.Body.String())
			}
			snapshot, err := s.ConfigurationSnapshot()
			if err != nil {
				t.Fatal(err)
			}
			got := snapshot.Config.BusinessCalendar
			loaded, err := config.Load(s.cfgPath)
			if err != nil {
				t.Fatal(err)
			}
			if got.Timezone != tc.wantZone || !slices.Equal(got.Holidays, tc.wantHolidays) || loaded.BusinessCalendar.Timezone != tc.wantZone || !slices.Equal(loaded.BusinessCalendar.Holidays, tc.wantHolidays) {
				t.Errorf("in memory=%+v disk=%+v want zone=%q holidays=%v", got, loaded.BusinessCalendar, tc.wantZone, tc.wantHolidays)
			}
			if snapshot.Config.NotificationInterval != time.Hour || !snapshot.Config.Evaluator.AutoEval {
				t.Fatal("unrelated settings changed")
			}
			revision := uint64(7)
			if tc.want == 303 {
				revision++
				if w.Header().Get("Location") != "/settings?saved=1#business-calendar" {
					t.Errorf("redirect=%q", w.Header().Get("Location"))
				}
				select {
				case <-s.riskConfigChanged:
				default:
					t.Error("risk worker was not notified")
				}
			} else {
				after, err := os.ReadFile(s.cfgPath)
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(before, after) {
					t.Error("invalid save modified config file")
				}
				select {
				case <-s.riskConfigChanged:
					t.Error("rejected save signaled worker")
				default:
				}
			}
			if snapshot.Revision != revision || loaded.ConfigRevision != revision {
				t.Errorf("revision in memory=%d disk=%d want=%d", snapshot.Revision, loaded.ConfigRevision, revision)
			}
		})
	}
}

func TestBusinessCalendarSettingsProtectedModeDenied(t *testing.T) {
	s, st, _ := newTestServer(t)
	t.Cleanup(func() { _ = st.Close() })
	f := newAccessFixture(t, "console", webauth.Admin)
	h := s.protectedHandler(s.routes(), f.gate)
	form := url.Values{"csrf_token": {f.session.token()}, "revision": {"0"}, "timezone": {"UTC"}}
	serveAccess(t, h, f.request("POST", "/settings/business-calendar", form), 403)
	if s.cfg.BusinessCalendar.Timezone != "" || s.cfg.ConfigRevision != 0 {
		t.Fatal("protected route mutated config")
	}
}

func TestBusinessCalendarSettingsSaveFailure(t *testing.T) {
	s, st, _ := newTestServer(t)
	t.Cleanup(func() { _ = st.Close() })
	s.cfg.BusinessCalendar = config.BusinessCalendar{Timezone: "UTC", Holidays: []string{"2026-12-25"}}
	s.cfgPath = filepath.Join(t.TempDir(), "missing", "config.yaml")
	req := httptest.NewRequest(http.MethodPost, "/settings/business-calendar", strings.NewReader("csrf_token=fixture&revision=0&timezone=Asia%2FTokyo&holidays="))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: "csrf_token", Value: "fixture"})
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusInternalServerError || s.cfg.ConfigRevision != 0 || s.cfg.BusinessCalendar.Timezone != "UTC" || !slices.Equal(s.cfg.BusinessCalendar.Holidays, []string{"2026-12-25"}) {
		t.Fatalf("save failure altered config: status=%d config=%+v revision=%d", w.Code, s.cfg.BusinessCalendar, s.cfg.ConfigRevision)
	}
	if _, err := os.Stat(s.cfgPath); !os.IsNotExist(err) {
		t.Fatalf("unexpected persisted file or stat error: %v", err)
	}
	select {
	case <-s.riskConfigChanged:
		t.Error("unsaved calendar signaled recalculation")
	default:
	}
}

func TestBusinessCalendarSettingsAffectsNewDeadlineWithoutExtendingExisting(t *testing.T) {
	s, st, _ := newTestServer(t)
	t.Cleanup(func() { _ = st.Close() })
	ctx := context.Background()
	// UTC Thursday evening is Friday morning in Tokyo. A Monday holiday
	// pushes the Tokyo calendar to Tuesday; timezone alone would choose Monday.
	at := time.Date(2026, 12, 24, 16, 0, 0, 0, time.UTC)
	s.riskWorker.Now = func() time.Time { return at }
	s.cfg.BusinessCalendar.Timezone = "UTC"
	s.cfg.ServiceProfiles = []model.ServiceProfile{{
		ID: "calendar-fixture", Owner: "org", Repo: "api", Environment: model.EnvironmentDevelopment,
		Exposure: model.ExposureInternal, BusinessCriticality: model.RiskStandard, DataClassification: model.RiskInternal,
		IntegrityImpact: model.RiskStandard, MaxOutageMinutes: 1440, PrivilegeScope: model.PrivilegeServiceOnly,
	}}
	add := func(number int, advisory string) {
		st.SaveObserved(&model.AlertRecord{Alert: model.Alert{Owner: "org", Repo: "api", Number: number, CVEID: advisory}, NotifiedAt: at})
	}
	due := func(advisory string) time.Time {
		t.Helper()
		timeline, err := st.LoadRiskTimeline(ctx, "org/api", "cve:"+advisory, 20)
		if err != nil || len(timeline.Deadlines) != 1 || timeline.Deadlines[0].Priority != "next_business_day" {
			t.Fatalf("expected one next-business-day deadline: %+v err=%v", timeline, err)
		}
		return timeline.Deadlines[0].DueAt
	}
	add(1, "CVE-2026-10001")
	if err := s.RecalculateRisks(ctx); err != nil {
		t.Fatal(err)
	}
	friday := at.AddDate(0, 0, 1)
	if got := due("CVE-2026-10001"); !got.Equal(friday) {
		t.Fatalf("initial deadline=%v want=%v", got, friday)
	}

	req := httptest.NewRequest(http.MethodPost, "/settings/business-calendar", strings.NewReader("csrf_token=fixture&revision=0&timezone=Asia%2FTokyo&holidays=2026-12-28"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: "csrf_token", Value: "fixture"})
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusSeeOther {
		t.Fatalf("save status=%d, %s", w.Code, w.Body.String())
	}

	add(2, "CVE-2026-10002")
	if err := s.RecalculateRisks(ctx); err != nil {
		t.Fatal(err)
	}
	if got := due("CVE-2026-10001"); !got.Equal(friday) {
		t.Fatalf("existing deadline moved: %v want=%v", got, friday)
	}
	// Tuesday 01:00 in Tokyo is Monday 16:00 UTC.
	tuesdayTokyo := time.Date(2026, 12, 29, 1, 0, 0, 0, time.FixedZone("JST", 9*60*60)).UTC()
	if got := due("CVE-2026-10002"); !got.Equal(tuesdayTokyo) {
		t.Fatalf("holiday-aware deadline=%v want=%v", got, tuesdayTokyo)
	}
}
