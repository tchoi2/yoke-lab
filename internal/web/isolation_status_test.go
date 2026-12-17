package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/tchoi2/yoke/internal/sandbox"
	"github.com/tchoi2/yoke/internal/sessionmanager"
)

func unverifiedIsolationStatus() sandbox.IsolationStatus {
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	next := at.Add(4 * time.Second)
	return sandbox.IsolationStatus{
		Require:    "auto",
		State:      sandbox.IsolationStateUnverified,
		Level:      "I2",
		Summary:    "I2 unverified (fail-closed)",
		FailClosed: true,
		Reason:     "transient prerequisite probe failure: systemd_user",
		LastProbe: &sandbox.PrereqProbeResult{
			At: at, Outcome: sandbox.ProbeOutcomeTransient,
			Missing: []string{"systemd_user"}, Detail: "user manager probe timed out",
		},
		Probes:      2,
		NextProbeAt: &next,
	}
}

func authedGet(t *testing.T, h http.Handler, secret, path string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:7070"+path, nil)
	req.RemoteAddr = "127.0.0.1:54321"
	req.Header.Set("Authorization", "Bearer "+secret)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// The live runtime isolation state is exposed by GET /v1/status and the Web UI status
// partial, and tracks the state as it transitions to verified.
func TestRuntimeIsolationStateExposedInAPIAndWebUI(t *testing.T) {
	const secret = "iso-status-secret"
	webSrv, _, mgr, _ := setupTCPAuthTestServer(t, secret, nil)
	h := webSrv.Handler()

	// No isolation source registered: the field is simply absent.
	rec := authedGet(t, h, secret, "/v1/status")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /v1/status = %d (%s)", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "sandbox_isolation") {
		t.Fatalf("status without an isolation source must omit sandbox_isolation: %s", rec.Body.String())
	}

	cur := unverifiedIsolationStatus()
	mgr.SetIsolationStatusFunc(func() sandbox.IsolationStatus { return cur })

	rec = authedGet(t, h, secret, "/v1/status")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /v1/status = %d (%s)", rec.Code, rec.Body.String())
	}
	var st sessionmanager.ManagerStatus
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
		t.Fatal(err)
	}
	if st.LocalIsolation != "I2 unverified (fail-closed)" {
		t.Fatalf("local_isolation = %q, want the fail-closed guard state, not plain I2", st.LocalIsolation)
	}
	iso := st.SandboxIsolation
	if iso == nil || iso.State != sandbox.IsolationStateUnverified || iso.Require != "auto" || !iso.FailClosed || iso.Level != "I2" {
		t.Fatalf("/v1/status sandbox_isolation = %+v", iso)
	}
	if iso.LastProbe == nil || iso.LastProbe.Outcome != sandbox.ProbeOutcomeTransient ||
		len(iso.LastProbe.Missing) != 1 || iso.LastProbe.Missing[0] != "systemd_user" || iso.LastProbe.At.IsZero() {
		t.Fatalf("/v1/status last_probe = %+v", iso.LastProbe)
	}

	ui := authedGet(t, h, secret, "/ui/status")
	if ui.Code != http.StatusOK {
		t.Fatalf("GET /ui/status = %d (%s)", ui.Code, ui.Body.String())
	}
	body := ui.Body.String()
	for _, want := range []string{"I2 unverified (fail-closed)", `data-state="unverified"`, "sandbox.require=auto", "missing=systemd_user"} {
		if !strings.Contains(body, want) {
			t.Fatalf("/ui/status missing %q:\n%s", want, body)
		}
	}

	cur = sandbox.IsolationStatus{Require: "auto", State: sandbox.IsolationStateVerified, Level: "I2", Summary: "I2 verified",
		LastProbe: &sandbox.PrereqProbeResult{At: time.Now(), Outcome: sandbox.ProbeOutcomeSupported}, Probes: 3}
	ui = authedGet(t, h, secret, "/ui/status")
	if body := ui.Body.String(); !strings.Contains(body, "I2 verified") || strings.Contains(body, "fail-closed") {
		t.Fatalf("/ui/status after recovery = %s", body)
	}
}
