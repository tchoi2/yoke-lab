package testfake

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// RecordedRequest captures a single HTTP request received by FakeCP.
type RecordedRequest struct {
	Method     string
	Path       string
	RawPath    string
	RequestURI string
	RawQuery   string
	Header     http.Header
	Body       []byte
}

// ScriptedResponse defines one scripted HTTP reply for a route in FakeCP.
type ScriptedResponse struct {
	Status int
	Header http.Header
	Body   []byte
}

// SandboxRecord is the wire-JSON representation stored by FakeCP's default
// stateful sandbox store. Kept independent of scalesandbox to avoid import
// cycles across SDK and driver test suites.
type SandboxRecord struct {
	ID                    string            `json:"id"`
	Name                  string            `json:"name"`
	Image                 string            `json:"image"`
	Version               int               `json:"version"`
	Status                string            `json:"status"`
	StatusMessage         string            `json:"status_message,omitempty"`
	SandboxType           string            `json:"sandbox_type"`
	Stateful              bool              `json:"stateful"`
	SecurityProfile       string            `json:"security_profile,omitempty"`
	EgressMode            string            `json:"egress_mode,omitempty"`
	GuestService          string            `json:"guest_service,omitempty"`
	ExternalAccess        []string          `json:"external_access,omitempty"`
	Labels                map[string]string `json:"labels,omitempty"`
	Env                   map[string]string `json:"env,omitempty"`
	Command               []string          `json:"command,omitempty"`
	DataPlaneURL          string            `json:"data_plane_url,omitempty"`
	DataPlaneSubdomainURL string            `json:"data_plane_subdomain_url,omitempty"`
	CreatedAt             time.Time         `json:"created_at"`
	UpdatedAt             time.Time         `json:"updated_at"`
}

// FakeCP is an in-process httptest.Server mimicking the ARP control plane
// (/v0beta1/sandbox and scripted /v0beta2/... routes).
type FakeCP struct {
	Server *httptest.Server

	mu       sync.Mutex
	requests []RecordedRequest
	scripts  map[string][]ScriptedResponse // key: "METHOD path"
	handler  func(http.ResponseWriter, *http.Request, []byte) bool

	// Stateful sandbox store knobs (guard via mu or methods below).
	Sandboxes              map[string]SandboxRecord
	DPURL                  string
	DPSubdomainURL         string
	PollsBeforeRunning     int
	PollCount              map[string]int
	Seq                    int
	FailNextDeletes        int
	FailDeleteStatus       int
	ForbidCreate           bool
	ForbidGetIDs           map[string]bool
	ForbidUpdateIDs        map[string]bool
	ForbidDeleteIDs        map[string]bool
	ForbidMissingDelete    bool
	OverrideSandboxType    *string
	OverrideProfile        *string
	OverrideEgress         *string
	OverrideExternalAccess *[]string
	OverrideGuestSvc       *string
	DeletedIDs             []string
}

// NewFakeCP starts a FakeCP server and registers t.Cleanup to close it.
func NewFakeCP(t *testing.T, dpURL string) *FakeCP {
	t.Helper()
	cp := &FakeCP{
		scripts:         make(map[string][]ScriptedResponse),
		Sandboxes:       make(map[string]SandboxRecord),
		DPURL:           dpURL,
		PollCount:       make(map[string]int),
		ForbidGetIDs:    make(map[string]bool),
		ForbidUpdateIDs: make(map[string]bool),
		ForbidDeleteIDs: make(map[string]bool),
	}
	cp.Server = httptest.NewServer(http.HandlerFunc(cp.serveHTTP))
	t.Cleanup(cp.Server.Close)
	return cp
}

// URL returns the origin URL of the FakeCP server.
func (cp *FakeCP) URL() string {
	return cp.Server.URL
}

// SandboxBaseURL returns the /v0beta1/sandbox base URL.
func (cp *FakeCP) SandboxBaseURL() string {
	return cp.Server.URL + "/v0beta1/sandbox"
}

// Script queues one or more responses for the exact (method, path) pair.
// Queued responses are consumed in FIFO order before falling through to the
// custom handler or default stateful routes.
func (cp *FakeCP) Script(method, path string, resps ...ScriptedResponse) {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	key := strings.ToUpper(method) + " " + path
	cp.scripts[key] = append(cp.scripts[key], resps...)
}

// SetHandler sets an optional custom handler invoked after recording the
// request and checking scripted responses. Returning true means the request
// has been handled.
func (cp *FakeCP) SetHandler(fn func(w http.ResponseWriter, r *http.Request, body []byte) bool) {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	cp.handler = fn
}

// Requests returns a snapshot copy of all recorded requests.
func (cp *FakeCP) Requests() []RecordedRequest {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	out := make([]RecordedRequest, len(cp.requests))
	copy(out, cp.requests)
	return out
}

// ResetRequests clears the recorded request log.
func (cp *FakeCP) ResetRequests() {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	cp.requests = nil
}

// LastRequest returns the most recently recorded request.
func (cp *FakeCP) LastRequest() (RecordedRequest, bool) {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	if len(cp.requests) == 0 {
		return RecordedRequest{}, false
	}
	return cp.requests[len(cp.requests)-1], true
}

// SeedSandbox inserts or overwrites a sandbox directly in the stateful store.
func (cp *FakeCP) SeedSandbox(rec SandboxRecord) {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	cp.Sandboxes[rec.ID] = rec
}

// MutateSandbox updates a stored sandbox in place if present.
func (cp *FakeCP) MutateSandbox(id string, fn func(*SandboxRecord)) {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	if sb, ok := cp.Sandboxes[id]; ok {
		fn(&sb)
		cp.Sandboxes[id] = sb
	}
}

// DeleteDirect removes a sandbox from the store without going through HTTP.
func (cp *FakeCP) DeleteDirect(id string) {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	delete(cp.Sandboxes, id)
}

// SetForbidDelete marks id to return HTTP 403 on DELETE.
func (cp *FakeCP) SetForbidDelete(id string, forbid bool) {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	if forbid {
		cp.ForbidDeleteIDs[id] = true
	} else {
		delete(cp.ForbidDeleteIDs, id)
	}
}

// SetForbidGet marks id to return HTTP 403 on GET.
func (cp *FakeCP) SetForbidGet(id string, forbid bool) {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	if forbid {
		cp.ForbidGetIDs[id] = true
	} else {
		delete(cp.ForbidGetIDs, id)
	}
}

// SetForbidUpdate marks id to return HTTP 403 on PUT.
func (cp *FakeCP) SetForbidUpdate(id string, forbid bool) {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	if forbid {
		cp.ForbidUpdateIDs[id] = true
	} else {
		delete(cp.ForbidUpdateIDs, id)
	}
}

// ActiveCount returns the number of active sandboxes in the store.
func (cp *FakeCP) ActiveCount() int {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	return len(cp.Sandboxes)
}

// DeletedCount returns the number of sandboxes deleted via HTTP DELETE.
func (cp *FakeCP) DeletedCount() int {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	return len(cp.DeletedIDs)
}

// SetForbidMissingDelete configures whether DELETE of a missing sandbox ID
// returns HTTP 403 instead of HTTP 404 (ARP FGAC anti-enumeration).
func (cp *FakeCP) SetForbidMissingDelete(forbid bool) {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	cp.ForbidMissingDelete = forbid
}

// SetFailNextDeletes configures the next n HTTP DELETE requests to fail with
// status (defaulting to HTTP 500 when status == 0).
func (cp *FakeCP) SetFailNextDeletes(n, status int) {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	cp.FailNextDeletes = n
	cp.FailDeleteStatus = status
}

func (cp *FakeCP) serveHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	_ = r.Body.Close()

	rec := RecordedRequest{
		Method:     r.Method,
		Path:       r.URL.Path,
		RawPath:    r.URL.EscapedPath(),
		RequestURI: r.RequestURI,
		RawQuery:   r.URL.RawQuery,
		Header:     r.Header.Clone(),
		Body:       body,
	}

	cp.mu.Lock()
	cp.requests = append(cp.requests, rec)

	key := strings.ToUpper(r.Method) + " " + r.URL.Path
	if q := cp.scripts[key]; len(q) > 0 {
		sr := q[0]
		cp.scripts[key] = q[1:]
		cp.mu.Unlock()
		writeScripted(w, sr)
		return
	}
	custom := cp.handler
	cp.mu.Unlock()

	if custom != nil && custom(w, r, body) {
		return
	}

	cp.serveDefaultSandbox(w, r, body)
}

func writeScripted(w http.ResponseWriter, sr ScriptedResponse) {
	for k, vals := range sr.Header {
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	status := sr.Status
	if status == 0 {
		status = http.StatusOK
	}
	if w.Header().Get("Content-Type") == "" && len(sr.Body) > 0 {
		w.Header().Set("Content-Type", "application/json")
	}
	w.WriteHeader(status)
	if len(sr.Body) > 0 {
		_, _ = w.Write(sr.Body)
	}
}

func (cp *FakeCP) serveDefaultSandbox(w http.ResponseWriter, r *http.Request, body []byte) {
	cp.mu.Lock()
	defer cp.mu.Unlock()

	if !strings.HasPrefix(r.URL.Path, "/v0beta1/sandbox") {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"detail":"not found"}`))
		return
	}

	sub := strings.TrimPrefix(r.URL.Path, "/v0beta1/sandbox")
	switch {
	case r.Method == http.MethodPost && (sub == "/" || sub == ""):
		if cp.ForbidCreate {
			writeJSON(w, http.StatusForbidden, `{"detail":"forbidden"}`)
			return
		}
		var req map[string]any
		if err := json.Unmarshal(body, &req); err != nil {
			writeJSON(w, http.StatusBadRequest, `{"detail":"bad json"}`)
			return
		}
		cp.Seq++
		sbType, _ := req["sandbox_type"].(string)
		if cp.OverrideSandboxType != nil {
			sbType = *cp.OverrideSandboxType
		}
		prefix := "ctr"
		if sbType == "vm" {
			prefix = "vm"
		}
		id := fmt.Sprintf("arp:sandbox:%s-fake-%d", prefix, cp.Seq)
		name, _ := req["name"].(string)
		image, _ := req["image"].(string)
		secProf, _ := req["security_profile"].(string)
		if cp.OverrideProfile != nil {
			secProf = *cp.OverrideProfile
		}
		egress, _ := req["egress_mode"].(string)
		if cp.OverrideEgress != nil {
			egress = *cp.OverrideEgress
		}
		guestSvc, _ := req["guest_service"].(string)
		if cp.OverrideGuestSvc != nil {
			guestSvc = *cp.OverrideGuestSvc
		}
		stateful, _ := req["stateful"].(bool)

		labels := map[string]string{}
		if rawLabels, ok := req["labels"].(map[string]any); ok {
			for k, v := range rawLabels {
				if s, ok := v.(string); ok {
					labels[k] = s
				}
			}
		}
		tenantNS := strings.TrimSpace(r.Header.Get("x-selected-account-id"))
		if tenantNS == "" {
			tenantNS = strings.TrimSpace(r.Header.Get("x-tenant-id"))
		}
		if tenantNS == "" {
			tenantNS = "default"
		}
		var extAccess []string
		if rawExt, ok := req["external_access"].([]any); ok {
			extAccess = make([]string, 0, len(rawExt))
			for _, item := range rawExt {
				if s, ok := item.(string); ok {
					// Real ARP SandboxResponse.external_access returns
					// qualified_name ("<namespace>/<name>") with no revision.
					name := strings.TrimSpace(s)
					if idx := strings.IndexByte(name, '@'); idx >= 0 {
						name = name[:idx]
					}
					if !strings.ContainsRune(name, '/') {
						name = tenantNS + "/" + name
					}
					extAccess = append(extAccess, name)
				}
			}
		}
		if cp.OverrideExternalAccess != nil {
			extAccess = append([]string(nil), (*cp.OverrideExternalAccess)...)
		}

		status := "pending"
		if cp.PollsBeforeRunning == 0 {
			status = "running"
		}
		now := time.Now().UTC()
		rec := SandboxRecord{
			ID:                    id,
			Name:                  name,
			Image:                 image,
			Version:               1,
			Status:                status,
			SandboxType:           sbType,
			Stateful:              stateful,
			SecurityProfile:       secProf,
			EgressMode:            egress,
			GuestService:          guestSvc,
			ExternalAccess:        extAccess,
			Labels:                labels,
			DataPlaneURL:          cp.DPURL,
			DataPlaneSubdomainURL: cp.DPSubdomainURL,
			CreatedAt:             now,
			UpdatedAt:             now,
		}
		cp.Sandboxes[id] = rec
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(rec)

	case r.Method == http.MethodGet && (sub == "/" || sub == ""):
		filterApp := r.URL.Query().Get("app")
		filterName := r.URL.Query().Get("name")
		list := make([]SandboxRecord, 0, len(cp.Sandboxes))
		for _, sb := range cp.Sandboxes {
			if filterApp != "" && sb.Labels["app"] != filterApp {
				continue
			}
			if filterName != "" && sb.Name != filterName {
				continue
			}
			list = append(list, sb)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(list)

	case r.Method == http.MethodGet && strings.HasPrefix(sub, "/"):
		id := strings.TrimPrefix(sub, "/")
		if cp.ForbidGetIDs[id] {
			writeJSON(w, http.StatusForbidden, `{"detail":"forbidden"}`)
			return
		}
		sb, ok := cp.Sandboxes[id]
		if !ok {
			writeJSON(w, http.StatusNotFound, `{"detail":"Resource not found"}`)
			return
		}
		cp.PollCount[id]++
		if sb.Status == "pending" && cp.PollCount[id] >= cp.PollsBeforeRunning {
			sb.Status = "running"
			cp.Sandboxes[id] = sb
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(sb)

	case r.Method == http.MethodPut && strings.HasPrefix(sub, "/"):
		id := strings.TrimPrefix(sub, "/")
		if cp.ForbidUpdateIDs[id] {
			writeJSON(w, http.StatusForbidden, `{"detail":"forbidden"}`)
			return
		}
		sb, ok := cp.Sandboxes[id]
		if !ok {
			writeJSON(w, http.StatusNotFound, `{"detail":"Resource not found"}`)
			return
		}
		var patch map[string]any
		if err := json.Unmarshal(body, &patch); err != nil {
			writeJSON(w, http.StatusBadRequest, `{"detail":"bad json"}`)
			return
		}
		if name, ok := patch["name"].(string); ok {
			sb.Name = name
		}
		if img, ok := patch["image"].(string); ok {
			sb.Image = img
		}
		if st, ok := patch["status"].(string); ok {
			sb.Status = st
		}
		sb.Version++
		sb.UpdatedAt = time.Now().UTC()
		cp.Sandboxes[id] = sb
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(sb)

	case r.Method == http.MethodDelete && strings.HasPrefix(sub, "/"):
		id := strings.TrimPrefix(sub, "/")
		if cp.FailNextDeletes > 0 {
			cp.FailNextDeletes--
			code := cp.FailDeleteStatus
			if code == 0 {
				code = http.StatusInternalServerError
			}
			writeJSON(w, code, `{"detail":"delete error"}`)
			return
		}
		if cp.ForbidDeleteIDs[id] {
			writeJSON(w, http.StatusForbidden, `{"detail":"forbidden"}`)
			return
		}
		if _, ok := cp.Sandboxes[id]; !ok {
			if cp.ForbidMissingDelete {
				writeJSON(w, http.StatusForbidden, `{"detail":"forbidden"}`)
				return
			}
			writeJSON(w, http.StatusNotFound, `{"detail":"Resource not found"}`)
			return
		}
		delete(cp.Sandboxes, id)
		cp.DeletedIDs = append(cp.DeletedIDs, id)
		w.WriteHeader(http.StatusNoContent)

	default:
		writeJSON(w, http.StatusMethodNotAllowed, `{"detail":"method not allowed"}`)
	}
}

func writeJSON(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(body))
}
