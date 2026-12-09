package agentproc

import (
	"strings"
	"testing"
)

// Regression test (F10): D8.9 env hygiene MUST strip TAWL_INGEST_SOCKET, TAWL_WSD_TOKEN,
// and TAWL_WSD_INGEST_SOCKET in SanitizeHarnessEnv AND TAWL_INGEST_SOCKET in StripCrossHarnessCreds.
func TestRedTeam_AgentProc_SanitizeHarnessEnvLeaksWSDAndIngestVars(t *testing.T) {
	baseEnv := []string{
		"PATH=/usr/bin:/bin",
		"TAWL_INGEST_SOCKET=/host/secret/run/ingest.sock",
		"TAWL_WSD_TOKEN=tawl_c9_other_workspace_secret_token",
		"TAWL_WSD_INGEST_SOCKET=/run/tawl/ingest.sock",
	}

	sanitized := SanitizeHarnessEnv(baseEnv, nil, []string{"OPENCODE_SERVER_PASSWORD"}, "agt-child", "agent-tok")
	leaked := map[string]string{}
	for _, kv := range sanitized {
		k, v, _ := strings.Cut(kv, "=")
		switch k {
		case "TAWL_INGEST_SOCKET", "TAWL_WSD_TOKEN", "TAWL_WSD_INGEST_SOCKET":
			leaked[k] = v
		}
	}

	stripped := StripCrossHarnessCreds(map[string]string{
		"TAWL_INGEST_SOCKET": "/host/secret/run/ingest.sock",
		"SAFE_VAR":           "ok",
	})
	if v, ok := stripped["TAWL_INGEST_SOCKET"]; ok {
		leaked["StripCrossHarnessCreds:TAWL_INGEST_SOCKET"] = v
	}

	if len(leaked) > 0 {
		t.Fatalf("sensitive ingest/WSD env vars leaked through agentproc sanitization: %+v", leaked)
	}
}
