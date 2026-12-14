package agentproc

import (
	"strings"
	"testing"
)

// Regression test (F10): D8.9 env hygiene MUST strip YOKE_INGEST_SOCKET, YOKE_WSD_TOKEN,
// and YOKE_WSD_INGEST_SOCKET in SanitizeHarnessEnv AND YOKE_INGEST_SOCKET in StripCrossHarnessCreds.
func TestRedTeam_AgentProc_SanitizeHarnessEnvLeaksWSDAndIngestVars(t *testing.T) {
	baseEnv := []string{
		"PATH=/usr/bin:/bin",
		"YOKE_INGEST_SOCKET=/host/secret/run/ingest.sock",
		"YOKE_WSD_TOKEN=yoke_c9_other_workspace_secret_token",
		"YOKE_WSD_INGEST_SOCKET=/run/yoke/ingest.sock",
	}

	sanitized := SanitizeHarnessEnv(baseEnv, nil, []string{"OPENCODE_SERVER_PASSWORD"}, "agt-child", "agent-tok")
	leaked := map[string]string{}
	for _, kv := range sanitized {
		k, v, _ := strings.Cut(kv, "=")
		switch k {
		case "YOKE_INGEST_SOCKET", "YOKE_WSD_TOKEN", "YOKE_WSD_INGEST_SOCKET":
			leaked[k] = v
		}
	}

	stripped := StripCrossHarnessCreds(map[string]string{
		"YOKE_INGEST_SOCKET": "/host/secret/run/ingest.sock",
		"SAFE_VAR":           "ok",
	})
	if v, ok := stripped["YOKE_INGEST_SOCKET"]; ok {
		leaked["StripCrossHarnessCreds:YOKE_INGEST_SOCKET"] = v
	}

	if len(leaked) > 0 {
		t.Fatalf("sensitive ingest/WSD env vars leaked through agentproc sanitization: %+v", leaked)
	}
}
