package acp

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tchoi2/tawl/internal/config"
	"github.com/tchoi2/tawl/internal/provider"
	"github.com/tchoi2/tawl/internal/store"
)

type stubACPProv struct{}

func (stubACPProv) ContextWindow(string) int { return 200_000 }
func (stubACPProv) GenerateStream(_ context.Context, _ provider.GenerateRequest, cb provider.StreamCallbacks) (provider.GenerateResult, error) {
	if cb.OnTextDelta != nil {
		cb.OnTextDelta("ACP OK")
	}
	return provider.GenerateResult{
		Parts:        []store.MessagePart{{Text: "ACP OK"}},
		InputTokens:  20,
		OutputTokens: 5,
		CostUSD:      0.0001,
	}, nil
}

func TestACPJSONRPCServer(t *testing.T) {
	tmp := t.TempDir()
	cfg := config.Default()
	cfg.DataDir = filepath.Join(tmp, "data")

	var out bytes.Buffer
	srv := NewServer(cfg, stubACPProv{}, tmp, &out)
	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","id":2,"method":"session/load","params":{"sessionId":"acp_demo","cwd":"` + tmp + `"}}`,
		`{"jsonrpc":"2.0","id":3,"method":"session/prompt","params":{"sessionId":"acp_demo","prompt":"ping"}}`,
	}, "\n") + "\n"

	if err := srv.Serve(context.Background(), strings.NewReader(input)); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	if !strings.Contains(got, `"name":"tawl-acp"`) || !strings.Contains(got, `"ACP OK"`) {
		t.Fatalf("unexpected ACP output:\n%s", got)
	}
}
