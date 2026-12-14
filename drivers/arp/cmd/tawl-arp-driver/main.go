// Command tawl-arp-driver is an out-of-process hosted ARP sandbox driver
// speaking the published tawl.sandbox.driver/v1 NDJSON JSON-RPC 2.0 protocol
// over stdio on top of the scalesandbox Go SDK.
//
// Diagnostics are written strictly to stderr; stdout carries only NDJSON
// JSON-RPC 2.0 protocol frames. On stdin EOF, SIGINT, or SIGTERM, all active
// ARP sandboxes provisioned during the session are torn down cleanly.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/tchoi2/tawl/drivers/arp/internal/tawldriver"
	"github.com/tchoi2/tawl/pkg/sandboxdriver"
)

const (
	exitCodeOK          = 0
	exitCodeServerError = 1
	exitCodeConfigError = 2
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	cfg, envErr := tawldriver.ConfigFromEnv()
	cfg.Stderr = stderr

	fs := flag.NewFlagSet("tawl-arp-driver", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var showVersion bool
	fs.StringVar(&cfg.ClientConfig.BaseURL, "base-url", cfg.ClientConfig.BaseURL, "ARP sandbox API base URL (env: SANDBOX_BASE_URL)")
	fs.StringVar(&cfg.TokenFile, "token-file", cfg.TokenFile, "path to rotating bearer token file (env: SANDBOX_API_TOKEN_FILE)")
	fs.StringVar(&cfg.Team, "team", cfg.Team, "attribution team label (required; env: SANDBOX_TEAM)")
	fs.StringVar(&cfg.Customer, "customer", cfg.Customer, "attribution customer label (required; env: SANDBOX_CUSTOMER)")
	fs.StringVar(&cfg.Product, "product", cfg.Product, "attribution product label (default: tawl; env: SANDBOX_PRODUCT)")
	fs.StringVar(&cfg.SandboxType, "sandbox-type", cfg.SandboxType, "sandbox runtime mode: container, vm, or auto (env: TAWL_ARP_SANDBOX_TYPE)")
	fs.StringVar(&cfg.ContainerImage, "image", cfg.ContainerImage, "container image (env: TAWL_ARP_IMAGE)")
	fs.StringVar(&cfg.VMImage, "vm-image", cfg.VMImage, "VM image enabling I4 support (env: TAWL_ARP_VM_IMAGE)")
	fs.StringVar(&cfg.WorkDir, "work-dir", cfg.WorkDir, "default workspace directory inside sandbox (defaults: /workspace for containers, /home/sandbox/workspace for Linux VMs; env: TAWL_ARP_WORK_DIR)")
	fs.StringVar(&cfg.DefaultEgressMode, "egress-mode", cfg.DefaultEgressMode, "default container egress mode: '' or 'node_gateway' (env: TAWL_ARP_EGRESS_MODE)")
	fs.StringVar(&cfg.EgressProfilesRaw, "egress-profiles", cfg.EgressProfilesRaw, "named egress profile map 'profile=ref[,ref...];...' (env: TAWL_ARP_EGRESS_PROFILES)")
	fs.StringVar(&cfg.EgressProfilesFile, "egress-profiles-file", cfg.EgressProfilesFile, "JSON file mapping egress profile names to ARP policy ref lists (env: TAWL_ARP_EGRESS_PROFILES_FILE)")
	fs.StringVar(&cfg.GatewayCAPath, "gateway-ca-path", cfg.GatewayCAPath, "path inside sandbox to the egress gateway CA PEM bundle reported in effective_egress.gateway_ca_path (env: TAWL_ARP_GATEWAY_CA_PATH)")
	fs.BoolVar(&cfg.RejectSecretEnv, "reject-secret-env", cfg.RejectSecretEnv, "reject forbidden secret env vars with -32007 instead of scrubbing (env: TAWL_ARP_REJECT_SECRET_ENV)")
	fs.BoolVar(&showVersion, "version", false, "print protocol and driver version to stderr and exit")

	if err := fs.Parse(args); err != nil {
		return exitCodeConfigError
	}

	if showVersion {
		fmt.Fprintf(stderr, "tawl-arp-driver %s (%s)\n", tawldriver.DefaultDriverVersion, sandboxdriver.ProtocolVersion)
		return exitCodeOK
	}

	if envErr != nil {
		fmt.Fprintf(stderr, "tawl-arp-driver: configuration error: %v\n", envErr)
		return exitCodeConfigError
	}

	driver, err := tawldriver.NewARPDriver(cfg)
	if err != nil {
		fmt.Fprintf(stderr, "tawl-arp-driver: configuration error: %v\n", err)
		return exitCodeConfigError
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	srv := sandboxdriver.NewServer(driver, sandboxdriver.WithMaxMessageBytes(sandboxdriver.DefaultMaxMessageBytes))
	if err := srv.Serve(ctx, stdin, stdout); err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintf(stderr, "tawl-arp-driver: server error: %v\n", err)
		return exitCodeServerError
	}
	return exitCodeOK
}
