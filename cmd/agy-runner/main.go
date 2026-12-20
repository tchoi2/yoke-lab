package main

import (
	"context"
	"flag"
	"log"
	"os"
	"os/signal"
	"os/user"
	"strconv"
	"strings"
	"syscall"

	"github.com/tchoi2/yoke/internal/agyrunner"
)

func lookupUID(nameOrUID string) int {
	s := strings.TrimSpace(nameOrUID)
	if s == "" {
		return -1
	}
	if n, err := strconv.Atoi(s); err == nil {
		return n
	}
	u, err := user.Lookup(s)
	if err != nil {
		log.Fatalf("lookup user %q: %v", s, err)
	}
	n, err := strconv.Atoi(u.Uid)
	if err != nil {
		log.Fatalf("parse uid %q: %v", u.Uid, err)
	}
	return n
}

func main() {
	owner := flag.String("owner", "", "Owning principal slug (e.g. tomas, lingnan)")
	sock := flag.String("socket", "", "Unix socket path (e.g. /run/yoke-agy/tomas.sock)")
	agyBin := flag.String("agy-bin", "/opt/yoke-lab/bin/agy-1.6.1", "Pinned agy binary path")
	dataDir := flag.String("data-dir", "", "Private data dir for flock/state")
	workDir := flag.String("work-dir", "", "Default work directory")
	allowedRoots := flag.String("allowed-work-roots", "", "Comma-separated allowed work root directories")
	yokeUser := flag.String("trusted-yoke-user", "", "Trusted yoke-<user> Linux username or UID")
	airlockUser := flag.String("trusted-airlock-user", "mrdelfin", "Trusted lab-tools Airlock Linux username or UID")
	gatewayUser := flag.String("trusted-gateway-user", "yoke-gateway", "Trusted yoke-gateway Linux username or UID")
	leaseURL := flag.String("lease-url", "http://127.0.0.1:8002", "Host lab-tools base URL for /agy/lease")
	leaseKeyFile := flag.String("lease-key-file", "", "Optional 0600 file containing X-Lab-User-Key for /agy/lease")
	reserve5h := flag.Float64("reserve-5h", 0.15, "5-hour quota reserve floor for background agy turns (0.15 = 15%)")
	reserveWk := flag.Float64("reserve-weekly", 0.075, "Weekly quota reserve floor for background agy turns (0.075 = 7.5%)")
	flag.Parse()

	if *owner == "" || *sock == "" {
		log.Fatal("--owner and --socket are required")
	}

	var roots []string
	for _, r := range strings.Split(*allowedRoots, ",") {
		if rc := strings.TrimSpace(r); rc != "" {
			roots = append(roots, rc)
		}
	}
	if *workDir != "" && len(roots) == 0 {
		roots = []string{*workDir}
	}

	leaseKey := ""
	if *leaseKeyFile != "" {
		if b, err := os.ReadFile(*leaseKeyFile); err == nil {
			leaseKey = strings.TrimSpace(string(b))
		}
	}

	srv := agyrunner.NewServer(agyrunner.Config{
		Owner:             *owner,
		SocketPath:        *sock,
		AgyBin:            *agyBin,
		DataDir:           *dataDir,
		WorkDir:           *workDir,
		AllowedWorkRoots:  roots,
		TrustedYokeUID:    lookupUID(*yokeUser),
		TrustedAirlockUID: lookupUID(*airlockUser),
		TrustedGatewayUID: lookupUID(*gatewayUser),
		LeaseBaseURL:      *leaseURL,
		LeaseKey:          leaseKey,
		Reserve5h:         *reserve5h,
		ReserveWeekly:     *reserveWk,
	})

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	log.Printf("agy-runner(%s) listening on %s (reserve 5h=%.1f%% weekly=%.1f%%)", *owner, *sock, *reserve5h*100, *reserveWk*100)
	if err := srv.Serve(ctx); err != nil {
		log.Fatalf("agy-runner serve error: %v", err)
	}
}
