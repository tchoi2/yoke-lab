package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/tchoi2/yoke/internal/gateway"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "hash-password" {
		pw := ""
		if len(os.Args) > 2 {
			pw = os.Args[2]
		} else {
			b, _ := os.ReadFile("/dev/stdin")
			pw = strings.TrimSpace(string(b))
		}
		h, err := gateway.HashPassword(pw)
		if err != nil {
			log.Fatalf("hash-password: %v", err)
		}
		fmt.Println(h)
		return
	}

	listen := flag.String("listen", "127.0.0.1:4001", "Loopback HTTP listen address")
	configDir := flag.String("config-dir", "/etc/yoke-lab", "Directory containing users.json, gateway_secret, scheduler_keys.json")
	yokeRunDir := flag.String("yoke-run-dir", "/run/yoke-lab", "Root directory of per-user <user>/api.sock")
	agyRunDir := flag.String("agy-run-dir", "/run/yoke-agy", "Root directory of per-user <user>.sock")
	labToolsURL := flag.String("lab-tools-url", "http://127.0.0.1:8002", "Loopback lab-tools URL")
	schedulerURL := flag.String("scheduler-url", "http://127.0.0.1:8000", "Loopback scheduler gateway URL")
	flag.Parse()

	usersPath := filepath.Join(*configDir, "users.json")
	users, err := gateway.LoadUsersFile(usersPath)
	if err != nil {
		log.Fatalf("load %s: %v", usersPath, err)
	}

	gwSecret := ""
	if b, rerr := os.ReadFile(filepath.Join(*configDir, "gateway_secret")); rerr == nil {
		gwSecret = strings.TrimSpace(string(b))
	}

	schedKeys := make(map[string]string)
	if b, rerr := os.ReadFile(filepath.Join(*configDir, "scheduler_keys.json")); rerr == nil {
		var raw map[string]any
		if json.Unmarshal(b, &raw) == nil {
			for k, v := range raw {
				switch tv := v.(type) {
				case string:
					schedKeys[strings.ToLower(k)] = strings.TrimSpace(tv)
				case map[string]any:
					if keyStr, ok := tv["key"].(string); ok {
						schedKeys[strings.ToLower(k)] = strings.TrimSpace(keyStr)
					}
				}
			}
		}
	}

	gw := gateway.New(gateway.Config{
		ListenAddr:    *listen,
		YokeRunDir:    *yokeRunDir,
		AgyRunDir:     *agyRunDir,
		LabToolsURL:   *labToolsURL,
		SchedulerURL:  *schedulerURL,
		GatewaySecret: gwSecret,
		SchedulerKeys: schedKeys,
		Users:         users,
		Reserve5h:     0.15,
		ReserveWeekly: 0.075,
	})

	srv := &http.Server{
		Addr:              *listen,
		Handler:           gw.Handler(),
		ReadHeaderTimeout: 15 * time.Second,
		WriteTimeout:      0, // required for long-lived SSE streams and 128 MiB uploads
		IdleTimeout:       120 * time.Second,
	}
	log.Printf("yoke-gateway listening on %s (%d users loaded)", *listen, len(users))
	if err := srv.ListenAndServe(); err != nil {
		log.Fatalf("yoke-gateway failed: %v", err)
	}
}
