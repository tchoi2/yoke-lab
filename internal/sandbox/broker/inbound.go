package broker

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

// NewUnixTransport returns a streaming-safe *http.Transport that connects
// exclusively over the Unix domain socket at sockPath, ignoring the request URL's
// TCP host and never consulting HTTP_PROXY/NO_PROXY environment variables.
func NewUnixTransport(sockPath string) *http.Transport {
	dialer := &net.Dialer{
		Timeout:   5 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	return &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "unix", sockPath)
		},
		MaxIdleConns:          32,
		IdleConnTimeout:       30 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
}

// NewUnixHTTPClient returns an *http.Client backed by NewUnixTransport(sockPath).
// Pass timeout == 0 for unbounded streaming / SSE clients.
func NewUnixHTTPClient(sockPath string, timeout time.Duration) *http.Client {
	return &http.Client{
		Transport: NewUnixTransport(sockPath),
		Timeout:   timeout,
	}
}

// WaitInboundReady polls until the inbound Unix domain socket at sockPath exists
// and either accepts a connection cleanly (when healthURL is empty) or responds
// with an HTTP 2xx status to GET healthURL.
func WaitInboundReady(ctx context.Context, sockPath string, healthURL string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	sockPath = strings.TrimSpace(sockPath)
	if sockPath == "" {
		return fmt.Errorf("wait inbound ready: empty socket path")
	}
	healthURL = strings.TrimSpace(healthURL)

	var client *http.Client
	if healthURL != "" {
		client = NewUnixHTTPClient(sockPath, 1500*time.Millisecond)
		defer client.CloseIdleConnections()
	}

	probe := func() error {
		if _, err := os.Stat(sockPath); err != nil {
			return err
		}
		if healthURL == "" {
			dctx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
			defer cancel()
			conn, err := (&net.Dialer{}).DialContext(dctx, "unix", sockPath)
			if err != nil {
				return err
			}
			_ = conn.Close()
			return nil
		}

		rctx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
		defer cancel()
		req, err := http.NewRequestWithContext(rctx, http.MethodGet, healthURL, nil)
		if err != nil {
			return err
		}
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return nil
		}
		return fmt.Errorf("health %s returned HTTP %d", healthURL, resp.StatusCode)
	}

	var lastErr error
	if err := probe(); err == nil {
		return nil
	} else {
		lastErr = err
	}

	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return fmt.Errorf("inbound socket %q not ready: %w (last error: %v)", sockPath, ctx.Err(), lastErr)
		case <-ticker.C:
			if err := probe(); err == nil {
				return nil
			} else {
				lastErr = err
			}
		}
	}
}
