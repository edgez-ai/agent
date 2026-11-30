package proxy

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestLocalProxyFlushesOpenDockerStream(t *testing.T) {
	docker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/vnd.docker.raw-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("first log record\n"))
		_ = http.NewResponseController(w).Flush()
		<-r.Context().Done()
	}))
	defer docker.Close()
	transport := &http.Transport{DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, docker.Listener.Addr().String())
	}}
	defer transport.CloseIdleConnections()
	agent := httptest.NewServer(&LocalProxy{transport: transport})
	defer agent.Close()
	client := &http.Client{Timeout: 2 * time.Second}
	response, err := client.Get(agent.URL + "/containers/example/logs?follow=1")
	if err != nil {
		t.Fatalf("headers were buffered on an open stream: %v", err)
	}
	defer response.Body.Close()
	buffer := make([]byte, len("first log record\n"))
	if _, err := io.ReadFull(response.Body, buffer); err != nil {
		t.Fatalf("first record was buffered: %v", err)
	}
	if string(buffer) != "first log record\n" {
		t.Fatalf("unexpected stream data: %q", buffer)
	}
}
