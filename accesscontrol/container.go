package accesscontrol

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"time"
)

// Docker lookup uses exact Compose labels, never a cloud-provided container IP.
// Joining the approved service's bridge network is scoped to this agent only;
// it neither publishes a host port nor changes the application's networks.
func (e *Engine) containerOrigin(ctx context.Context, target ContainerTarget) (string, error) {
	e.containerMu.Lock()
	defer e.containerMu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	client := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", "/var/run/docker.sock")
	}}, Timeout: 10 * time.Second}
	defer client.CloseIdleConnections()
	call := func(method, path string, body any, out any) error {
		var data []byte
		if body != nil {
			data, _ = json.Marshal(body)
		}
		req, err := http.NewRequestWithContext(ctx, method, "http://docker/v1.43"+path, bytes.NewReader(data))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode >= 300 {
			return fmt.Errorf("docker lookup HTTP %d", resp.StatusCode)
		}
		if out != nil {
			return json.NewDecoder(io.LimitReader(resp.Body, 2<<20)).Decode(out)
		}
		return nil
	}
	filters, _ := json.Marshal(map[string][]string{"label": {"com.docker.compose.project=" + target.Project, "com.docker.compose.service=" + target.Service}, "status": {"running"}})
	var candidates []struct {
		ID string `json:"Id"`
	}
	if err := call("GET", "/containers/json?filters="+url.QueryEscape(string(filters)), nil, &candidates); err != nil {
		return "", err
	}
	if len(candidates) != 1 {
		return "", errors.New("approved service must have exactly one running container")
	}
	type attachment struct {
		NetworkID string
		IPAddress string
	}
	type inspect struct {
		ID              string `json:"Id"`
		NetworkSettings struct{ Networks map[string]attachment }
	}
	var app, self inspect
	if err := call("GET", "/containers/"+url.PathEscape(candidates[0].ID)+"/json", nil, &app); err != nil {
		return "", err
	}
	hostname, err := os.Hostname()
	if err != nil {
		return "", err
	}
	if err = call("GET", "/containers/"+url.PathEscape(hostname)+"/json", nil, &self); err != nil {
		return "", err
	}
	// Prefer an existing shared network. Otherwise use only a bridge network
	// owned by the approved Compose project, not an arbitrary external network.
	var selected attachment
	for name, network := range app.NetworkSettings.Networks {
		if network.IPAddress == "" {
			continue
		}
		if _, ok := self.NetworkSettings.Networks[name]; ok {
			selected = network
			break
		}
	}
	if selected.NetworkID == "" {
		for _, network := range app.NetworkSettings.Networks {
			var info struct {
				Driver string
				Labels map[string]string
			}
			if err = call("GET", "/networks/"+url.PathEscape(network.NetworkID), nil, &info); err != nil {
				continue
			}
			if info.Driver != "bridge" || info.Labels["com.docker.compose.project"] != target.Project || net.ParseIP(network.IPAddress) == nil {
				continue
			}
			if err = e.record(Audit{Actor: "local-agent", Action: "binding.network.connect", Target: target.Project, Decision: "begin"}); err != nil {
				return "", err
			}
			if err = call("POST", "/networks/"+url.PathEscape(network.NetworkID)+"/connect", map[string]string{"Container": self.ID}, nil); err != nil {
				return "", err
			}
			if err = e.record(Audit{Actor: "local-agent", Action: "binding.network.connect", Target: target.Project, Decision: "complete"}); err != nil {
				return "", err
			}
			selected = network
			break
		}
	}
	if selected.NetworkID == "" || net.ParseIP(selected.IPAddress) == nil {
		return "", errors.New("approved service has no usable bridge network")
	}
	return "http://" + net.JoinHostPort(selected.IPAddress, fmt.Sprint(target.Port)), nil
}
