package accesscontrol

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
)

// A deploy-only user may not turn a container into a host administrator by
// mounting the Docker socket, joining host namespaces or requesting privilege.
// Full Compose/polled deployments remain an explicitly trusted admin capability.
func guardDocker(r *http.Request) error {
	p := dockerVersion.ReplaceAllString(r.URL.Path, "/")
	if r.Method != "POST" || p != "/containers/create" {
		return nil
	}
	b, err := io.ReadAll(io.LimitReader(r.Body, (2<<20)+1))
	if err != nil || len(b) > 2<<20 {
		return errors.New("container specification exceeds local limit")
	}
	r.Body = io.NopCloser(bytes.NewReader(b))
	r.ContentLength = int64(len(b))
	var config map[string]json.RawMessage
	if err := json.Unmarshal(b, &config); err != nil {
		return errors.New("invalid container specification")
	}
	for key, value := range config {
		if strings.EqualFold(key, "HostConfig") {
			var host map[string]json.RawMessage
			if err := json.Unmarshal(value, &host); err != nil {
				return errors.New("invalid HostConfig")
			}
			for key, value := range host {
				lower := strings.ToLower(key)
				if !slices.Contains([]string{"memory", "memoryswap", "cpushares", "nanocpus", "cpuperiod", "cpuquota", "restartpolicy", "portbindings", "networkmode", "readonlyrootfs", "pidslimit", "autoremove", "logconfig", "shmsize", "init"}, lower) {
					return errors.New("this HostConfig setting requires local admin permission")
				}
				if lower == "networkmode" {
					var mode string
					if json.Unmarshal(value, &mode) != nil || mode == "host" || strings.HasPrefix(mode, "container:") {
						return errors.New("host or container networking requires local admin permission")
					}
				}
				if lower == "logconfig" {
					var config struct{ Type string }
					if json.Unmarshal(value, &config) != nil || !slices.Contains([]string{"", "json-file", "local", "none"}, config.Type) {
						return errors.New("remote logging drivers require local admin permission")
					}
				}
			}
		}
	}
	return nil
}
