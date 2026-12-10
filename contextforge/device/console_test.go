package accesscontrol

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
)

func TestDeviceConsoleBoundaries(t *testing.T) {
	origin, _ := url.Parse("https://device.test:9081")
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			t.Error("console propagated a browser bearer")
		}
		if r.URL.Path == "/" {
			http.SetCookie(w, &http.Cookie{Name: "bff_sid", Value: "synthetic", Path: "/", Secure: true, HttpOnly: true})
			w.Header().Set("Location", "/app/login")
			w.WriteHeader(http.StatusFound)
			return
		}
		if r.URL.Path == "/api/device/policy" {
			if r.Header.Get("X-CSRF-Token") != "synthetic" {
				t.Error("console did not preserve the BFF CSRF token")
			}
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		http.NotFound(w, r)
	}))
	defer upstream.Close()
	handler := deviceConsole(origin, upstream.URL, true)
	for _, test := range []struct {
		method, path, peer, host, origin string
		want                             int
	}{
		{"GET", "/", "192.168.12.6:1000", "device.test:9081", "", 302},
		{"GET", "/app.js", "192.168.12.6:1000", "device.test:9081", "", 404},
		{"GET", "/", "192.168.12.6:1000", "foreign.test", "", 307},
		{"GET", "/", "203.0.113.7:1000", "device.test:9081", "", 403},
		{"GET", "/api/policy", "127.0.0.1:1000", "device.test:9081", "", 404},
		{"GET", "/contextforge/", "192.168.12.6:1000", "device.test:9081", "", 404},
		{"PUT", "/api/device/policy", "192.168.12.6:1000", "device.test:9081", "https://foreign.test", 403},
		{"PUT", "/api/device/policy", "192.168.12.6:1000", "device.test:9081", origin.String(), 401},
	} {
		request := httptest.NewRequest(test.method, "https://"+test.host+test.path, nil)
		request.RemoteAddr = test.peer
		request.Header.Set("Origin", test.origin)
		request.Header.Set("X-Forwarded-For", "192.168.12.7")
		request.Header.Set("Authorization", "Bearer synthetic")
		request.Header.Set("X-Frappe-CSRF-Token", "synthetic")
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != test.want {
			t.Errorf("%s from %s: got %d, want %d", test.path, test.peer, response.Code, test.want)
		}
		if test.want == 302 {
			result := response.Result()
			cookies := result.Cookies()
			if result.Header.Get("Location") != "/app/login" || len(cookies) != 1 ||
				cookies[0].Path != "/" || !cookies[0].Secure || !cookies[0].HttpOnly {
				t.Fatal("console rewrote root login or session cookie scope")
			}
		}
	}
}

func TestFinanceTransportDoesNotExposeGatewayAdmin(t *testing.T) {
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Cookie") != "" {
			t.Error("transport forwarded a browser cookie")
		}
		w.WriteHeader(http.StatusAccepted)
	})
	const transport = "/servers/0272fa0fa3fd5e64b42898a53615960c/mcp/"
	for _, test := range []struct {
		path, method, bearer string
		want                 int
	}{
		{"/admin", "GET", "Bearer synthetic", 404},
		{"/tools", "GET", "Bearer synthetic", 404},
		{transport, "POST", "", 401},
		{transport, "PUT", "Bearer synthetic", 405},
		{transport, "POST", "Bearer synthetic", 202},
	} {
		request := httptest.NewRequest(test.method, test.path, nil)
		request.Header.Set("Authorization", test.bearer)
		request.Header.Set("Cookie", "sid=synthetic")
		recorder := httptest.NewRecorder()
		financeTransport(upstream).ServeHTTP(recorder, request)
		if recorder.Code != test.want {
			t.Errorf("%s %s: got %d, want %d", test.method, test.path, recorder.Code, test.want)
		}
	}
}

func TestConsoleDeviceAPIChecksLivePrivilege(t *testing.T) {
	engine, _ := setup(t)
	admin := true
	checked := 0
	handler := consoleDeviceAPI(engine, func(_ context.Context, bearer string) (string, bool) {
		checked++
		return "admin@example.invalid", admin && bearer == "Bearer synthetic"
	})
	request := func(path, peer string) int {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.RemoteAddr = peer
		req.Header.Set("Authorization", "Bearer synthetic")
		result := httptest.NewRecorder()
		handler.ServeHTTP(result, req)
		return result.Code
	}

	if request("/api/policy", "192.168.1.5:1234") != 403 || checked != 0 {
		t.Fatal("management API accepted a non-loopback peer")
	}
	if request("/api/integrations", "127.0.0.1:1234") != 404 || checked != 0 {
		t.Fatal("an unrelated privileged endpoint was exposed")
	}
	if request("/api/policy", "127.0.0.1:1234") != 200 {
		t.Fatal("authenticated administrator could not read policy")
	}
	admin = false
	if request("/api/policy", "127.0.0.1:1234") != 403 || checked != 2 {
		t.Fatal("a demoted user retained access")
	}
}

func TestUnifiedEngineHasNoStaticAdminCredential(t *testing.T) {
	engine, err := openEngine(t.TempDir(), "synthetic-device", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close()
	request := httptest.NewRequest(http.MethodGet, "/api/policy", nil)
	request.RemoteAddr = "127.0.0.1:1234"
	request.Header.Set("Authorization", "Bearer old-agent-token")
	response := httptest.NewRecorder()
	engine.AdminHandler().ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("static token was accepted: %d", response.Code)
	}
}
