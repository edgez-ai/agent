package accesscontrol

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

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
