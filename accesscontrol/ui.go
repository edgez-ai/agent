package accesscontrol

import (
	"embed"
	"net/http"
)

//go:embed ui/*
var ui embed.FS

func serveUI(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Path
	if name == "/" {
		name = "/index.html"
	}
	content, err := ui.ReadFile("ui" + name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	switch name {
	case "/app.js":
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	case "/style.css":
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
	default:
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
	}
	_, _ = w.Write(content)
}
