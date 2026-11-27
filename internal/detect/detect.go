package detect

import (
	"path/filepath"
	"strings"
)

func App(exe string, args []string) string {
	name := strings.ToLower(filepath.Base(exe))
	text := strings.ToLower(strings.Join(args, " "))
	if name == "com.docker.backend" {
		return "Docker port forward"
	}
	for _, x := range []string{"postgres", "mysqld", "redis-server", "mongod", "nginx"} {
		if name == x {
			return x
		}
	}
	for _, x := range []string{"vite", "next", "nuxt", "webpack-dev-server", "react-scripts", "nest"} {
		if strings.Contains(text, x) && (strings.Contains(name, "node") || strings.Contains(text, "node")) {
			return x
		}
	}
	for _, x := range []string{"uvicorn", "gunicorn", "flask"} {
		if strings.Contains(name, x) || strings.Contains(text, x) {
			return x
		}
	}
	if strings.Contains(name, "python") {
		for _, x := range []string{"runserver", "flask", "http.server"} {
			if strings.Contains(text, x) {
				if x == "runserver" {
					return "django"
				}
				return x
			}
		}
	}
	for _, x := range []string{"rails", "puma"} {
		if strings.Contains(name, x) || strings.Contains(text, x) {
			return x
		}
	}
	if strings.Contains(name, "java") {
		return "java"
	}
	if (name == "go" && strings.Contains(text, "run")) || strings.Contains(exe, "/go-build") {
		return "go run"
	}
	return ""
}
