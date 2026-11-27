package detect

import (
	"path/filepath"
	"regexp"
	"strings"
)

var python = regexp.MustCompile(`^python([23](\.[0-9]+)?)?$`)
var nextTitle = regexp.MustCompile(`^next-server \(v[0-9]+\.[0-9]+\.[0-9]+[^)]*\)$`)
var ruby = regexp.MustCompile(`^ruby([0-9]+(\.[0-9]+)*)?$`)

// toolToken accepts an exact command basename or a file within its known package.
func toolToken(token, tool string) bool {
	if filepath.Base(token) == tool {
		return true
	}
	p := "/" + strings.TrimPrefix(filepath.ToSlash(token), "./")
	switch tool {
	case "next":
		return strings.Contains(p, "/node_modules/next/dist/bin/next") && filepath.Base(p) == "next"
	case "nest":
		return strings.Contains(p, "/node_modules/@nestjs/cli/") && filepath.Base(p) == "nest.js"
	default:
		return strings.Contains(p, "/node_modules/"+tool+"/") && (strings.HasSuffix(p, ".js") || strings.HasSuffix(p, ".mjs"))
	}
}
func App(exe string, args []string) string {
	name := filepath.Base(exe)
	interpreterNames := []string{strings.ToLower(name)}
	if len(args) > 0 {
		interpreterNames = append(interpreterNames, strings.ToLower(filepath.Base(args[0])))
		if nextTitle.MatchString(args[0]) {
			return "next"
		}
	}
	isInterpreter := func(match func(string) bool) bool {
		for _, n := range interpreterNames {
			if match(n) {
				return true
			}
		}
		return false
	}
	if name == "com.docker.backend" {
		return "Docker port forward"
	}
	for _, t := range []string{"postgres", "mysqld", "redis-server", "mongod", "nginx"} {
		if name == t {
			return t
		}
	}
	for _, t := range []string{"vite", "next", "nuxt", "webpack-dev-server", "react-scripts", "nest"} {
		if name == t {
			return t
		}
	}
	if isInterpreter(func(n string) bool { return n == "node" || n == "nodejs" }) {
		for _, a := range args {
			for _, t := range []string{"vite", "next", "nuxt", "webpack-dev-server", "react-scripts", "nest"} {
				if toolToken(a, t) {
					return t
				}
			}
		}
	}
	py := isInterpreter(python.MatchString)
	for _, t := range []string{"uvicorn", "gunicorn", "flask"} {
		if name == t {
			return t
		}
		if py {
			for i, a := range args {
				if filepath.Base(a) == t || (i > 0 && args[i-1] == "-m" && a == t) {
					return t
				}
			}
		}
	}
	if py {
		for i, a := range args {
			if a == "runserver" && i > 0 && filepath.Base(args[i-1]) == "manage.py" {
				return "django"
			}
			if a == "http.server" && i > 0 && args[i-1] == "-m" {
				return "http.server"
			}
		}
	}
	for _, t := range []string{"rails", "puma"} {
		if name == t {
			return t
		}
		if isInterpreter(ruby.MatchString) {
			for _, a := range args {
				if filepath.Base(a) == t {
					return t
				}
			}
		}
	}
	if name == "java" {
		return "java"
	}
	if name == "go" {
		for _, a := range args {
			if a == "run" {
				return "go run"
			}
		}
	}
	if strings.Contains(exe, "/go-build") && strings.Contains(exe, "/exe/") {
		return "go run"
	}
	return ""
}
