package detect

import "testing"

func TestApp(t *testing.T) {
	for _, v := range []struct {
		exe  string
		args []string
		want string
	}{{"node", []string{"node", "vite"}, "vite"}, {"python3", []string{"python3", "manage.py", "runserver"}, "django"}, {"ruby", []string{"ruby", "puma"}, "puma"}, {"/a/com.docker.backend", nil, "Docker port forward"}, {"redis-server", nil, "redis-server"}, {"java", nil, "java"}} {
		if x := App(v.exe, v.args); x != v.want {
			t.Errorf("%s: %q", v.exe, x)
		}
	}
}

func TestNoSubstringMatches(t *testing.T) {
	for _, word := range []string{"invite", "nested", "honest", "guardrails", "trails", "nextcloud"} {
		for _, exe := range []string{"node", "python3", "ruby", "/bin/echo"} {
			if a := App(exe, []string{exe, word}); a != "" {
				t.Errorf("%s %s: %s", exe, word, a)
			}
		}
	}
	for _, tool := range []string{"uvicorn", "gunicorn", "flask", "rails", "puma"} {
		if a := App("/bin/echo", []string{"echo", tool}); a != "" {
			t.Errorf("echo %s: %s", tool, a)
		}
	}
}
func TestKnownPaths(t *testing.T) {
	for _, tc := range []struct {
		exe  string
		args []string
		want string
	}{
		{"node", []string{"node", "/app/node_modules/vite/bin/vite.js"}, "vite"},
		{"node", []string{"node", "/app/node_modules/next/dist/bin/next"}, "next"},
		{"python3", []string{"python3", "-m", "http.server"}, "http.server"},
		{"python3", []string{"python3", "-m", "flask"}, "flask"},
		{"python3", []string{"python3", "-m", "uvicorn", "app:app"}, "uvicorn"},
	} {
		if a := App(tc.exe, tc.args); a != tc.want {
			t.Errorf("%v: %q", tc, a)
		}
	}
}
