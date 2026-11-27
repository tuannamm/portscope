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
