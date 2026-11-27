package process

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func Branch(cwd string) (string, error) {
	for dir := cwd; ; dir = filepath.Dir(dir) {
		p := filepath.Join(dir, ".git")
		st, e := os.Stat(p)
		if e == nil {
			if !st.IsDir() {
				b, e := os.ReadFile(p)
				if e != nil {
					return "", e
				}
				line := strings.TrimSpace(string(b))
				if !strings.HasPrefix(line, "gitdir: ") {
					return "", fmt.Errorf("invalid .git file")
				}
				p = strings.TrimSpace(strings.TrimPrefix(line, "gitdir: "))
				if !filepath.IsAbs(p) {
					p = filepath.Join(dir, p)
				}
			}
			b, e := os.ReadFile(filepath.Join(p, "HEAD"))
			if e != nil {
				return "", e
			}
			h := strings.TrimSpace(string(b))
			if strings.HasPrefix(h, "ref:") {
				ref := strings.TrimSpace(strings.TrimPrefix(h, "ref:"))
				if ref == "" {
					return "", fmt.Errorf("invalid symbolic HEAD")
				}
				return strings.TrimPrefix(ref, "refs/heads/"), nil
			}
			if len(h) >= 7 {
				return h[:7], nil
			}
			return "", fmt.Errorf("invalid HEAD")
		}
		if !os.IsNotExist(e) {
			return "", e
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
	}
	return "", fmt.Errorf("no git repository")
}
