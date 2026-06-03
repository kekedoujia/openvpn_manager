package main

import (
	"io"
	"os"
	"os/exec"
	"strconv"
)

func fileExists(p string) bool {
	info, err := os.Stat(p)
	return err == nil && !info.IsDir()
}

func copyFile(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	defer out.Close()
	if _, err := io.Copy(out, in); err != nil {
		return err
	}
	return out.Close()
}

// chownNobody sets owner nobody:nogroup (matches what OpenVPN drops to).
func chownNobody(path string) error {
	// resolve uids lazily; ignore failures on exotic systems
	out, err := exec.Command("id", "-u", "nobody").Output()
	if err != nil {
		return err
	}
	uid, _ := strconv.Atoi(trimNL(out))
	gid := uid
	if g, err := exec.Command("getent", "group", "nogroup").Output(); err == nil {
		// nogroup:x:65534:
		parts := splitColon(trimNL(g))
		if len(parts) >= 3 {
			gid, _ = strconv.Atoi(parts[2])
		}
	}
	return os.Chown(path, uid, gid)
}

func trimNL(b []byte) string {
	s := string(b)
	for len(s) > 0 && (s[len(s)-1] == '\n' || s[len(s)-1] == '\r' || s[len(s)-1] == ' ') {
		s = s[:len(s)-1]
	}
	return s
}

func splitColon(s string) []string {
	var out []string
	cur := ""
	for _, r := range s {
		if r == ':' {
			out = append(out, cur)
			cur = ""
			continue
		}
		cur += string(r)
	}
	out = append(out, cur)
	return out
}
