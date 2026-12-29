package main

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func captureStdout(t *testing.T, fn func() error) string {
	t.Helper()
	orig := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	runErr := fn()
	_ = w.Close()
	os.Stdout = orig
	data, _ := io.ReadAll(r)
	_ = r.Close()
	if runErr != nil {
		t.Fatalf("command failed: %v (output=%q)", runErr, string(data))
	}
	return string(data)
}

func TestScanDesktopSessionsAndDesktopCLI(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	usrDir := filepath.Join(root, "usr")
	etcDir := filepath.Join(root, "etc")
	wsFile := filepath.Join(root, "system.bt")

	wlDir := filepath.Join(usrDir, "share", "wayland-sessions")
	xDir := filepath.Join(usrDir, "share", "xsessions")
	_ = os.MkdirAll(wlDir, 0o755)
	_ = os.MkdirAll(xDir, 0o755)
	_ = os.MkdirAll(filepath.Join(etcDir, "systemd", "system"), 0o755)

	_ = os.WriteFile(filepath.Join(wlDir, "labwc.desktop"), []byte(`[Desktop Entry]
Name=Labwc
Exec=labwc
Comment=Wayland stacking compositor
`), 0o644)
	_ = os.WriteFile(filepath.Join(wlDir, "hidden.desktop"), []byte(`[Desktop Entry]
Name=Hidden
Exec=hidden
NoDisplay=true
`), 0o644)
	_ = os.WriteFile(filepath.Join(xDir, "xfce.desktop"), []byte(`[Desktop Entry]
Name=Xfce Session
Exec=startxfce4
`), 0o644)

	_ = os.Symlink("/usr/lib/systemd/system/graphical.target", filepath.Join(etcDir, "systemd/system/default.target"))
	_ = os.Symlink("/usr/lib/systemd/system/greetd.service", filepath.Join(etcDir, "systemd/system/display-manager.service"))

	_ = os.WriteFile(wsFile, []byte(`
repos = {
    "bomtree": repo(url = "https://github.com/bomtree/bomtree", rev = "main"),
}
system(
    profile = "workstation",
    desktop = "labwc",
    packages = ["bomtree#git"],
)
`), 0o644)

	sessions, err := scanDesktopSessions(usrDir)
	if err != nil {
		t.Fatalf("scanDesktopSessions: %v", err)
	}
	if len(sessions) != 2 || sessions[0].ID != "labwc" || sessions[0].Type != "wayland" || sessions[1].ID != "xfce" || sessions[1].Type != "x11" {
		t.Fatalf("unexpected sessions: %+v", sessions)
	}

	statusOut := captureStdout(t, func() error {
		return cmdDesktop(ctx, []string{"status", "-f", wsFile, "--etc", etcDir, "--usr", usrDir})
	})
	for _, want := range []string{"Configured desktop: labwc", "Configured display manager: greetd", "Active default target: graphical.target", "Active display manager: greetd.service", "Labwc"} {
		if !strings.Contains(statusOut, want) {
			t.Fatalf("status output missing %q:\n%s", want, statusOut)
		}
	}

	listOut := captureStdout(t, func() error {
		return cmdDesktop(ctx, []string{"list", "-f", wsFile, "--usr", usrDir})
	})
	if !strings.Contains(listOut, "labwc") || !strings.Contains(listOut, "xfce") || strings.Contains(listOut, "hidden") {
		t.Fatalf("unexpected list output:\n%s", listOut)
	}

	setOut := captureStdout(t, func() error {
		return cmdDesktop(ctx, []string{"set", "--dry-run", "-f", wsFile, "--dm", "sddm", "sway"})
	})
	if !strings.Contains(setOut, `desktop = "sway"`) || !strings.Contains(setOut, `display_manager = "sddm"`) {
		t.Fatalf("unexpected set --dry-run output:\n%s", setOut)
	}

	addOut := captureStdout(t, func() error {
		return cmdDesktop(ctx, []string{"add", "--dry-run", "-f", wsFile, "sway"})
	})
	if !strings.Contains(addOut, `desktop = ["labwc", "sway"]`) {
		t.Fatalf("unexpected add --dry-run output:\n%s", addOut)
	}

	rmOut := captureStdout(t, func() error {
		return cmdDesktop(ctx, []string{"remove", "--dry-run", "-f", wsFile, "--all"})
	})
	if !strings.Contains(rmOut, `desktop = None`) {
		t.Fatalf("unexpected remove --dry-run output:\n%s", rmOut)
	}

	enOut := captureStdout(t, func() error {
		return cmdDesktop(ctx, []string{"enable", "--now", "--dry-run"})
	})
	if !strings.Contains(enOut, "systemctl set-default graphical.target") || !strings.Contains(enOut, "systemctl start display-manager.service") {
		t.Fatalf("unexpected enable --dry-run output:\n%s", enOut)
	}

	disOut := captureStdout(t, func() error {
		return cmdDesktop(ctx, []string{"disable", "--now", "--dry-run"})
	})
	if !strings.Contains(disOut, "systemctl set-default multi-user.target") || !strings.Contains(disOut, "systemctl isolate multi-user.target") {
		t.Fatalf("unexpected disable --dry-run output:\n%s", disOut)
	}
}
