package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"

	"github.com/bomtree/bomtree-system/internal/eval"
	"github.com/bomtree/bomtree-system/internal/sysconfig"
)

type desktopSession struct {
	ID      string `json:"id"`
	Type    string `json:"type"` // "wayland" or "x11"
	Name    string `json:"name"`
	Exec    string `json:"exec"`
	Comment string `json:"comment,omitempty"`
	Path    string `json:"path"`
}

type desktopStatusReport struct {
	ConfiguredDesktop []string         `json:"configured_desktop,omitempty"`
	ConfiguredDM      string           `json:"configured_display_manager,omitempty"`
	EffectiveDM       string           `json:"effective_display_manager,omitempty"`
	DefaultTarget     string           `json:"default_target,omitempty"`
	ActiveDM          string           `json:"active_display_manager,omitempty"`
	Sessions          []desktopSession `json:"sessions,omitempty"`
}

func cmdDesktop(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: bomtree desktop <status|list|set|add|remove|enable|disable> [flags]")
	}
	sub := args[0]
	subArgs := args[1:]
	switch sub {
	case "status":
		return cmdDesktopStatus(subArgs)
	case "list":
		return cmdDesktopList(subArgs)
	case "set":
		return cmdDesktopSet(ctx, subArgs)
	case "add":
		return cmdDesktopAdd(ctx, subArgs)
	case "remove":
		return cmdDesktopRemove(ctx, subArgs)
	case "enable":
		return cmdDesktopEnable(subArgs)
	case "disable":
		return cmdDesktopDisable(subArgs)
	default:
		return fmt.Errorf("unknown desktop subcommand %q (expected status, list, set, add, remove, enable, or disable)", sub)
	}
}

func cmdDesktopStatus(args []string) error {
	fs := flag.NewFlagSet("desktop status", flag.ContinueOnError)
	wsFile := fs.String("f", "/etc/bomtree/system.bt", "path to system.bt manifest")
	etcDir := fs.String("etc", "/etc", "path to /etc directory")
	usrDir := fs.String("usr", "/usr", "path to /usr directory")
	asJSON := fs.Bool("json", false, "print status as JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}

	var rep desktopStatusReport
	if ws, err := eval.EvalWorkspace(*wsFile); err == nil && ws.System != nil {
		rep.ConfiguredDesktop = append([]string(nil), ws.System.Desktop...)
		rep.ConfiguredDM = ws.System.DisplayManager
		rep.EffectiveDM = ws.System.EffectiveDisplayManager()
	}

	rep.DefaultTarget = readSystemdUnitLink(filepath.Join(*etcDir, "systemd", "system", "default.target"))
	if rep.DefaultTarget == "" && filepath.Clean(*etcDir) == "/etc" {
		if out, err := exec.Command("systemctl", "get-default").Output(); err == nil {
			rep.DefaultTarget = strings.TrimSpace(string(out))
		}
	}
	rep.ActiveDM = readSystemdUnitLink(filepath.Join(*etcDir, "systemd", "system", "display-manager.service"))

	sessions, err := scanDesktopSessions(*usrDir)
	if err != nil {
		return err
	}
	rep.Sessions = sessions

	if *asJSON {
		return printJSON(rep)
	}
	if len(rep.ConfiguredDesktop) == 0 {
		fmt.Println("Configured desktop: none (headless)")
	} else {
		fmt.Printf("Configured desktop: %s\n", strings.Join(rep.ConfiguredDesktop, ", "))
		if rep.EffectiveDM != "" {
			fmt.Printf("Configured display manager: %s\n", rep.EffectiveDM)
		} else {
			fmt.Println("Configured display manager: none")
		}
	}
	if rep.DefaultTarget != "" {
		fmt.Printf("Active default target: %s\n", rep.DefaultTarget)
	}
	if rep.ActiveDM != "" {
		fmt.Printf("Active display manager: %s\n", rep.ActiveDM)
	}
	if len(rep.Sessions) == 0 {
		fmt.Println("Installed sessions: none")
	} else {
		fmt.Printf("Installed sessions (%d):\n", len(rep.Sessions))
		for _, s := range rep.Sessions {
			fmt.Printf("  %-12s %-8s %s (%s)\n", s.ID, s.Type, s.Name, s.Exec)
		}
	}
	return nil
}

func cmdDesktopList(args []string) error {
	fs := flag.NewFlagSet("desktop list", flag.ContinueOnError)
	wsFile := fs.String("f", "/etc/bomtree/system.bt", "path to system.bt manifest")
	usrDir := fs.String("usr", "/usr", "path to /usr directory")
	asJSON := fs.Bool("json", false, "print list as JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}

	var configured []string
	if ws, err := eval.EvalWorkspace(*wsFile); err == nil && ws.System != nil {
		configured = append([]string(nil), ws.System.Desktop...)
	}
	sessions, err := scanDesktopSessions(*usrDir)
	if err != nil {
		return err
	}

	if *asJSON {
		return printJSON(struct {
			Configured []string         `json:"configured,omitempty"`
			Sessions   []desktopSession `json:"sessions,omitempty"`
		}{
			Configured: configured,
			Sessions:   sessions,
		})
	}
	if len(configured) > 0 {
		fmt.Printf("Configured: %s\n", strings.Join(configured, ", "))
	} else {
		fmt.Println("Configured: none")
	}
	if len(sessions) == 0 {
		fmt.Println("No desktop session descriptors found.")
		return nil
	}
	for _, s := range sessions {
		line := fmt.Sprintf("%-16s %-8s %s — %s", s.ID, s.Type, s.Name, s.Exec)
		if s.Comment != "" {
			line += fmt.Sprintf(" (%s)", s.Comment)
		}
		fmt.Println(line)
	}
	return nil
}

func cmdDesktopSet(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("desktop set", flag.ContinueOnError)
	wsFile := fs.String("f", "/etc/bomtree/system.bt", "path to system.bt manifest")
	lockPath := fs.String("lock", "", "path to system.lock output (defaults to sibling of -f)")
	storeDir := fs.String("store", defaultStoreDir(), "path to Bomtree store directory")
	etcDir := fs.String("etc", "/etc", "path to mutable /etc directory")
	varLibDir := fs.String("var-lib", "/var/lib/bomtree", "path to /var/lib/bomtree directory")
	bootDir := fs.String("boot", "/boot", "path to ESP/systemd-boot directory (empty to skip)")
	targetArch := fs.String("target", "", "target architecture (x86_64, aarch64; defaults to host)")
	cacheURL := fs.String("cache", "", "optional remote binary cache URL")
	keysFile := fs.String("keys", "", "path to keys.bt trust policy")
	dm := fs.String("dm", "", "display manager override (e.g. greetd, sddm, none)")
	dryRun := fs.Bool("dry-run", false, "print updated system.bt without writing or applying")
	skipApply := fs.Bool("no-apply", false, "update system.bt and lockfile without activating a new generation")
	if err := fs.Parse(args); err != nil {
		return err
	}
	names := fs.Args()
	if len(names) == 0 {
		return fmt.Errorf("usage: bomtree desktop set [flags] <name>...")
	}

	updated, err := sysconfig.SetDesktop(*wsFile, names, *dm)
	if err != nil {
		return err
	}
	if *dryRun {
		fmt.Print(string(updated))
		return nil
	}
	if err := sysconfig.WriteAtomic(*wsFile, updated); err != nil {
		return err
	}
	fmt.Printf("Updated desktop in %s: %s\n", *wsFile, strings.Join(names, ", "))

	return lockAndApplyDesktop(ctx, *wsFile, *lockPath, *storeDir, *etcDir, *varLibDir, *bootDir, *targetArch, *cacheURL, *keysFile, *skipApply)
}

func cmdDesktopAdd(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("desktop add", flag.ContinueOnError)
	wsFile := fs.String("f", "/etc/bomtree/system.bt", "path to system.bt manifest")
	lockPath := fs.String("lock", "", "path to system.lock output (defaults to sibling of -f)")
	storeDir := fs.String("store", defaultStoreDir(), "path to Bomtree store directory")
	etcDir := fs.String("etc", "/etc", "path to mutable /etc directory")
	varLibDir := fs.String("var-lib", "/var/lib/bomtree", "path to /var/lib/bomtree directory")
	bootDir := fs.String("boot", "/boot", "path to ESP/systemd-boot directory (empty to skip)")
	targetArch := fs.String("target", "", "target architecture (x86_64, aarch64; defaults to host)")
	cacheURL := fs.String("cache", "", "optional remote binary cache URL")
	keysFile := fs.String("keys", "", "path to keys.bt trust policy")
	dm := fs.String("dm", "", "display manager override (e.g. greetd, sddm, none)")
	dryRun := fs.Bool("dry-run", false, "print updated system.bt without writing or applying")
	skipApply := fs.Bool("no-apply", false, "update system.bt and lockfile without activating a new generation")
	if err := fs.Parse(args); err != nil {
		return err
	}
	names := fs.Args()
	if len(names) == 0 {
		return fmt.Errorf("usage: bomtree desktop add [flags] <name>...")
	}

	added, updated, err := sysconfig.AddDesktop(*wsFile, names, *dm)
	if err != nil {
		return err
	}
	if *dryRun {
		fmt.Print(string(updated))
		return nil
	}
	if err := sysconfig.WriteAtomic(*wsFile, updated); err != nil {
		return err
	}
	if len(added) > 0 {
		fmt.Printf("Added desktop(s) to %s: %s\n", *wsFile, strings.Join(added, ", "))
	} else {
		fmt.Printf("Requested desktop(s) already configured in %s\n", *wsFile)
	}

	return lockAndApplyDesktop(ctx, *wsFile, *lockPath, *storeDir, *etcDir, *varLibDir, *bootDir, *targetArch, *cacheURL, *keysFile, *skipApply)
}

func cmdDesktopRemove(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("desktop remove", flag.ContinueOnError)
	wsFile := fs.String("f", "/etc/bomtree/system.bt", "path to system.bt manifest")
	lockPath := fs.String("lock", "", "path to system.lock output (defaults to sibling of -f)")
	storeDir := fs.String("store", defaultStoreDir(), "path to Bomtree store directory")
	etcDir := fs.String("etc", "/etc", "path to mutable /etc directory")
	varLibDir := fs.String("var-lib", "/var/lib/bomtree", "path to /var/lib/bomtree directory")
	bootDir := fs.String("boot", "/boot", "path to ESP/systemd-boot directory (empty to skip)")
	targetArch := fs.String("target", "", "target architecture (x86_64, aarch64; defaults to host)")
	cacheURL := fs.String("cache", "", "optional remote binary cache URL")
	keysFile := fs.String("keys", "", "path to keys.bt trust policy")
	removeAll := fs.Bool("all", false, "remove all configured desktops")
	dryRun := fs.Bool("dry-run", false, "print updated system.bt without writing or applying")
	skipApply := fs.Bool("no-apply", false, "update system.bt and lockfile without activating a new generation")
	if err := fs.Parse(args); err != nil {
		return err
	}
	names := fs.Args()
	if *removeAll {
		names = nil
	}

	removed, _, updated, err := sysconfig.RemoveDesktop(*wsFile, names)
	if err != nil {
		return err
	}
	if len(removed) == 0 {
		fmt.Printf("No matching desktops configured in %s.\n", *wsFile)
		return nil
	}
	if *dryRun {
		fmt.Print(string(updated))
		return nil
	}
	if err := sysconfig.WriteAtomic(*wsFile, updated); err != nil {
		return err
	}
	fmt.Printf("Removed desktop(s) from %s: %s\n", *wsFile, strings.Join(removed, ", "))

	return lockAndApplyDesktop(ctx, *wsFile, *lockPath, *storeDir, *etcDir, *varLibDir, *bootDir, *targetArch, *cacheURL, *keysFile, *skipApply)
}

func lockAndApplyDesktop(ctx context.Context, wsFile, lockPath, storeDir, etcDir, varLibDir, bootDir, targetArch, cacheURL, keysFile string, skipApply bool) error {
	outLock := siblingLockPath(wsFile, lockPath)
	if err := lockWorkspaceSystem(ctx, storeDir, wsFile, outLock, targetArch); err != nil {
		return fmt.Errorf("updating lockfile %s: %w", outLock, err)
	}
	fmt.Printf("Updated lockfile %s\n", outLock)
	if skipApply {
		return nil
	}
	ws, err := eval.EvalWorkspace(wsFile)
	if err == nil && (ws.System == nil || len(ws.System.ResolvedPackages()) == 0) {
		fmt.Println("No system packages remain in system.bt; skipped activation (previous generation kept).")
		return nil
	}
	applyArgs := []string{
		"-f", wsFile,
		"--store", storeDir,
		"--etc", etcDir,
		"--var-lib", varLibDir,
		"--boot", bootDir,
		"--target", targetArch,
	}
	if cacheURL != "" {
		applyArgs = append(applyArgs, "--cache", cacheURL)
	}
	if keysFile != "" {
		applyArgs = append(applyArgs, "--keys", keysFile)
	}
	return cmdApply(ctx, applyArgs)
}

func cmdDesktopEnable(args []string) error {
	fs := flag.NewFlagSet("desktop enable", flag.ContinueOnError)
	now := fs.Bool("now", false, "also start display-manager.service immediately")
	dryRun := fs.Bool("dry-run", false, "print systemctl commands without running them")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cmds := [][]string{
		{"systemctl", "set-default", "graphical.target"},
	}
	if *now {
		cmds = append(cmds, []string{"systemctl", "start", "display-manager.service"})
	}
	return runDesktopSystemctl(cmds, *dryRun)
}

func cmdDesktopDisable(args []string) error {
	fs := flag.NewFlagSet("desktop disable", flag.ContinueOnError)
	now := fs.Bool("now", false, "also isolate multi-user.target immediately")
	dryRun := fs.Bool("dry-run", false, "print systemctl commands without running them")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cmds := [][]string{
		{"systemctl", "set-default", "multi-user.target"},
	}
	if *now {
		cmds = append(cmds, []string{"systemctl", "isolate", "multi-user.target"})
	}
	return runDesktopSystemctl(cmds, *dryRun)
}

func runDesktopSystemctl(cmds [][]string, dryRun bool) error {
	for _, argv := range cmds {
		if dryRun {
			fmt.Println(strings.Join(argv, " "))
			continue
		}
		c := exec.Command(argv[0], argv[1:]...)
		c.Stdin = os.Stdin
		c.Stdout = os.Stdout
		c.Stderr = os.Stderr
		if err := c.Run(); err != nil {
			return fmt.Errorf("%s: %w", strings.Join(argv, " "), err)
		}
	}
	return nil
}

func readSystemdUnitLink(p string) string {
	tgt, err := os.Readlink(p)
	if err != nil {
		return ""
	}
	return filepath.Base(tgt)
}

func scanDesktopSessions(usrDir string) ([]desktopSession, error) {
	dirs := []struct {
		typ  string
		path string
	}{
		{typ: "wayland", path: filepath.Join(usrDir, "share", "wayland-sessions")},
		{typ: "x11", path: filepath.Join(usrDir, "share", "xsessions")},
	}
	var out []desktopSession
	for _, d := range dirs {
		entries, err := os.ReadDir(d.path)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return nil, fmt.Errorf("reading %s: %w", d.path, err)
		}
		for _, de := range entries {
			if de.IsDir() || !strings.HasSuffix(de.Name(), ".desktop") {
				continue
			}
			full := filepath.Join(d.path, de.Name())
			s, skip, err := parseDesktopEntryFile(full, d.typ, strings.TrimSuffix(de.Name(), ".desktop"))
			if err != nil || skip {
				continue
			}
			out = append(out, s)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Type != out[j].Type {
			return out[i].Type < out[j].Type
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

func parseDesktopEntryFile(path, sessionType, id string) (desktopSession, bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return desktopSession{}, false, err
	}
	defer f.Close()

	s := desktopSession{
		ID:   id,
		Type: sessionType,
		Name: id,
		Path: path,
	}
	inEntry := false
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			inEntry = (line == "[Desktop Entry]")
			continue
		}
		if !inEntry {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch strings.TrimSpace(k) {
		case "Name":
			s.Name = strings.TrimSpace(v)
		case "Exec":
			s.Exec = strings.TrimSpace(v)
		case "Comment":
			s.Comment = strings.TrimSpace(v)
		case "NoDisplay":
			if strings.EqualFold(strings.TrimSpace(v), "true") {
				return desktopSession{}, true, nil
			}
		}
	}
	if err := sc.Err(); err != nil {
		return desktopSession{}, false, err
	}
	return s, false, nil
}
