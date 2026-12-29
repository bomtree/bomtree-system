package generation

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bomtree/bomtree-system/internal/store"
)

func buildTestManifest(t *testing.T, st *store.Store, pkg, ver string, files map[string]string) *store.Manifest {
	t.Helper()
	dir := t.TempDir()
	for rel, content := range files {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	entries, outHash, err := st.IngestDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	m := &store.Manifest{
		FormatVersion: store.FormatVersion,
		Kind:          "binary",
		Package:       pkg,
		Version:       ver,
		Output:        "out",
		Entries:       entries,
		OutputHash:    outHash,
	}
	if _, err := st.WritePkgManifest(m); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestGenerationApplySoftRebootFullRebootAndRollback(t *testing.T) {
	root := t.TempDir()
	st := store.New(filepath.Join(root, "bomtree"))
	etcDir := filepath.Join(root, "etc")
	varLib := filepath.Join(root, "var-lib")
	bootDir := filepath.Join(root, "boot")

	kernel1 := filepath.Join(root, "vmlinuz-1")
	kernel2 := filepath.Join(root, "vmlinuz-2")
	initrd1 := filepath.Join(root, "initrd-1")
	_ = os.WriteFile(kernel1, []byte("kernel-v1"), 0o644)
	_ = os.WriteFile(kernel2, []byte("kernel-v2"), 0o644)
	_ = os.WriteFile(initrd1, []byte("initrd-v1"), 0o644)

	mgr := NewManager(st, etcDir, varLib, bootDir)

	// Gen 1: initial apply -> reboot.
	m1 := buildTestManifest(t, st, "base", "1.0", map[string]string{
		"usr/bin/app":                         "app-v1",
		"usr/share/factory/etc/os-release":    "ID=bomtree\nVERSION=1\n",
		"usr/share/factory/etc/app.conf":      "mode=default\n",
		"usr/share/factory/etc/hostname":      "bomtree\n",
	})
	res1, err := mgr.Apply(ApplyOptions{
		Profile:                "server",
		Manifests:              []*store.Manifest{m1},
		KernelPath:             kernel1,
		InitrdPath:             initrd1,
		RootParam:              "LABEL=BOMTREE_ROOT",
		MaterializeDirFallback: true,
	})
	if err != nil {
		t.Fatalf("gen1 apply: %v", err)
	}
	if res1.Generation.ID != 1 || res1.Generation.RebootMode != RebootFull {
		t.Fatalf("unexpected gen1: %+v", res1.Generation)
	}
	if res1.DirFallback == "" {
		t.Fatalf("expected fallback .dir path")
	}
	loaderConf, err := os.ReadFile(filepath.Join(bootDir, "loader", "loader.conf"))
	if err != nil || !strings.Contains(string(loaderConf), "default bomtree-gen-1.conf") {
		t.Fatalf("bad loader.conf: %q err=%v", string(loaderConf), err)
	}
	entry1, err := os.ReadFile(filepath.Join(bootDir, "loader", "entries", "bomtree-gen-1.conf"))
	if err != nil || !strings.Contains(string(entry1), "bomtree.generation=1") || !strings.Contains(string(entry1), "root=LABEL=BOMTREE_ROOT") {
		t.Fatalf("bad entry1: %q err=%v", string(entry1), err)
	}

	// Admin modifies /etc/app.conf after gen 1.
	if err := os.WriteFile(filepath.Join(etcDir, "app.conf"), []byte("mode=custom\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Gen 2: userspace-only change (same kernel/initrd) -> soft-reboot!
	m2 := buildTestManifest(t, st, "base", "2.0", map[string]string{
		"usr/bin/app":                         "app-v2",
		"usr/share/factory/etc/os-release":    "ID=bomtree\nVERSION=2\n",
		"usr/share/factory/etc/app.conf":      "mode=v2\n",
		"usr/share/factory/etc/hostname":      "bomtree\n",
	})
	res2, err := mgr.Apply(ApplyOptions{
		Profile:    "server",
		Manifests:  []*store.Manifest{m2},
		KernelPath: kernel1,
		InitrdPath: initrd1,
		RootParam:  "LABEL=BOMTREE_ROOT",
	})
	if err != nil {
		t.Fatalf("gen2 apply: %v", err)
	}
	if res2.Generation.ID != 2 || res2.Generation.RebootMode != RebootSoftReboot {
		t.Fatalf("expected gen2 soft-reboot, got id=%d mode=%s", res2.Generation.ID, res2.Generation.RebootMode)
	}
	// os-release unmodified -> updated; app.conf modified -> preserved.
	osRel, _ := os.ReadFile(filepath.Join(etcDir, "os-release"))
	if !strings.Contains(string(osRel), "VERSION=2") {
		t.Fatalf("expected os-release updated to VERSION=2, got %q", string(osRel))
	}
	appConf, _ := os.ReadFile(filepath.Join(etcDir, "app.conf"))
	if string(appConf) != "mode=custom\n" {
		t.Fatalf("expected admin app.conf preserved, got %q", string(appConf))
	}

	// Gen 3: kernel change -> full reboot.
	res3, err := mgr.Apply(ApplyOptions{
		Profile:    "server",
		Manifests:  []*store.Manifest{m2},
		KernelPath: kernel2,
		InitrdPath: initrd1,
	})
	if err != nil {
		t.Fatalf("gen3 apply: %v", err)
	}
	if res3.Generation.ID != 3 || res3.Generation.RebootMode != RebootFull {
		t.Fatalf("expected gen3 full reboot, got id=%d mode=%s", res3.Generation.ID, res3.Generation.RebootMode)
	}

	// Rollback to gen 2 without --with-etc keeps /etc as-is.
	rb2, err := mgr.Rollback(RollbackOptions{TargetID: 2, WithEtc: false})
	if err != nil {
		t.Fatalf("rollback gen2: %v", err)
	}
	if rb2.ActiveID != 2 || rb2.RebootMode != RebootFull || rb2.EtcRestored {
		t.Fatalf("unexpected rollback gen2 result: %+v", rb2)
	}
	cur, err := mgr.Current()
	if err != nil || cur.ID != 2 {
		t.Fatalf("expected current=2, got %+v err=%v", cur, err)
	}
	loaderConf2, _ := os.ReadFile(filepath.Join(bootDir, "loader", "loader.conf"))
	if !strings.Contains(string(loaderConf2), "default bomtree-gen-2.conf") {
		t.Fatalf("expected loader.conf pointing to gen2, got %q", string(loaderConf2))
	}

	// Rollback to gen 2 WITH --with-etc restores snapshot taken right before gen 2 sync
	// (which had os-release VERSION=1 and app.conf mode=custom).
	rb2Etc, err := mgr.Rollback(RollbackOptions{TargetID: 2, WithEtc: true})
	if err != nil {
		t.Fatalf("rollback --with-etc: %v", err)
	}
	if !rb2Etc.EtcRestored || rb2Etc.PreRollbackSnap == "" {
		t.Fatalf("expected EtcRestored and safety snapshot: %+v", rb2Etc)
	}
	osRelRestored, _ := os.ReadFile(filepath.Join(etcDir, "os-release"))
	if !strings.Contains(string(osRelRestored), "VERSION=1") {
		t.Fatalf("expected os-release restored to VERSION=1, got %q", string(osRelRestored))
	}
}

func TestApplyExtractsClosureKernelAndCarriesInitrd(t *testing.T) {
	root := t.TempDir()
	st := store.New(filepath.Join(root, "bomtree"))
	etcDir := filepath.Join(root, "etc")
	varLib := filepath.Join(root, "var-lib")
	bootDir := filepath.Join(root, "boot")

	initrd := filepath.Join(root, "initrd.img")
	if err := os.WriteFile(initrd, []byte("initrd-bytes"), 0o644); err != nil {
		t.Fatal(err)
	}

	mgr := NewManager(st, etcDir, varLib, bootDir)
	m1 := buildTestManifest(t, st, "linux", "7.4", map[string]string{
		"usr/lib/modules/7.4.0/vmlinuz": "kernel-7.4-bytes",
	})
	res1, err := mgr.Apply(ApplyOptions{
		Profile:            "vm",
		Manifests:          []*store.Manifest{m1},
		InitrdPath:         initrd,
		BootTimeoutSeconds: 5,
	})
	if err != nil {
		t.Fatalf("gen1 apply: %v", err)
	}
	gotKernel, err := os.ReadFile(filepath.Join(bootDir, "bomtree/gen-1/vmlinuz"))
	if err != nil || string(gotKernel) != "kernel-7.4-bytes" {
		t.Fatalf("extracted kernel = %q err=%v, want kernel-7.4-bytes", string(gotKernel), err)
	}
	loaderConf, _ := os.ReadFile(filepath.Join(bootDir, "loader/loader.conf"))
	if !strings.Contains(string(loaderConf), "timeout 5") {
		t.Fatalf("expected timeout 5 in loader.conf, got %q", string(loaderConf))
	}

	// Gen 2: userspace-only change, no KernelPath or InitrdPath passed -> carries initrd and stays soft-reboot.
	mApp := buildTestManifest(t, st, "app", "1.0", map[string]string{
		"usr/bin/app": "app-v1",
	})
	res2, err := mgr.Apply(ApplyOptions{
		Profile:   "vm",
		Manifests: []*store.Manifest{m1, mApp},
	})
	if err != nil {
		t.Fatalf("gen2 apply: %v", err)
	}
	if res2.Generation.RebootMode != RebootSoftReboot {
		t.Fatalf("expected gen2 soft-reboot, got %s (k1=%s k2=%s i1=%s i2=%s)",
			res2.Generation.RebootMode,
			res1.Generation.KernelSHA256, res2.Generation.KernelSHA256,
			res1.Generation.InitrdSHA256, res2.Generation.InitrdSHA256)
	}
	gotInitrd2, err := os.ReadFile(filepath.Join(bootDir, "bomtree/gen-2/initrd.img"))
	if err != nil || string(gotInitrd2) != "initrd-bytes" {
		t.Fatalf("carried initrd = %q err=%v, want initrd-bytes", string(gotInitrd2), err)
	}
}

func TestBootTimeoutPreservedOnRollback(t *testing.T) {
	root := t.TempDir()
	st := store.New(filepath.Join(root, "bomtree"))
	etcDir := filepath.Join(root, "etc")
	varLib := filepath.Join(root, "var-lib")
	bootDir := filepath.Join(root, "boot")

	kernel := filepath.Join(root, "vmlinuz")
	initrd := filepath.Join(root, "initrd")
	_ = os.WriteFile(kernel, []byte("kernel"), 0o644)
	_ = os.WriteFile(initrd, []byte("initrd"), 0o644)

	mgr := NewManager(st, etcDir, varLib, bootDir)
	m1 := buildTestManifest(t, st, "base", "1.0", map[string]string{
		"usr/bin/app": "v1",
	})
	m2 := buildTestManifest(t, st, "base", "2.0", map[string]string{
		"usr/bin/app": "v2",
	})

	if _, err := mgr.Apply(ApplyOptions{
		Profile:            "demo",
		Manifests:          []*store.Manifest{m1},
		KernelPath:         kernel,
		InitrdPath:         initrd,
		BootTimeoutSeconds: 5,
		BootConsoleMode:    "keep",
	}); err != nil {
		t.Fatalf("gen1 apply: %v", err)
	}
	// Gen 2 passes 0 / "" and should inherit timeout 5 and console-mode keep.
	if _, err := mgr.Apply(ApplyOptions{
		Profile:    "demo",
		Manifests:  []*store.Manifest{m2},
		KernelPath: kernel,
		InitrdPath: initrd,
	}); err != nil {
		t.Fatalf("gen2 apply: %v", err)
	}
	conf, err := os.ReadFile(filepath.Join(bootDir, "loader", "loader.conf"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"default bomtree-gen-2.conf", "timeout 5", "console-mode keep"} {
		if !strings.Contains(string(conf), want) {
			t.Fatalf("gen2 loader.conf missing %q:\n%s", want, string(conf))
		}
	}

	if _, err := mgr.Rollback(RollbackOptions{TargetID: 1}); err != nil {
		t.Fatalf("rollback: %v", err)
	}
	confAfter, err := os.ReadFile(filepath.Join(bootDir, "loader", "loader.conf"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"default bomtree-gen-1.conf", "timeout 5", "console-mode keep"} {
		if !strings.Contains(string(confAfter), want) {
			t.Fatalf("rollback loader.conf missing %q:\n%s", want, string(confAfter))
		}
	}
}

func TestRollbackRelocatedStoreCFS(t *testing.T) {
	root := t.TempDir()
	st := store.New(filepath.Join(root, "bomtree"))
	etcDir := filepath.Join(root, "etc")
	varLib := filepath.Join(root, "var-lib")
	bootDir := filepath.Join(root, "boot")

	mgr := NewManager(st, etcDir, varLib, bootDir)
	m1 := buildTestManifest(t, st, "base", "1.0", map[string]string{"usr/bin/app": "v1"})
	m2 := buildTestManifest(t, st, "base", "2.0", map[string]string{"usr/bin/app": "v2"})

	res1, err := mgr.Apply(ApplyOptions{Profile: "demo", Manifests: []*store.Manifest{m1}})
	if err != nil {
		t.Fatalf("gen1 apply: %v", err)
	}
	if _, err := mgr.Apply(ApplyOptions{Profile: "demo", Manifests: []*store.Manifest{m2}}); err != nil {
		t.Fatalf("gen2 apply: %v", err)
	}

	// Simulate staged image relocated from a host temp directory.
	gen1Path := filepath.Join(mgr.GenerationsDir(), "1", "generation.json")
	raw, err := os.ReadFile(gen1Path)
	if err != nil {
		t.Fatal(err)
	}
	stale := strings.Replace(string(raw), res1.Generation.CFSPath, "/tmp/nonexistent-stage/env/"+store.TrimHashPrefix(res1.Generation.ClosureHash)+".cfs", 1)
	if err := os.WriteFile(gen1Path, []byte(stale), 0o644); err != nil {
		t.Fatal(err)
	}

	rb, err := mgr.Rollback(RollbackOptions{TargetID: 1})
	if err != nil {
		t.Fatalf("rollback with stale cfs_path failed: %v", err)
	}
	if rb.ActiveID != 1 {
		t.Fatalf("expected ActiveID=1, got %d", rb.ActiveID)
	}
}

func TestApplyDesktopUnitLifecycle(t *testing.T) {
	root := t.TempDir()
	st := store.New(filepath.Join(root, "bomtree"))
	etcDir := filepath.Join(root, "etc")
	varLib := filepath.Join(root, "var-lib")

	mgr := NewManager(st, etcDir, varLib, "")
	mBase := buildTestManifest(t, st, "base", "1.0", map[string]string{"usr/bin/app": "v1"})

	defaultTarget := filepath.Join(etcDir, "systemd/system/default.target")
	dmLink := filepath.Join(etcDir, "systemd/system/display-manager.service")

	// 1. Pure headless: zero desktop symlinks created.
	if _, err := mgr.Apply(ApplyOptions{
		Profile:            "server",
		Manifests:          []*store.Manifest{mBase},
		ManageDesktopUnits: true,
		DesktopEnabled:     false,
	}); err != nil {
		t.Fatalf("gen1 headless: %v", err)
	}
	if _, err := os.Lstat(defaultTarget); !os.IsNotExist(err) {
		t.Fatalf("expected no default.target on pure headless install, err=%v", err)
	}
	if _, err := os.Lstat(dmLink); !os.IsNotExist(err) {
		t.Fatalf("expected no display-manager.service on pure headless install, err=%v", err)
	}

	// 2. Enable desktop labwc with greetd.
	res2, err := mgr.Apply(ApplyOptions{
		Profile:               "workstation",
		Desktop:               []string{"labwc"},
		DisplayManager:        "greetd",
		ManageDesktopUnits:    true,
		DesktopEnabled:        true,
		DisplayManagerService: "greetd.service",
		Manifests:             []*store.Manifest{mBase},
	})
	if err != nil {
		t.Fatalf("gen2 labwc: %v", err)
	}
	if len(res2.Generation.Desktop) != 1 || res2.Generation.DisplayManager != "greetd" {
		t.Fatalf("unexpected gen2 desktop metadata: %+v", res2.Generation)
	}
	if tgt, err := os.Readlink(defaultTarget); err != nil || tgt != "/usr/lib/systemd/system/graphical.target" {
		t.Fatalf("default.target = %q err=%v, want graphical.target", tgt, err)
	}
	if tgt, err := os.Readlink(dmLink); err != nil || tgt != "/usr/lib/systemd/system/greetd.service" {
		t.Fatalf("display-manager.service = %q err=%v, want greetd.service", tgt, err)
	}

	// 3. Switch display manager to sddm -> auto-updated.
	if _, err := mgr.Apply(ApplyOptions{
		Profile:               "workstation",
		Desktop:               []string{"labwc"},
		DisplayManager:        "sddm",
		ManageDesktopUnits:    true,
		DesktopEnabled:        true,
		DisplayManagerService: "sddm.service",
		Manifests:             []*store.Manifest{mBase},
	}); err != nil {
		t.Fatalf("gen3 sddm: %v", err)
	}
	if tgt, err := os.Readlink(dmLink); err != nil || tgt != "/usr/lib/systemd/system/sddm.service" {
		t.Fatalf("display-manager.service = %q err=%v, want sddm.service", tgt, err)
	}

	// 4. Admin overrides default.target to multi-user.target -> preserved as conflict on apply.
	_ = os.Remove(defaultTarget)
	if err := os.Symlink("/usr/lib/systemd/system/multi-user.target", defaultTarget); err != nil {
		t.Fatal(err)
	}
	res4, err := mgr.Apply(ApplyOptions{
		Profile:               "workstation",
		Desktop:               []string{"labwc"},
		DisplayManager:        "sddm",
		ManageDesktopUnits:    true,
		DesktopEnabled:        true,
		DisplayManagerService: "sddm.service",
		Manifests:             []*store.Manifest{mBase},
	})
	if err != nil {
		t.Fatalf("gen4 admin override: %v", err)
	}
	if res4.EtcReport == nil || res4.EtcReport.Conflicts != 0 {
		// Factory target (graphical.target) did not change between gen3 and gen4, so admin override stays untouched.
		t.Fatalf("unexpected gen4 etc report: %+v", res4.EtcReport)
	}
	if tgt, err := os.Readlink(defaultTarget); err != nil || tgt != "/usr/lib/systemd/system/multi-user.target" {
		t.Fatalf("expected admin default.target preserved, got %q err=%v", tgt, err)
	}

	// 5. Remove desktop -> display-manager.service removed, default.target cleanly converges to multi-user.target.
	res5, err := mgr.Apply(ApplyOptions{
		Profile:            "server",
		ManageDesktopUnits: true,
		DesktopEnabled:     false,
		Manifests:          []*store.Manifest{mBase},
	})
	if err != nil {
		t.Fatalf("gen5 remove desktop: %v", err)
	}
	if res5.EtcReport == nil || res5.EtcReport.Removed != 1 || res5.EtcReport.Conflicts != 0 {
		t.Fatalf("unexpected gen5 etc report: %+v", res5.EtcReport)
	}
	if _, err := os.Lstat(dmLink); !os.IsNotExist(err) {
		t.Fatalf("expected display-manager.service removed, err=%v", err)
	}
	if tgt, err := os.Readlink(defaultTarget); err != nil || tgt != "/usr/lib/systemd/system/multi-user.target" {
		t.Fatalf("expected default.target multi-user.target, got %q err=%v", tgt, err)
	}
}

