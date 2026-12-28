package generation

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/bomtree/bomtree-system/internal/store"
)

// BootOptions configures systemd-boot entry generation.
type BootOptions struct {
	RootParam      string // e.g. "LABEL=BOMTREE_ROOT"
	ExtraArgs      string // additional kernel command-line args
	CopyKernelFrom string // optional host/source path to copy into <bootDir>/bomtree/gen-<id>/vmlinuz
	CopyInitrdFrom string // optional host/source path to copy into <bootDir>/bomtree/gen-<id>/initrd.img
	TimeoutSeconds int    // defaults to 3
	ConsoleMode    string // defaults to "max"
	SetDefault     bool
}

// EntryFilename returns the systemd-boot entry filename for a generation ID.
func EntryFilename(genID int) string {
	return fmt.Sprintf("bomtree-gen-%d.conf", genID)
}

// WriteBootEntry creates <bootDir>/loader/entries/bomtree-gen-<id>.conf and optionally
// updates <bootDir>/loader/loader.conf to make this generation the default boot entry.
func WriteBootEntry(bootDir string, gen *Generation, opts BootOptions) (string, error) {
	if bootDir == "" {
		return "", nil
	}
	entriesDir := filepath.Join(bootDir, "loader", "entries")
	if err := os.MkdirAll(entriesDir, 0o755); err != nil {
		return "", err
	}

	linuxRel := gen.KernelPath
	initrdRel := gen.InitrdPath
	genBootDir := filepath.Join(bootDir, "bomtree", fmt.Sprintf("gen-%d", gen.ID))

	if opts.CopyKernelFrom != "" {
		if err := os.MkdirAll(genBootDir, 0o755); err != nil {
			return "", err
		}
		dst := filepath.Join(genBootDir, "vmlinuz")
		if err := copyFileAtomic(opts.CopyKernelFrom, dst, 0o644); err != nil {
			return "", fmt.Errorf("copying kernel to ESP: %w", err)
		}
		linuxRel = fmt.Sprintf("/bomtree/gen-%d/vmlinuz", gen.ID)
	} else if linuxRel == "" {
		linuxRel = fmt.Sprintf("/bomtree/gen-%d/vmlinuz", gen.ID)
	}

	if opts.CopyInitrdFrom != "" {
		if err := os.MkdirAll(genBootDir, 0o755); err != nil {
			return "", err
		}
		dst := filepath.Join(genBootDir, "initrd.img")
		if err := copyFileAtomic(opts.CopyInitrdFrom, dst, 0o644); err != nil {
			return "", fmt.Errorf("copying initrd to ESP: %w", err)
		}
		initrdRel = fmt.Sprintf("/bomtree/gen-%d/initrd.img", gen.ID)
	} else if initrdRel == "" {
		initrdRel = fmt.Sprintf("/bomtree/gen-%d/initrd.img", gen.ID)
	}

	rootParam := opts.RootParam
	if rootParam == "" {
		rootParam = "LABEL=BOMTREE_ROOT"
	}

	optParts := []string{
		"root=" + rootParam,
		"ro",
		fmt.Sprintf("bomtree.generation=%d", gen.ID),
		"bomtree.cfs=" + store.TrimHashPrefix(gen.ClosureHash),
	}
	if extra := strings.TrimSpace(opts.ExtraArgs); extra != "" {
		optParts = append(optParts, extra)
	}

	var sb strings.Builder
	fmt.Fprintf(&sb, "title   Bomtree Linux (Generation %d)\n", gen.ID)
	fmt.Fprintf(&sb, "version %d-%s\n", gen.ID, shortHash(gen.ClosureHash, 12))
	fmt.Fprintf(&sb, "linux   %s\n", linuxRel)
	fmt.Fprintf(&sb, "initrd  %s\n", initrdRel)
	fmt.Fprintf(&sb, "options %s\n", strings.Join(optParts, " "))

	entryName := EntryFilename(gen.ID)
	entryPath := filepath.Join(entriesDir, entryName)
	if err := writeFileAtomic(entryPath, []byte(sb.String()), 0o644); err != nil {
		return "", err
	}

	if opts.SetDefault {
		if err := SetDefaultBootEntry(bootDir, gen.ID, opts.TimeoutSeconds, opts.ConsoleMode); err != nil {
			return "", err
		}
	}
	return entryPath, nil
}

// SetDefaultBootEntry atomically updates <bootDir>/loader/loader.conf to boot genID by default.
// When timeoutSeconds <= 0 or consoleMode == "", existing values from loader.conf are preserved
// before falling back to 3 seconds and "max".
func SetDefaultBootEntry(bootDir string, genID int, timeoutSeconds int, consoleMode string) error {
	if bootDir == "" {
		return nil
	}
	loaderDir := filepath.Join(bootDir, "loader")
	if err := os.MkdirAll(loaderDir, 0o755); err != nil {
		return err
	}
	confPath := filepath.Join(loaderDir, "loader.conf")
	if timeoutSeconds <= 0 || consoleMode == "" {
		if existing, err := os.ReadFile(confPath); err == nil {
			for _, line := range strings.Split(string(existing), "\n") {
				fields := strings.Fields(line)
				if len(fields) < 2 {
					continue
				}
				switch fields[0] {
				case "timeout":
					if timeoutSeconds <= 0 {
						if n, convErr := strconv.Atoi(fields[1]); convErr == nil && n > 0 {
							timeoutSeconds = n
						}
					}
				case "console-mode":
					if consoleMode == "" {
						consoleMode = fields[1]
					}
				}
			}
		}
	}
	if timeoutSeconds <= 0 {
		timeoutSeconds = 3
	}
	if consoleMode == "" {
		consoleMode = "max"
	}
	content := fmt.Sprintf("default %s\ntimeout %d\nconsole-mode %s\neditor no\n",
		EntryFilename(genID), timeoutSeconds, consoleMode)
	return writeFileAtomic(confPath, []byte(content), 0o644)
}

func sha256File(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
}

func copyFileAtomic(src, dst string, mode os.FileMode) error {
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	return writeFileAtomic(dst, data, mode)
}

func shortHash(h string, n int) string {
	hexOnly := store.TrimHashPrefix(h)
	if len(hexOnly) > n {
		return hexOnly[:n]
	}
	return hexOnly
}
