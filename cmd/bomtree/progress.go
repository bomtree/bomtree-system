package main

import (
	"fmt"
	"io"
	"time"

	"github.com/bomtree/bomtree-system/internal/builder"
)

func formatProgressDuration(d time.Duration) string {
	if d < 10*time.Second {
		return fmt.Sprintf("%.1fs", d.Seconds())
	}
	if d < time.Minute {
		return fmt.Sprintf("%.0fs", d.Seconds())
	}
	totalSec := int(d.Round(time.Second).Seconds())
	return fmt.Sprintf("%dm%02ds", totalSec/60, totalSec%60)
}

func formatBuildProgress(ev builder.ProgressEvent) (string, bool) {
	if ev.Kind == "source" || ev.BinaryTotal == 0 {
		return "", false
	}
	prefix := fmt.Sprintf("[%d/%d]", ev.BinaryIndex, ev.BinaryTotal)
	pkgRef := ev.Package + ":" + ev.Version
	switch ev.Phase {
	case builder.PhaseFetching:
		return fmt.Sprintf("%s fetching %s...\n", prefix, pkgRef), true
	case builder.PhaseBuilding:
		return fmt.Sprintf("%s building %s...\n", prefix, pkgRef), true
	case builder.PhaseTesting:
		return fmt.Sprintf("%s testing %s...\n", prefix, pkgRef), true
	case builder.PhaseDone:
		switch ev.Status {
		case builder.StatusBuilt:
			return fmt.Sprintf("%s built %s (%s)\n", prefix, pkgRef, formatProgressDuration(ev.Duration)), true
		case builder.StatusSubstituted:
			return fmt.Sprintf("%s cached (remote) %s (%s)\n", prefix, pkgRef, formatProgressDuration(ev.Duration)), true
		case builder.StatusEarlyCutoff:
			return fmt.Sprintf("%s early cutoff %s (%s)\n", prefix, pkgRef, formatProgressDuration(ev.Duration)), true
		default:
			// Keep local cache hits and host-provided packages quiet to avoid noise.
			return "", false
		}
	default:
		return "", false
	}
}

func newCLIProgressReporter(w io.Writer) func(builder.ProgressEvent) {
	if w == nil {
		return nil
	}
	return func(ev builder.ProgressEvent) {
		if line, ok := formatBuildProgress(ev); ok {
			_, _ = io.WriteString(w, line)
		}
	}
}
