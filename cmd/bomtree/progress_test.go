package main

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/bomtree/bomtree-system/internal/builder"
)

func TestCLIProgressReporter(t *testing.T) {
	var buf bytes.Buffer
	report := newCLIProgressReporter(&buf)

	// Source nodes and local cache hits should stay quiet.
	report(builder.ProgressEvent{
		Kind:        "source",
		Phase:       builder.PhaseDone,
		Package:     "c/gmp",
		Version:     "6.3.0",
		Status:      builder.StatusFetched,
		BinaryTotal: 3,
	})
	report(builder.ProgressEvent{
		Kind:        "binary",
		BinaryIndex: 1,
		BinaryTotal: 3,
		Phase:       builder.PhaseDone,
		Package:     "zlib",
		Version:     "1.3.1",
		Status:      builder.StatusCacheHit,
	})
	report(builder.ProgressEvent{
		Kind:        "binary",
		BinaryIndex: 2,
		BinaryTotal: 3,
		Phase:       builder.PhaseDone,
		Package:     "openssl",
		Version:     "3.3.2",
		Status:      builder.StatusSubstituted,
		Duration:    1200 * time.Millisecond,
	})
	report(builder.ProgressEvent{
		Kind:        "binary",
		BinaryIndex: 3,
		BinaryTotal: 3,
		Phase:       builder.PhaseFetching,
		Package:     "ffmpeg",
		Version:     "9.1",
	})
	report(builder.ProgressEvent{
		Kind:        "binary",
		BinaryIndex: 3,
		BinaryTotal: 3,
		Phase:       builder.PhaseBuilding,
		Package:     "ffmpeg",
		Version:     "9.1",
	})
	report(builder.ProgressEvent{
		Kind:        "binary",
		BinaryIndex: 3,
		BinaryTotal: 3,
		Phase:       builder.PhaseTesting,
		Package:     "ffmpeg",
		Version:     "9.1",
	})
	report(builder.ProgressEvent{
		Kind:        "binary",
		BinaryIndex: 3,
		BinaryTotal: 3,
		Phase:       builder.PhaseDone,
		Package:     "ffmpeg",
		Version:     "9.1",
		Status:      builder.StatusBuilt,
		Duration:    74 * time.Second,
	})

	want := strings.Join([]string{
		"[2/3] cached (remote) openssl:3.3.2 (1.2s)",
		"[3/3] fetching ffmpeg:9.1...",
		"[3/3] building ffmpeg:9.1...",
		"[3/3] testing ffmpeg:9.1...",
		"[3/3] built ffmpeg:9.1 (1m14s)",
		"",
	}, "\n")
	if buf.String() != want {
		t.Fatalf("progress output mismatch:\ngot:\n%s\nwant:\n%s", buf.String(), want)
	}
}
