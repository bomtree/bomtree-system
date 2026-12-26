package store

import (
	"strings"
	"testing"
)

func TestCheckCaseCollisions(t *testing.T) {
	okEntries := []Entry{
		{Path: "usr/include/zlib.h", Type: "reg"},
		{Path: "usr/include/zconf.h", Type: "reg"},
	}
	if err := CheckCaseCollisions(okEntries); err != nil {
		t.Fatalf("unexpected collision: %v", err)
	}

	badEntries := []Entry{
		{Path: "usr/include/Makefile", Type: "reg"},
		{Path: "usr/include/makefile", Type: "reg"},
	}
	err := CheckCaseCollisions(badEntries)
	if err == nil || !strings.Contains(err.Error(), "case-sensitive APFS") {
		t.Fatalf("expected case-sensitive APFS error, got: %v", err)
	}
}
