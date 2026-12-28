package ref

import (
	"reflect"
	"testing"
)

func TestParseValid(t *testing.T) {
	tests := []struct {
		input string
		want  Ref
	}{
		{
			input: "bomtree@v2026.12#caddy",
			want: Ref{
				Repo:    "bomtree",
				Rev:     "v2026.12",
				Package: "caddy",
			},
		},
		{
			input: "bomtree@v2026.12@9f86d08#caddy",
			want: Ref{
				Repo:         "bomtree",
				Rev:          "v2026.12",
				CommitPrefix: "9f86d08",
				Package:      "caddy",
			},
		},
		{
			input: "bomtree@v2026.12@9f86d08#nginx:1.27[http3,-geoip]",
			want: Ref{
				Repo:         "bomtree",
				Rev:          "v2026.12",
				CommitPrefix: "9f86d08",
				Package:      "nginx",
				Version:      "1.27",
				Features: []FeatureMod{
					{Name: "http3", Enabled: true},
					{Name: "geoip", Enabled: false},
				},
			},
		},
		{
			input: "github:bomtree/bomtree@v2026.12#go-mod/golang.org/x/crypto:0.28.0",
			want: Ref{
				Repo:    "github:bomtree/bomtree",
				Rev:     "v2026.12",
				Package: "go-mod/golang.org/x/crypto",
				Version: "0.28.0",
			},
		},
		{
			input: "https://git.corp.internal/pkgs@release/26.04@a1b2c3d#foo",
			want: Ref{
				Repo:         "https://git.corp.internal/pkgs",
				Rev:          "release/26.04",
				CommitPrefix: "a1b2c3d",
				Package:      "foo",
			},
		},
		{
			input: "ssh://git@github.com/acme/pkgs@v1.0#bar",
			want: Ref{
				Repo:    "ssh://git@github.com/acme/pkgs",
				Rev:     "v1.0",
				Package: "bar",
			},
		},
		{
			input: "bomtree#python:3.12",
			want: Ref{
				Repo:    "bomtree",
				Package: "python",
				Version: "3.12",
			},
		},
		{
			input: "file:///tmp/my-repo@v0.1.0@abcdef0#caddy",
			want: Ref{
				Repo:         "file:///tmp/my-repo",
				Rev:          "v0.1.0",
				CommitPrefix: "abcdef0",
				Package:      "caddy",
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.input, func(t *testing.T) {
			got, err := Parse(tc.input)
			if err != nil {
				t.Fatalf("Parse(%q) unexpected error: %v", tc.input, err)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("Parse(%q) = %+v, want %+v", tc.input, got, tc.want)
			}
			if roundTrip := got.String(); roundTrip != tc.input {
				t.Fatalf("String() round-trip = %q, want %q", roundTrip, tc.input)
			}
		})
	}
}

func TestParseInvalid(t *testing.T) {
	invalid := []string{
		"",
		"bomtree@v1.0",
		"#caddy",
		"bomtree@",
		"bomtree@#caddy",
		"bomtree@v1@abc@def#caddy",
		"bomtree@v1@XYZ123#caddy",
		"bomtree@v1@abc#caddy",
		"bomtree@v1#../escape",
		"bomtree@v1#pkg/../escape",
		"bomtree@v1#/leading",
		"bomtree@v1#trailing/",
		"bomtree@v1#nginx[http3,-http3]",
		"bomtree@v1#nginx[http3,http3]",
		"bomtree@v1#foo:",
		"bomtree@v1#foo[]",
		"bomtree@v1#foo[a,]",
		"bomtree@v1#foo:1:2",
		"ssh://git@github.com/acme/pkgs@v1@v2@v3#bar",
	}

	for _, raw := range invalid {
		t.Run(raw, func(t *testing.T) {
			if _, err := Parse(raw); err == nil {
				t.Fatalf("Parse(%q) expected error, got nil", raw)
			}
		})
	}
}

func TestParseLabelAndFilePath(t *testing.T) {
	tests := []struct {
		label    string
		wantPkg  string
		wantVer  string
		wantFile string
		wantFeat []FeatureMod
	}{
		{
			label:    "//pkgs/g/go:1.23",
			wantPkg:  "go",
			wantVer:  "1.23",
			wantFile: "pkgs/g/go/BUILD.bt",
		},
		{
			label:    "//pkgs/n/nginx:1.27[http3,-geoip]",
			wantPkg:  "nginx",
			wantVer:  "1.27",
			wantFile: "pkgs/n/nginx/BUILD.bt",
			wantFeat: []FeatureMod{{Name: "http3", Enabled: true}, {Name: "geoip", Enabled: false}},
		},
		{
			label:    "//sources/go-mod/golang.org/x/crypto:0.28.0",
			wantPkg:  "go-mod/golang.org/x/crypto",
			wantVer:  "0.28.0",
			wantFile: "sources/go-mod/golang.org/x/crypto.bt",
		},
		{
			label:    "//sources/cargo/aho-corasick:1.1.5",
			wantPkg:  "cargo/aho-corasick",
			wantVer:  "1.1.5",
			wantFile: "sources/cargo/a/ah/aho-corasick.bt",
		},
		{
			label:    "//sources/cargo/cc:1.2.0",
			wantPkg:  "cargo/cc",
			wantVer:  "1.2.0",
			wantFile: "sources/cargo/c/cc/cc.bt",
		},
		{
			label:    "//sources/cargo/a:0.1.0",
			wantPkg:  "cargo/a",
			wantVer:  "0.1.0",
			wantFile: "sources/cargo/a/a/a.bt",
		},
	}

	for _, tc := range tests {
		t.Run(tc.label, func(t *testing.T) {
			lbl, err := ParseLabel(tc.label)
			if err != nil {
				t.Fatalf("ParseLabel(%q) error: %v", tc.label, err)
			}
			if lbl.Package != tc.wantPkg || lbl.Version != tc.wantVer {
				t.Fatalf("got pkg=%q ver=%q, want %q %q", lbl.Package, lbl.Version, tc.wantPkg, tc.wantVer)
			}
			if !reflect.DeepEqual(lbl.Features, tc.wantFeat) {
				t.Fatalf("got features=%+v, want %+v", lbl.Features, tc.wantFeat)
			}
			fp, err := lbl.FilePath()
			if err != nil {
				t.Fatalf("FilePath() error: %v", err)
			}
			if fp != tc.wantFile {
				t.Fatalf("FilePath() = %q, want %q", fp, tc.wantFile)
			}
		})
	}

	badLabels := []string{
		"pkgs/g/go",
		"//",
		"//foo/bar",
		"//pkgs/g/../x",
		"//pkgs/g",
		"//pkgs/g/a/b",
		"//sources/",
	}
	for _, bad := range badLabels {
		t.Run("bad:"+bad, func(t *testing.T) {
			if _, err := ParseLabel(bad); err == nil {
				t.Fatalf("ParseLabel(%q) expected error, got nil", bad)
			}
		})
	}
}
