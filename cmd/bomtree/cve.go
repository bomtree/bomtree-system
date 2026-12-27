package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/bomtree/bomtree-system/internal/cve"
	"github.com/bomtree/bomtree-system/internal/eval"
	"github.com/bomtree/bomtree-system/internal/repo"
)

func cmdCVECheck(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("cve-check", flag.ContinueOnError)
	repoSpec := fs.String("repo", "bomtree", "Bomtree package repository alias, URL, or github:<owner>/<repo>")
	rev := fs.String("rev", repo.DefaultBomtreeRepoRev, "Git revision/branch/tag to inspect when using --repo")
	repoDir := fs.String("repo-dir", "", "local Bomtree package repository directory (skips Git fetch)")
	storeDir := fs.String("store", defaultStoreDir(), "path to Bomtree store directory")
	includeSources := fs.Bool("include-sources", true, "include sources/**/*.bt packages in addition to pkgs/*/*/BUILD.bt")
	listOnly := fs.Bool("list-packages", false, "list discovered packages and versions and exit")
	deltaOnly := fs.Bool("delta", false, "check only the daily delta CVE feed instead of the full CVE archive")
	date := fs.String("date", "", "specific UTC date (YYYY-MM-DD) for CVEProject/cvelistV5 release")
	feedURL := fs.String("feed-url", "", "custom CVE JSON 5.0 zip feed URL")
	feedZip := fs.String("feed-zip", "", "local CVE JSON 5.0 zip file")
	feedDir := fs.String("feed-dir", "", "local directory containing CVE JSON 5.0 files")
	asJSON := fs.Bool("json", false, "emit JSON report to stdout")
	asMarkdown := fs.Bool("markdown", false, "emit Markdown severity overview to stdout")
	summaryFile := fs.String("summary-file", "", "write Markdown severity overview to FILE (e.g. $GITHUB_STEP_SUMMARY)")
	jsonOut := fs.String("json-out", "", "write full JSON report to FILE")
	emitAdvisories := fs.String("emit-advisories", "", "write matched CVEs as lockfile.Advisory JSON to FILE")
	failOnMatch := fs.Bool("fail-on-match", false, "exit non-zero if any CVE matches")
	if err := fs.Parse(args); err != nil {
		return err
	}

	listOpts := eval.ListOptions{IncludeSources: *includeSources}
	var (
		pkgs      []eval.PackageSummary
		repoURL   string
		commitSHA string
		err       error
	)

	if *repoDir != "" {
		absDir, absErr := filepath.Abs(*repoDir)
		if absErr != nil {
			return absErr
		}
		pkgs, err = eval.ListDirPackages(absDir, listOpts)
		if err != nil {
			return fmt.Errorf("listing packages in %s: %w", absDir, err)
		}
		repoURL = "file://" + filepath.ToSlash(absDir)
		commitSHA = "working-tree"
	} else {
		mgr := repo.NewManager(*storeDir, nil)
		rr, fetchErr := mgr.ResolveAndFetch(ctx, *repoSpec, *rev, "")
		if fetchErr != nil {
			return fmt.Errorf("fetching repo %s@%s: %w", *repoSpec, *rev, fetchErr)
		}
		ev := eval.NewEvaluator(mgr, eval.HostPlatform(), eval.HostPlatform(), nil, nil)
		pkgs, err = ev.ListPackages(rr, listOpts)
		if err != nil {
			return fmt.Errorf("listing packages in %s@%s: %w", rr.URL, rr.CommitSHA, err)
		}
		repoURL = rr.URL
		commitSHA = rr.CommitSHA
	}

	if *listOnly {
		if *asJSON {
			return printJSON(pkgs)
		}
		for _, p := range pkgs {
			line := fmt.Sprintf("%s:%s (%s)", p.Name, p.Version, p.Kind)
			if p.PURL != "" {
				line += " [" + p.PURL + "]"
			}
			fmt.Println(line)
		}
		return nil
	}

	scanRes, err := cve.ScanFeed(ctx, pkgs, cve.FeedOptions{
		DeltaOnly: *deltaOnly,
		Date:      *date,
		FeedURL:   *feedURL,
		FeedZip:   *feedZip,
		FeedDir:   *feedDir,
	})
	if err != nil {
		return fmt.Errorf("scanning CVE feed: %w", err)
	}

	matches := scanRes.Matches
	if matches == nil {
		matches = []cve.Match{}
	}

	report := cve.Report{
		CheckedAt:       time.Now().UTC(),
		FeedSources:     scanRes.Sources,
		RepoURL:         repoURL,
		CommitSHA:       commitSHA,
		PackagesChecked: len(pkgs),
		CVEsScanned:     scanRes.CVEsScanned,
		Summary:         cve.ComputeSeveritySummary(matches),
		Matches:         matches,
		Ignored:         scanRes.Ignored,
	}

	if *jsonOut != "" {
		data, err := json.MarshalIndent(report, "", "  ")
		if err != nil {
			return err
		}
		data = append(data, '\n')
		if err := os.WriteFile(*jsonOut, data, 0o644); err != nil {
			return fmt.Errorf("writing JSON report to %s: %w", *jsonOut, err)
		}
	}

	if *emitAdvisories != "" {
		advs := cve.ToAdvisories(matches)
		data, err := json.MarshalIndent(advs, "", "  ")
		if err != nil {
			return err
		}
		data = append(data, '\n')
		if err := os.WriteFile(*emitAdvisories, data, 0o644); err != nil {
			return fmt.Errorf("writing advisories to %s: %w", *emitAdvisories, err)
		}
	}

	var markdown string
	if *asMarkdown || *summaryFile != "" {
		markdown = cve.FormatMarkdownSummary(report)
	}
	if *summaryFile != "" {
		if err := os.WriteFile(*summaryFile, []byte(markdown), 0o644); err != nil {
			return fmt.Errorf("writing Markdown summary to %s: %w", *summaryFile, err)
		}
	}

	switch {
	case *asJSON:
		if err := printJSON(report); err != nil {
			return err
		}
	case *asMarkdown:
		fmt.Print(markdown)
	default:
		fmt.Printf("Checked %d packages against %d CVEs from %s\n",
			report.PackagesChecked, report.CVEsScanned, strings.Join(report.FeedSources, ", "))
		fmt.Printf("Severity overview: CRITICAL=%d HIGH=%d MEDIUM=%d LOW=%d UNKNOWN=%d (total=%d)\n",
			report.Summary.Critical, report.Summary.High, report.Summary.Medium,
			report.Summary.Low, report.Summary.Unknown, report.Summary.Total)
		if len(report.Matches) == 0 && len(report.Ignored) == 0 {
			fmt.Println("No matching CVEs found.")
		} else {
			if len(report.Matches) == 0 {
				fmt.Println("No active matching CVEs found.")
			}
			for _, m := range report.Matches {
				sev := m.Severity
				if sev == "" {
					sev = "UNKNOWN"
				}
				label := sev
				if m.Score > 0 {
					label = fmt.Sprintf("%s %.1f", sev, m.Score)
				}
				rangeInfo := ""
				if m.AffectedRange != "" {
					rangeInfo = fmt.Sprintf(" (%s)", m.AffectedRange)
				}
				summary := ""
				if m.Summary != "" {
					summary = " — " + m.Summary
				}
				fmt.Printf("[%s] %s: %s:%s%s%s\n", label, m.CVEID, m.Package, m.Version, rangeInfo, summary)
				if len(m.References) > 0 {
					fmt.Printf("  ref: %s\n", strings.Join(m.References, ", "))
				}
			}
			for _, m := range report.Ignored {
				fmt.Printf("[IGNORED] %s: %s:%s — %s\n", m.CVEID, m.Package, m.Version, m.IgnoreReason)
			}
		}
	}

	if *failOnMatch && len(report.Matches) > 0 {
		return fmt.Errorf("found %d CVE match(es)", len(report.Matches))
	}
	return nil
}
