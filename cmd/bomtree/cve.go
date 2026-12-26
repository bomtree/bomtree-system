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
	date := fs.String("date", "", "specific UTC date (YYYY-MM-DD) for CVEProject/cvelistV5 daily release")
	feedURL := fs.String("feed-url", "", "custom CVE JSON 5.0 zip feed URL")
	feedZip := fs.String("feed-zip", "", "local CVE JSON 5.0 zip file")
	feedDir := fs.String("feed-dir", "", "local directory containing CVE JSON 5.0 files")
	asJSON := fs.Bool("json", false, "emit JSON output")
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

	feed, err := cve.LoadFeed(ctx, cve.FeedOptions{
		Date:    *date,
		FeedURL: *feedURL,
		FeedZip: *feedZip,
		FeedDir: *feedDir,
	})
	if err != nil {
		return fmt.Errorf("loading CVE feed: %w", err)
	}

	matches := cve.Check(pkgs, feed)
	if matches == nil {
		matches = []cve.Match{}
	}

	report := cve.Report{
		CheckedAt:       time.Now().UTC(),
		FeedSources:     feed.Sources,
		RepoURL:         repoURL,
		CommitSHA:       commitSHA,
		PackagesChecked: len(pkgs),
		CVEsScanned:     len(feed.Records),
		Matches:         matches,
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

	if *asJSON {
		if err := printJSON(report); err != nil {
			return err
		}
	} else {
		fmt.Printf("Checked %d packages against %d CVEs from %s\n",
			report.PackagesChecked, report.CVEsScanned, strings.Join(report.FeedSources, ", "))
		if len(report.Matches) == 0 {
			fmt.Println("No matching CVEs found.")
		} else {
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
		}
	}

	if *failOnMatch && len(report.Matches) > 0 {
		return fmt.Errorf("found %d CVE match(es)", len(report.Matches))
	}
	return nil
}
