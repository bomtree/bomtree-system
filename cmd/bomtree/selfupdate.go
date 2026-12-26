package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/bomtree/bomtree-system/internal/selfupdate"
)

func cmdSelfUpdate(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("self-update", flag.ContinueOnError)
	targetVersion := fs.String("version", "latest", "target release version (e.g. v0.2.0 or latest)")
	checkOnly := fs.Bool("check", false, "check for updates without installing")
	var yes bool
	fs.BoolVar(&yes, "y", false, "install update without prompting")
	fs.BoolVar(&yes, "yes", false, "install update without prompting")
	force := fs.Bool("force", false, "reinstall even if already on target version")
	wantDaemon := fs.Bool("daemon", false, "also update sibling bomtreed binary (Linux only)")
	noDaemon := fs.Bool("no-daemon", false, "do not update bomtreed even if present")
	noRestart := fs.Bool("no-restart", false, "do not restart bomtreed.service after updating")
	binDir := fs.String("bin-dir", "", "override target installation directory (defaults to running executable directory)")
	repoName := fs.String("repo", selfupdate.DefaultRepo, "GitHub repository in owner/name format")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *wantDaemon && *noDaemon {
		return fmt.Errorf("--daemon and --no-daemon cannot be used together")
	}

	mode := selfupdate.DaemonAuto
	if *wantDaemon {
		mode = selfupdate.DaemonAlways
	} else if *noDaemon {
		mode = selfupdate.DaemonNever
	}

	opts := selfupdate.Options{
		TargetVersion: *targetVersion,
		Repo:          *repoName,
		BinDir:        *binDir,
		DaemonMode:    mode,
		NoRestart:     *noRestart,
		Force:         *force,
	}

	plan, err := selfupdate.Check(ctx, opts)
	if err != nil {
		return err
	}

	if *checkOnly {
		if !plan.UpdateAvailable {
			fmt.Printf("Bomtree %s is up to date (latest: %s).\n", plan.CurrentVersion, plan.TargetVersion)
			return nil
		}
		url := ""
		if plan.Release != nil && plan.Release.HTMLURL != "" {
			url = " (" + plan.Release.HTMLURL + ")"
		}
		fmt.Printf("Update available: %s -> %s%s\n", plan.CurrentVersion, plan.TargetVersion, url)
		if plan.UpdateDaemon {
			fmt.Printf("Targets: %s, %s\n", plan.BomtreePath, plan.BomtreedPath)
		} else {
			fmt.Printf("Target: %s\n", plan.BomtreePath)
		}
		return nil
	}

	if !plan.UpdateAvailable {
		fmt.Printf("Bomtree is already up to date (%s).\n", plan.CurrentVersion)
		return nil
	}

	if !yes {
		ok, err := selfupdate.PromptConfirm(os.Stdin, os.Stderr, plan)
		if err != nil {
			return err
		}
		if !ok {
			fmt.Println("Update canceled.")
			return nil
		}
	}

	res, err := selfupdate.Apply(ctx, plan, opts)
	if err != nil {
		return err
	}
	printSelfUpdateResult(os.Stdout, res)
	return nil
}

// maybeSelfUpdateBeforeUpgrade checks for a newer bomtree/bomtreed release and,
// if accepted (or yes is true), installs it and returns the updated bomtree path.
// Release check failures are logged as warnings so offline/rate-limited upgrades continue.
func maybeSelfUpdateBeforeUpgrade(ctx context.Context, in io.Reader, out io.Writer, yes bool, opts selfupdate.Options) (string, error) {
	plan, err := selfupdate.Check(ctx, opts)
	if err != nil {
		fmt.Fprintf(out, "warning: could not check for Bomtree updates: %v\n", err)
		return "", nil
	}
	if !plan.UpdateAvailable {
		fmt.Fprintf(out, "Bomtree is already up to date (%s).\n", plan.CurrentVersion)
		return "", nil
	}
	if !yes {
		ok, err := selfupdate.PromptConfirm(in, out, plan)
		if err != nil {
			return "", err
		}
		if !ok {
			fmt.Fprintln(out, "Skipping Bomtree binary update.")
			return "", nil
		}
	}
	res, err := selfupdate.Apply(ctx, plan, opts)
	if err != nil {
		return "", err
	}
	printSelfUpdateResult(out, res)
	return res.BomtreePath, nil
}

func printSelfUpdateResult(out io.Writer, res *selfupdate.Result) {
	if res.DaemonUpdated {
		fmt.Fprintf(out, "Updated bomtree (%s) and bomtreed (%s) from %s to %s.\n",
			res.BomtreePath, res.BomtreedPath, res.OldVersion, res.NewVersion)
		if res.RestartNote != "" {
			fmt.Fprintf(out, "%s.\n", res.RestartNote)
		}
		return
	}
	fmt.Fprintf(out, "Updated bomtree (%s) from %s to %s.\n",
		res.BomtreePath, res.OldVersion, res.NewVersion)
}
