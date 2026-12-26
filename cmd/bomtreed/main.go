//go:build linux

package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/bomtree/bomtree-system/internal/daemon"
	"github.com/bomtree/bomtree-system/internal/version"
)

func main() {
	storeDir := flag.String("store", daemon.DefaultStoreDir, "path to Bomtree store directory (/bomtree)")
	runDir := flag.String("run-dir", daemon.DefaultRunDir, "path to runtime directory (/run/bomtree)")
	socketPath := flag.String("socket", daemon.DefaultSocketPath, "path to Unix domain socket")
	groupName := flag.String("group", "bomtree", "Unix group granted socket access when running as root")
	showVersion := flag.Bool("version", false, "print bomtreed version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Printf("bomtreed %s\n", version.Version)
		return
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	srv := daemon.NewServer(*storeDir, *runDir, *socketPath, *groupName)
	fmt.Fprintf(os.Stderr, "bomtreed: listening on %s (store=%s, kernel_erofs=%v)\n",
		*socketPath, *storeDir, daemon.KernelEROFSAvailable())
	if err := srv.ListenAndServe(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "bomtreed: %v\n", err)
		os.Exit(1)
	}
}
