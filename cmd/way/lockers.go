package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"golang.org/x/term"

	"github.com/nookarin/waystation/internal/rider"
)

func cmdWhistle(args []string) error {
	fs := flag.NewFlagSet("whistle", flag.ExitOnError)
	dir := fs.String("state-dir", rider.DefaultDir(), "state directory")
	var target string
	if len(args) > 0 && len(args[0]) > 0 && args[0][0] != '-' {
		target, args = args[0], args[1:]
	}
	fs.Parse(args)
	if target == "" && fs.NArg() > 0 {
		target = fs.Arg(0)
	}
	if target == "" {
		return errors.New("usage: way whistle <device-name>")
	}
	st, keys, err := rider.Load(*dir)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	n, err := (&rider.Client{State: st, Keys: keys, Dir: *dir}).Whistle(ctx, target)
	if err != nil {
		return err
	}
	fmt.Printf("Whistle sent to %q on %d network interface(s). It can take a minute to boot.\n", target, n)
	return nil
}

func cmdLockers(args []string) error {
	if len(args) == 0 || args[0] != "mount" {
		return errors.New("usage: way lockers mount <mountpoint> [--url URL] [--user NAME] [--read-only]")
	}
	return cmdLockersMount(args[1:])
}

// cmdLockersMount wraps `rclone mount` over the Station's WebDAV endpoint (LCK-5).
func cmdLockersMount(args []string) error {
	fs := flag.NewFlagSet("lockers mount", flag.ExitOnError)
	dir := fs.String("state-dir", rider.DefaultDir(), "state directory")
	url := fs.String("url", "", "Board URL (default: the Station's address inside the mesh)")
	user := fs.String("user", "", "your Waystation username")
	sub := fs.String("path", "", "mount only this folder of your Lockers")
	ro := fs.Bool("read-only", false, "mount read-only")
	cache := fs.String("vfs-cache-mode", "writes", "rclone VFS cache mode (off, minimal, writes, full)")
	var mountpoint string
	if len(args) > 0 && len(args[0]) > 0 && args[0][0] != '-' {
		mountpoint, args = args[0], args[1:]
	}
	fs.Parse(args)
	if mountpoint == "" && fs.NArg() > 0 {
		mountpoint = fs.Arg(0)
	}
	if mountpoint == "" || *user == "" {
		return errors.New("usage: way lockers mount <mountpoint> --user NAME [--url URL] [--path FOLDER] [--read-only]")
	}

	rclone, err := exec.LookPath("rclone")
	if err != nil {
		return errors.New("rclone is not installed. Install it from https://rclone.org/install/ and try again")
	}
	if runtime.GOOS == "windows" && !winFspInstalled() {
		return errors.New("mounting on Windows needs WinFsp. Install it from https://winfsp.dev/ (then restart this terminal) and try again")
	}

	base := strings.TrimRight(*url, "/")
	if base == "" {
		st, _, err := rider.Load(*dir)
		if err != nil {
			return err
		}
		p, err := netip.ParsePrefix(st.MeshCIDR)
		if err != nil {
			return fmt.Errorf("this device's enrollment has no mesh range (%v); pass --url", err)
		}
		base = "http://" + p.Addr().Next().String() + ":8080" // the Board on the Station's mesh address
		fmt.Fprintf(os.Stderr, "Using %s (the Station inside the mesh; run `way up` first). Override with --url.\n", base)
	}

	pass := os.Getenv("WAY_LOCKERS_PASSWORD")
	if pass == "" {
		if !term.IsTerminal(int(os.Stdin.Fd())) {
			return errors.New("no terminal to ask for a password; set WAY_LOCKERS_PASSWORD")
		}
		fmt.Fprintf(os.Stderr, "Password for %s: ", *user)
		b, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stderr)
		if err != nil {
			return err
		}
		pass = string(b)
	}
	// rclone wants its password in "obscured" form; hand it over on stdin so it
	// never appears in a process listing.
	obs := exec.Command(rclone, "obscure", "-")
	obs.Stdin = strings.NewReader(pass)
	var out bytes.Buffer
	obs.Stdout = &out
	if err := obs.Run(); err != nil {
		return fmt.Errorf("rclone obscure: %w", err)
	}

	if runtime.GOOS != "windows" { // on Windows rclone wants a drive letter or a path that does not exist yet
		if err := os.MkdirAll(mountpoint, 0o750); err != nil {
			return err
		}
	}
	cmdArgs := []string{"mount", "waystation:" + strings.TrimLeft(*sub, "/"), mountpoint, "--vfs-cache-mode", *cache}
	if *ro {
		cmdArgs = append(cmdArgs, "--read-only")
	}
	c := exec.Command(rclone, cmdArgs...)
	// Configure the remote through the environment: no config file, no secrets in argv.
	c.Env = append(os.Environ(),
		"RCLONE_CONFIG_WAYSTATION_TYPE=webdav",
		"RCLONE_CONFIG_WAYSTATION_URL="+base+"/dav",
		"RCLONE_CONFIG_WAYSTATION_VENDOR=other",
		"RCLONE_CONFIG_WAYSTATION_USER="+*user,
		"RCLONE_CONFIG_WAYSTATION_PASS="+strings.TrimSpace(out.String()),
	)
	c.Stdout, c.Stderr = os.Stdout, os.Stderr
	fmt.Fprintf(os.Stderr, "Mounting your Lockers at %s. Press Ctrl-C to unmount.\n", mountpoint)
	if err := c.Start(); err != nil {
		return err
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	go func() { // rclone unmounts cleanly on Ctrl-C; forward it
		if s, ok := <-sig; ok && c.Process != nil {
			c.Process.Signal(s)
		}
	}()
	return c.Wait()
}

func winFspInstalled() bool {
	for _, env := range []string{"ProgramFiles(x86)", "ProgramFiles"} {
		if root := os.Getenv(env); root != "" {
			if _, err := os.Stat(filepath.Join(root, "WinFsp")); err == nil {
				return true
			}
		}
	}
	return false
}
