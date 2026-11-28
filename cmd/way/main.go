// way is the Rider: the headless agent that joins a device to a Station.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/nookarin/waystation/internal/control"
	"github.com/nookarin/waystation/internal/mesh"
	"github.com/nookarin/waystation/internal/rider"
)

var version = "dev"

const usage = `way - the Waystation Rider

Usage:
  way join <ticket> [--name NAME] [--station URL]   enroll this device
  way up [--iface way0]                             connect to the mesh (needs root)
  way status                                        show this device and its peers
  way whistle <device>                              wake one of your devices (Wake-on-LAN)
  way lockers mount <dir> --user NAME [--url URL]   mount your Lockers with rclone
  way leave                                         forget this enrollment
  way version

Options common to all commands:
  --state-dir DIR   where keys and state live (default: ` + "`$WAY_STATE_DIR` or your config dir" + `)
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "join":
		err = cmdJoin(os.Args[2:])
	case "up":
		err = cmdUp(os.Args[2:])
	case "status":
		err = cmdStatus(os.Args[2:])
	case "leave":
		err = cmdLeave(os.Args[2:])
	case "whistle":
		err = cmdWhistle(os.Args[2:])
	case "lockers":
		err = cmdLockers(os.Args[2:])
	case "version", "--version":
		fmt.Println("way", version)
	case "help", "-h", "--help":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "way: unknown command %q\n\n%s", os.Args[1], usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "way:", err)
		os.Exit(1)
	}
}

func cmdJoin(args []string) error {
	fs := flag.NewFlagSet("join", flag.ExitOnError)
	dir := fs.String("state-dir", rider.DefaultDir(), "state directory")
	name := fs.String("name", "", "device name (default: hostname)")
	station := fs.String("station", "", "reach the station at this URL instead of the one in the ticket")
	port := fs.Int("listen-port", rider.DefaultListenPort, "UDP port for WireGuard")
	// Allow the ticket before or after the flags.
	var ticket string
	if len(args) > 0 && len(args[0]) > 0 && args[0][0] != '-' {
		ticket, args = args[0], args[1:]
	}
	fs.Parse(args)
	if ticket == "" && fs.NArg() > 0 {
		ticket = fs.Arg(0)
	}
	if ticket == "" {
		return errors.New("usage: way join <ticket>")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	st, nm, err := rider.Join(ctx, ticket, rider.JoinOptions{
		Dir: *dir, Name: *name, ListenPort: *port, StationOverride: *station,
	})
	if err != nil {
		return err
	}
	fmt.Printf("Joined %s as %q.\n  mesh address: %s\n  peers you can reach: %d\nRun `way up` (as root) to connect.\n",
		st.StationURL, st.Name, st.MeshIP, len(nm.Peers))
	return nil
}

type statusFile struct {
	Updated time.Time    `json:"updated"`
	Peers   []statusPeer `json:"peers"`
}

type statusPeer struct {
	Name     string `json:"name"`
	MeshIP   string `json:"mesh_ip"`
	Endpoint string `json:"endpoint,omitempty"`
}

func cmdUp(args []string) error {
	fs := flag.NewFlagSet("up", flag.ExitOnError)
	dir := fs.String("state-dir", rider.DefaultDir(), "state directory")
	iface := fs.String("iface", "way0", "tunnel interface name")
	fs.Parse(args)

	st, keys, err := rider.Load(*dir)
	if err != nil {
		return err
	}
	tun, err := mesh.NewTunnel(*iface, keys.WGPrivate, st.ListenPort)
	if err != nil {
		return err
	}
	defer tun.Close()
	if err := tun.Configure(mustAddr(st.MeshIP), mustPrefix(st.MeshCIDR)); err != nil {
		return err
	}
	fmt.Printf("%s up: %s (%s)\n", tun.Name(), st.MeshIP, st.Name)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	host := rider.StationHost(st.StationURL)
	c := &rider.Client{State: st, Keys: keys, Dir: *dir, Log: func(f string, a ...any) {
		fmt.Fprintf(os.Stderr, time.Now().Format("15:04:05 ")+f+"\n", a...)
	}}
	// The Signal Box connection (REL-1/REL-2) and STUN discovery (NET-5).
	relay := rider.NewRelayManager(c, tun)
	c.ExtraEndpoints = relay.ExtraEndpoints
	go relay.Run(ctx)
	apply := func(nm *control.Netmap) error {
		relay.SetInfo(nm.Relay)
		peers, err := rider.PeersFromNetmap(nm, host, rider.LocalPrefixes())
		if err != nil {
			return err
		}
		if err := tun.SetPeers(peers); err != nil {
			return err
		}
		sf := statusFile{Updated: time.Now()}
		for _, p := range nm.Peers {
			sp := statusPeer{Name: p.Name, MeshIP: p.MeshIP}
			if ep := rider.PickEndpoint(rider.LocalPrefixes(), p.Endpoints); ep.IsValid() {
				sp.Endpoint = ep.String()
			}
			sf.Peers = append(sf.Peers, sp)
		}
		b, _ := json.MarshalIndent(sf, "", "  ")
		os.WriteFile(filepath.Join(*dir, "status.json"), b, 0o600)
		fmt.Fprintf(os.Stderr, "%s network map: %d peer(s)\n", time.Now().Format("15:04:05"), len(nm.Peers))
		return nil
	}
	err = c.Run(ctx, apply)
	if errors.Is(err, context.Canceled) {
		return nil
	}
	return err
}

func cmdStatus(args []string) error {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	dir := fs.String("state-dir", rider.DefaultDir(), "state directory")
	fs.Parse(args)
	st, _, err := rider.Load(*dir)
	if err != nil {
		return err
	}
	fmt.Printf("device:   %s\nstation:  %s\nmesh ip:  %s\n", st.Name, st.StationURL, st.MeshIP)
	b, err := os.ReadFile(filepath.Join(*dir, "status.json"))
	if err != nil {
		fmt.Println("peers:    (not connected yet; run `way up`)")
		return nil
	}
	var sf statusFile
	if json.Unmarshal(b, &sf) != nil {
		return nil
	}
	fmt.Printf("peers (as of %s):\n", sf.Updated.Format(time.DateTime))
	for _, p := range sf.Peers {
		fmt.Printf("  %-20s %-15s %s\n", p.Name, p.MeshIP, p.Endpoint)
	}
	if len(sf.Peers) == 0 {
		fmt.Println("  none")
	}
	return nil
}

func cmdLeave(args []string) error {
	fs := flag.NewFlagSet("leave", flag.ExitOnError)
	dir := fs.String("state-dir", rider.DefaultDir(), "state directory")
	fs.Parse(args)
	if err := rider.Leave(*dir); err != nil {
		return err
	}
	fmt.Println("Left. Revoke the device from the Departures Board too, so the Station forgets it.")
	return nil
}
