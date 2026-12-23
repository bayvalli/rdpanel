package app

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"

	"github.com/bropines/rdpanel/internal/config"
	"github.com/bropines/rdpanel/internal/crypto"
	"github.com/bropines/rdpanel/internal/store"
	"github.com/bropines/rdpanel/internal/vpn"
)

// cmdVPN manages the WireGuard network without the panel: for the first device
// (the panel may only be reachable through the VPN) and for recovery. A running
// server picks the changes up within seconds.
func cmdVPN(ctx context.Context, args []string, env config.LookupFunc, stdio Stdio) error {
	if len(args) == 0 {
		return fmt.Errorf("%w: expected `vpn setup`, `vpn add-device`, `vpn remove-device` or `vpn list`", errUsage)
	}
	switch args[0] {
	case "setup":
		return cmdVPNSetup(ctx, args[1:], env, stdio)
	case "add-device":
		return cmdVPNAddDevice(ctx, args[1:], env, stdio)
	case "remove-device":
		return cmdVPNRemoveDevice(ctx, args[1:], env, stdio)
	case "list":
		return cmdVPNList(ctx, args[1:], env, stdio)
	}
	return fmt.Errorf("%w: unknown vpn command %q", errUsage, args[0])
}

func cmdVPNSetup(ctx context.Context, args []string, env config.LookupFunc, stdio Stdio) error {
	fs := newFlagSet("vpn setup", stdio)
	endpoint := fs.String("endpoint", "", "public host name or IP address of this server")
	port := fs.Int("port", 0, "UDP port (default 51820)")
	address := fs.String("address", "", "server address in the tunnel (default 10.66.66.1/24)")
	keyStdin := fs.Bool("server-key-stdin", false, "read an existing WireGuard server private key from stdin (migration)")
	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return usageErr(err)
	}
	if len(pos) > 0 {
		return fmt.Errorf("%w: unexpected argument %q", errUsage, pos[0])
	}
	in := vpn.WireGuardInput{Enabled: new(true)}
	if *endpoint != "" {
		in.Endpoint = endpoint
	}
	if *port != 0 {
		in.ListenPort = port
	}
	if *address != "" {
		in.Address = address
	}
	if *keyStdin {
		line, err := bufio.NewReader(stdio.In).ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return fmt.Errorf("read key: %w", err)
		}
		k, err := vpn.ParseKey(line)
		if err != nil {
			return fmt.Errorf("server key: %w", err)
		}
		in.PrivateKey = &k
	}
	svc, st, closeDB, err := openVPNForCLI(ctx, env, stdio)
	if err != nil {
		return err
	}
	defer closeDB()
	cfg, err := svc.UpdateWireGuard(ctx, in, nil)
	if err != nil {
		return err
	}
	if err := auditCLI(ctx, st, "vpn.wireguard_update", "wireguard", map[string]any{"enabled": true, "endpoint": cfg.Endpoint,
		"listen_port": cfg.ListenPort, "address": cfg.Address, "server_key_imported": *keyStdin}); err != nil {
		return err
	}
	fmt.Fprintf(stdio.Out, "WireGuard is on.\n  endpoint:   %s\n  address:    %s\n  public key: %s\nOpen UDP port %d in the firewall.\n",
		cfg.EndpointWithPort(), cfg.Address, cfg.PublicKey, cfg.ListenPort)
	return nil
}

func cmdVPNAddDevice(ctx context.Context, args []string, env config.LookupFunc, stdio Stdio) error {
	fs := newFlagSet("vpn add-device", stdio)
	publicKey := fs.String("public-key", "", "the device's public key; without it a key pair is made and printed once")
	address := fs.String("address", "", "address in the tunnel (default: the next free one)")
	pos, err := parseInterspersed(fs, args)
	if err != nil {
		return usageErr(err)
	}
	if len(pos) != 1 {
		return fmt.Errorf("%w: expected exactly one <name>", errUsage)
	}
	private := ""
	if *publicKey == "" {
		k, err := vpn.NewPrivateKey()
		if err != nil {
			return err
		}
		pub, err := k.Public()
		if err != nil {
			return err
		}
		private, *publicKey = k.String(), pub.String()
	}
	svc, st, closeDB, err := openVPNForCLI(ctx, env, stdio)
	if err != nil {
		return err
	}
	defer closeDB()
	p, err := svc.AddPeer(ctx, pos[0], *publicKey, *address, nil)
	if err != nil {
		return err
	}
	if err := auditCLI(ctx, st, "vpn.peer_create", p.Name, map[string]any{"name": p.Name, "address": p.Address}); err != nil {
		return err
	}
	if private == "" {
		fmt.Fprintf(stdio.Out, "added %q with address %s\n", p.Name, p.Address)
		return nil
	}
	cfg, err := svc.WireGuard(ctx)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdio.Err, "added %q. This configuration contains the device's private key and is shown only once:\n\n", p.Name)
	fmt.Fprint(stdio.Out, cfg.ClientConfig(private, p.Address))
	return nil
}

func cmdVPNRemoveDevice(ctx context.Context, args []string, env config.LookupFunc, stdio Stdio) error {
	if len(args) != 1 {
		return fmt.Errorf("%w: expected exactly one <name>", errUsage)
	}
	svc, st, closeDB, err := openVPNForCLI(ctx, env, stdio)
	if err != nil {
		return err
	}
	defer closeDB()
	peers, err := svc.Peers(ctx)
	if err != nil {
		return err
	}
	var match []*store.VPNPeer
	for _, p := range peers {
		if p.Name == args[0] || p.Address == args[0] {
			match = append(match, p)
		}
	}
	if len(match) != 1 {
		return fmt.Errorf("%d devices match %q; use the address shown by `vpn list`", len(match), args[0])
	}
	if err := svc.RemovePeer(ctx, match[0].ID); err != nil {
		return err
	}
	if err := auditCLI(ctx, st, "vpn.peer_delete", match[0].Name, map[string]any{"name": match[0].Name}); err != nil {
		return err
	}
	fmt.Fprintf(stdio.Out, "removed %q\n", match[0].Name)
	return nil
}

func cmdVPNList(ctx context.Context, args []string, env config.LookupFunc, stdio Stdio) error {
	if len(args) != 0 {
		return fmt.Errorf("%w: vpn list takes no arguments", errUsage)
	}
	svc, _, closeDB, err := openVPNForCLI(ctx, env, stdio)
	if err != nil {
		return err
	}
	defer closeDB()
	peers, err := svc.Peers(ctx)
	if err != nil {
		return err
	}
	w := tabwriter.NewWriter(stdio.Out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "NAME\tADDRESS\tPUBLIC KEY")
	for _, p := range peers {
		fmt.Fprintf(w, "%s\t%s\t%s\n", p.Name, p.Address, p.PublicKey)
	}
	return w.Flush()
}

func auditCLI(ctx context.Context, st *store.Store, action, target string, details map[string]any) error {
	return st.AdminAudit.Record(ctx, &store.AuditEntry{ActorName: cliActor, Action: action,
		TargetType: "vpn", TargetID: strings.TrimSpace(target), Details: details})
}

// openVPNForCLI is openStoreForCLI with the secrets key: the server's
// WireGuard key is stored sealed.
func openVPNForCLI(ctx context.Context, env config.LookupFunc, stdio Stdio) (*vpn.Service, *store.Store, func(), error) {
	cfg, err := config.Load(env)
	if err != nil {
		return nil, nil, nil, err
	}
	log := NewLogger(cfg.Log, stdio.Err)
	// A key made here would not be the panel's: it could not read what this
	// command stores.
	if cfg.SecretKey.Reveal() == "" {
		if _, err := os.Stat(cfg.SecretKeyFile); err != nil {
			return nil, nil, nil, fmt.Errorf("the panel's secret key is missing (%w); start the panel once, or set RDPANEL_SECRET_KEY as the panel does", err)
		}
	}
	key, _, err := crypto.LoadAEADKey(cfg.SecretKey.Reveal(), cfg.SecretKeyFile)
	if err != nil {
		return nil, nil, nil, err
	}
	aead, err := crypto.NewAEAD(key)
	if err != nil {
		return nil, nil, nil, err
	}
	d, err := openDB(ctx, cfg, log)
	if err != nil {
		return nil, nil, nil, err
	}
	st := store.New(d, store.WithSecrets(aead))
	return vpn.New(st, aead, cfg, log), st, func() { _ = d.Close() }, nil
}
