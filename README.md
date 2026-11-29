# Waystation

A self-hosted private mesh network and personal cloud storage, in one container, managed from a web page.

Every device you own joins a private, encrypted WireGuard network. Services live only on that network, so you
reach your own things from anywhere without exposing a login page to the internet.

> **Status: early.** Accounts, device enrollment, the LAN mesh, the Departures Board, Lockers (file storage),
> Wake-on-LAN (Whistle), local HTTPS, NAT traversal (STUN, hole punching), the relay (Signal Box, over UDP and
> WebSocket), device key expiry and ticket QR codes are built. They are tested on loopback and with simulated failures
> only: the NAT test lab and a real phone-hotspot run have not been done. Mesh name resolution, automatic certificates for
> real domains are not built yet. The Android app is written and builds, but has not been run on a phone. See [What works today](#what-works-today) and
> [the threat model](docs/threat-model.md).

## Vocabulary

| Term | Meaning |
|---|---|
| **Station** | The hub: control plane, mesh endpoint and dashboard, in one container (`waystationd`) |
| **Rider** | The headless agent on each device (`way`) |
| **Ticket** | Single-use code, valid 10 minutes, that enrolls a device |
| **Departures Board** | The web dashboard |

## Quick start

```sh
mkdir waystation && cd waystation
curl -O https://raw.githubusercontent.com/nookarin/waystation/main/deploy/compose.yaml
mkdir data && sudo chown 65532:65532 data     # the container runs as an unprivileged user
# edit compose.yaml: set WAYSTATION_PUBLIC_URL to an address your devices can reach, e.g. http://nas.lan:8081
docker compose up -d
docker compose logs waystation | grep setup_code
```

1. Open `http://<your-nas>:8080`. The first page asks for the one-time **setup code** from the log, then lets you
   create the admin account. Until that is done nothing else is available.
2. Click **Add a device**. You get a ticket and the command to run.
3. On the device (Linux today):

   ```sh
   way join wst1.…          # enroll
   sudo way up              # connect (creating the tunnel needs root)
   way status
   ```

Devices of the same user can now reach each other, and every device can reach the Station at `10.77.0.1`.
Devices of *different* users cannot reach each other.

### Ports

Host networking is the default (it is required for Wake-on-LAN later). Every port is configurable.

| Port | Proto | Purpose | Exposure |
|---|---|---|---|
| 8080 | TCP | Departures Board on the LAN (`WAYSTATION_BOARD_ADDR`, `off` = mesh only) | LAN only; non-private clients are refused |
| 8081 | TCP | Control endpoint: enrollment and signed Rider traffic only (`WAYSTATION_CONTROL_ADDR`) | May be public; serves no pages or login |
| 8443 | TCP | Departures Board over HTTPS with the local CA (`WAYSTATION_TLS_ADDR`, `off` = disabled) | LAN only; non-private clients are refused |
| 51820 | UDP | Station WireGuard (`WAYSTATION_WG_PORT`) | Forward this on your router for the fastest remote path |
| 51822 | UDP | Signal Box relay and STUN (`WAYSTATION_RELAY_ADDR`) | Forward this too, or rely on the WebSocket relay |
| 51821 | UDP | Rider WireGuard (`way join --listen-port`) | Devices |
| 8080 | TCP | Departures Board on the mesh address (`WAYSTATION_MESH_BOARD_PORT`) | Mesh only |

Known conflicts: Synology DSM uses 80/443/5000/5001. Change `WAYSTATION_BOARD_ADDR` if 8080 is taken.

## HTTPS and Lockers

**HTTPS.** With no domain configured, the Station creates its own certificate authority and serves the Board on
`https://<station>:8443` (`WAYSTATION_TLS_ADDR`, `off` disables it; `WAYSTATION_TLS_HOSTS` adds names to the certificate).
The certificate carries the Station's IP addresses, so `https://192.168.1.10:8443` verifies once you trust the CA:
**Settings → HTTPS certificate** has the download, the fingerprint to compare, and per-OS steps.

**Lockers.** Each user's files are plain files under `/data/lockers/<user-id>/`; SQLite keeps only metadata, and the
Station rescans disk every 10 minutes (and on demand with **Rescan**), so changes made outside Waystation are picked up.

- **Board:** browse, upload (resumable, in 32 MB chunks), download, rename, move, delete.
- **WebDAV:** `https://<station>:8443/dav/` with your Waystation username and password (for rclone and file apps).
- **rclone mount:** `way lockers mount ~/lockers --user alice` (needs [rclone](https://rclone.org/install/); on Windows
  also [WinFsp](https://winfsp.dev/)). It connects to the Station inside the mesh unless you pass `--url`.
- Downloads are always attachments with a sandboxing CSP, so stored files never run in the dashboard's origin.

**Whistle.** Set a device's MAC address in the Board (it is filled in when a device joins), then press **Wake**, or run
`way whistle <device>`. Only the device's owner and admins can wake it. It needs `network_mode: host`; the Board warns
when the Station looks like it is on a bridge network.

## What works today

| Area | State |
|---|---|
| Setup code, admin account, roles, registration modes (invite-only, open, closed) | Done |
| Argon2id passwords, sessions, CSRF protection, rate limiting, admin password reset | Done |
| Tickets, device enrollment, rename, revoke | Done |
| Signed control channel (Ed25519, replay-protected), live peer updates | Done |
| WireGuard mesh, same-LAN direct tunnels, per-user isolation | Done (Linux Riders) |
| Departures Board (React): devices, Lockers, users, settings; reachable on the LAN and inside the mesh | Done |
| Lockers: file browser, resumable uploads (tus), WebDAV, `way lockers mount` (rclone), disk reconciliation | Done (not yet tried on a Synology) |
| Whistle (Wake-on-LAN) from the Board and `way whistle` | Done (needs host networking) |
| HTTPS with a Station-generated local CA | Done |
| TOTP, passkeys, device key expiry, admin approval | Planned |
| Lockers sharing, trash, quotas | Planned |
| STUN / NAT traversal, Signal Box relay, mesh DNS | Planned |
| Automatic certificates for your own domain (ACME DNS-01) | Planned |
| Android app (`android/`): scan a ticket, VPN toggle, Board in a pinned-CA WebView | Written, builds; not yet tried on a phone |
| Windows / macOS Riders | Planned |

### Important limitations right now

- **The control endpoint is plain HTTP**, and the Board also answers on plain HTTP on the LAN (HTTPS is on port 8443,
  see [HTTPS and Lockers](#https-and-lockers)). Use plain HTTP only on a network you trust. Session cookies
  get the `Secure` flag when served over TLS or when `WAYSTATION_SECURE_COOKIES=true` (for example behind a reverse
  proxy that terminates TLS). Peer-list integrity does not depend on TLS: everything the Station sends a Rider is signed
  with a key the Rider pinned from its ticket. A ticket is a secret, so do not send it over an untrusted network.
- **Riders are Linux-only** for now (the tunnel needs a TUN device and root).
- **Direct connections only.** Devices behind different NATs cannot reach each other until NAT traversal lands.
- Cross-user isolation currently works by never telling a device about other users' keys; Rider-side enforcement
  comes with the Routes feature.

## Security model

- Private keys are generated on the device that uses them and never leave it. The Station stores only public keys.
- Only the control endpoint is meant to face the internet. It serves no login, registration or dashboard.
- The Board refuses clients outside private address space (override with `WAYSTATION_ALLOW_PUBLIC_CLIENTS`; don't).
- The container runs unprivileged on `distroless/static:nonroot`, needs no capabilities, and never touches the Docker socket.
- All input parsers are fuzzed (`make fuzz`).

Report vulnerabilities privately to the repository owner rather than in a public issue.

## Development

```sh
go test ./...            # unit + in-process end-to-end tests
make fuzz                # short fuzz run
make integration         # Phase 1 acceptance test; needs root, network namespaces and TUN
make web                 # build the dashboard (needs Node 20+); it is embedded into waystationd
make build               # web + bin/waystationd and bin/way (pure Go, no CGO)
make docker
```

The integration test enrolls three devices owned by two users in separate network namespaces, with real WireGuard
tunnels, and checks reachability, isolation and revocation.

### Layout

```
cmd/waystationd   Station        cmd/way   Rider CLI
internal/         accounts, board, control, devices, identity, lockers, mesh, netutil, rider, routes,
                  station, store, tickets, tlsmgr, whistle
mobile            Go networking core for Android (gomobile)
android/          Android app (Kotlin, Compose); see android/README.md
web/app           Departures Board source (React + TypeScript + Vite)
web/dist          its build output, embedded into the binary (not committed; `make web` creates it)
deploy/           Dockerfile, compose.yaml
test/integration  root-only mesh tests
```

## License

[AGPL-3.0](LICENSE)

## Publishing under a URL prefix (reverse proxy / Cloudflare Tunnel)

Waystation can be served at `https://nookarin.dev/waystation/` behind a proxy that terminates TLS.

```sh
docker compose -f compose.yaml -f compose.public.yaml up -d
```

| Setting | Purpose |
|---|---|
| `WAYSTATION_BASE_PATH=/waystation` | Serve under the prefix. Requests without it still work, so LAN use at `http://nas:8080/` is unchanged. Cookies are scoped to the prefix. |
| `WAYSTATION_PUBLIC_URL=https://nookarin.dev/waystation` | Embedded in tickets. Riders append `/control/v1/...`. |
| `WAYSTATION_SECURE_COOKIES=true` | Required when TLS ends at the proxy. Applies to requests that arrive through the prefix; plain LAN requests to `http://nas:18080/` get a normal (non-Secure, path `/`) cookie so you can still sign in there. |
| `WAYSTATION_ALLOW_PUBLIC_CLIENTS=true` | Lifts the LAN-only rule on the Board. **This puts the login page on the internet.** First-run setup stays LAN-only (see below). |
| `WAYSTATION_CLIENT_IP_HEADER=CF-Connecting-IP` | Real client address for rate limits. |
| `WAYSTATION_TRUSTED_PROXIES=172.18.0.2/32` | **Must be set** when the header is. Only these peers may set it (default: loopback only). Use the single address of your `cloudflared` container (a `/32`): `docker inspect <cloudflared-container> --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}'`. Without it, the header is ignored and every internet client shares one rate-limit bucket. |

**Check it works.** `waystationd` logs a loud `WARN` at startup if `WAYSTATION_CLIENT_IP_HEADER` is set but `WAYSTATION_TRUSTED_PROXIES` is empty.
If the header arrives from a peer that is not trusted, it logs `client IP header present from untrusted peer <ip>; check WAYSTATION_TRUSTED_PROXIES`
(at most once every 10 minutes); put that `<ip>` (as a `/32`) in `WAYSTATION_TRUSTED_PROXIES`. A container's address can change when it is
recreated, so re-check after recreating `cloudflared`.

**First-run setup is local only.** `POST /api/setup` is refused (403, "setup is only available from the local network") unless the request comes
from a private address and carries no proxy header (`CF-Connecting-IP`, `CF-Ray`, `X-Forwarded-For`, `Forwarded`, `X-Real-IP`). This holds even
with `WAYSTATION_ALLOW_PUBLIC_CLIENTS=true` and a wrong `WAYSTATION_TRUSTED_PROXIES`. Create the admin account at `http://<your-nas>:18080/` on your
LAN before (or without) publishing; visitors through the tunnel just see the sign-in page.

`deploy/cloudflared.example.yml` shows the two ingress rules to add to your existing tunnel: `/waystation/control/*` to port 18081 and the rest of `/waystation` to port 18080 (change them with `WAYSTATION_BOARD_PORT` and `WAYSTATION_CONTROL_PORT` in a `.env` file). Keep your other project's rules.

WireGuard (UDP 51820) cannot travel through a Cloudflare Tunnel, so remote devices reach the Station through the **Signal Box** over WebSocket
(see "Connecting through NAT and the Signal Box" below). `compose.public.yaml` already advertises only that transport. Throughput is lower than a
direct tunnel and is subject to Cloudflare's terms; devices on the same LAN still connect directly.

## Connecting through NAT and the Signal Box

Devices try the fastest path that works, automatically:

1. **Same LAN:** devices on one subnet connect directly.
2. **Direct across NAT:** each device learns its public address with STUN (answered by the Station itself on the Signal Box UDP port, no third-party
   service) and reports it. The Station sends every device the others' addresses at the same moment, and both sides probe each other, which opens
   the NAT mappings (hole punching). A probe that is answered from the peer's own address proves a two-way path and moves the tunnel to direct.
3. **Signal Box relay:** when no direct path works, WireGuard packets are forwarded by the Station. They are already end-to-end encrypted between the
   two devices, so the Signal Box cannot read them. A tunnel starts on the relay so it works immediately, then upgrades to direct if it can, and falls
   back to the relay if a direct path stops answering. The dashboard shows `direct` or `relayed` per device.

The relay has two transports, and a device uses UDP first, then WebSocket:

| Transport | Port | Use |
|---|---|---|
| UDP | 51822/UDP (`WAYSTATION_RELAY_ADDR`, `off` disables) | Fast. Forward it on your router, or run a standalone Signal Box on a VPS and point `WAYSTATION_RELAY_UDP_ADVERTISE` at it. Also answers STUN. |
| WebSocket | `/control/v1/relay` on the control endpoint (`WAYSTATION_RELAY_WS`) | Works wherever the control endpoint does, including behind a Cloudflare Tunnel. |

The relay only forwards between a user's own devices and the Station (the same rule as the network map), checks each device's signed identity,
rejects replays, drops a device the moment it is revoked, and limits every device to `WAYSTATION_RELAY_RATE_KB` KiB/s (default 4096).
`WAYSTATION_WG_ENDPOINT=off` tells devices not to try the Station's WireGuard port directly (for a Station behind a tunnel).

Behind a proxy or tunnel such as `cloudflared`, set `WAYSTATION_CLIENT_IP_HEADER` and `WAYSTATION_TRUSTED_PROXIES` as described above. The
WebSocket relay limits connection attempts per client address, and without them every device appears to come from the proxy and shares one
budget, so many devices reconnecting at once (after a Station restart) would be turned away with HTTP 429 and have to back off.
