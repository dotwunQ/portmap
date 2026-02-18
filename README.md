# portmap

LAN service discovery scanner. Scans subnets for open ports on common self-hosted service ports and outputs a friendly table of discovered services. Uses concurrent TCP connects -- no nmap required, no root needed.

## Features

- Concurrent scanning via thread pool -- fast even on large subnets
- Smart port profiles: `homelab`, `web`, `database`, `minimal`, `all`
- Auto-resolves hostnames for discovered hosts
- Supports CIDR subnets, IP ranges, and individual hosts
- Custom port-to-service name mapping via YAML
- JSON output for scripting

## Install

```bash
pip install tabulate pyyaml   # optional
```

## Usage

```bash
# Scan a subnet with default homelab profile
portmap 192.168.1.0/24

# Scan an IP range
portmap 192.168.1.1-20

# Scan specific hosts
portmap 192.168.1.1 192.168.1.50 192.168.1.100

# Use a specific profile
portmap 192.168.1.0/24 --profile web

# Specify custom ports
portmap 192.168.1.0/24 --ports 80,443,8080-8090

# JSON output
portmap 192.168.1.0/24 --json
```

## Output

```
2024-01-15 14:23:01 -- Scanning 254 host(s), 14 port(s) per host

  192.168.1.1  (router.local)
  Port   Service
  ----   -------
    80   HTTP
   443   HTTPS

  192.168.1.10
  Port    Service
  -----   -------
    22   SSH
  8096   Jellyfin
 32400   Plex

3 host(s) with open ports -- 4.2s
```

## Port Profiles

| Profile | Ports | Use case |
|---------|-------|----------|
| `homelab` | 14 ports | Self-hosted services |
| `web` | 8 ports | Web servers only |
| `database` | 6 ports | Database ports |
| `minimal` | 4 ports | SSH + HTTP/HTTPS |
| `all` | 50+ ports | All known services |

## Options

| Flag | Default | Description |
|------|---------|-------------|
| `--ports`, `-p` | (profile) | Port spec: `80,443,8080-8090` |
| `--profile` | `homelab` | Port profile |
| `--services-file` | -- | YAML port to service overrides |
| `--timeout`, `-t` | 0.5s | TCP connect timeout |
| `--workers`, `-w` | 100 | Concurrent threads |
| `--json` | off | JSON output |

## Note

portmap uses TCP connect scans -- it cannot detect services on UDP ports (e.g. WireGuard, DNS). For UDP scanning, use nmap.

## License

MIT
