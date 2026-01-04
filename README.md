# Port Scanner

A fast, multi-threaded TCP port scanner for network reconnaissance and security testing.

**More cybersecurity tools at [Entry To Cyber](https://entrytocyber.com)**

---

## Disclaimer

**Only scan networks and systems you own or have explicit permission to test.** Unauthorized port scanning may be illegal in your jurisdiction.

## Features

- Multi-threaded scanning (100+ concurrent connections)
- Scan specific ports, ranges, or top 100 common ports
- Service detection for common ports
- Hostname resolution
- Adjustable timeout and thread count
- Verbose and quiet modes

## Installation

```bash
git clone https://github.com/soufnow/port-scanner.git
cd port-scanner
```

No dependencies - Python 3.6+ only.

## Usage

### Basic Scan (Top 100 Ports)

```bash
python port_scanner.py example.com
```

### Specific Ports

```bash
# Single port
python port_scanner.py 192.168.1.1 -p 80

# Multiple ports
python port_scanner.py 192.168.1.1 -p 22,80,443

# Port range
python port_scanner.py 192.168.1.1 -p 1-1000
```

### Full Scan (All 65535 Ports)

```bash
python port_scanner.py 192.168.1.1 -p all -t 200
```

### Verbose Mode

```bash
python port_scanner.py 192.168.1.1 -v
```

## Example Output

```
=======================================================
             PORT SCANNER
=======================================================

  Target:    scanme.nmap.org (45.33.32.156)
  Ports:     100 ports
  Threads:   100
  Started:   2024-01-15 14:30:22

-------------------------------------------------------
  Scanning...

  OPEN PORTS:
-------------------------------------------------------
  22/tcp        open      SSH
  80/tcp        open      HTTP
  443/tcp       open      HTTPS

-------------------------------------------------------
  Scan completed in 2.34 seconds
  3 open port(s) found

-------------------------------------------------------
  More tools: https://entrytocyber.com
=======================================================
```

## Options

| Flag | Description |
|------|-------------|
| `-p, --ports` | Ports: `80`, `1-1000`, `22,80,443`, `top100`, `all` |
| `-t, --threads` | Thread count (default: 100) |
| `--timeout` | Connection timeout in seconds (default: 1.0) |
| `-v, --verbose` | Show ports as discovered |
| `-q, --quiet` | Output open ports only |

## Common Port Reference

| Port | Service |
|------|---------|
| 21 | FTP |
| 22 | SSH |
| 23 | Telnet |
| 25 | SMTP |
| 80 | HTTP |
| 443 | HTTPS |
| 3306 | MySQL |
| 3389 | RDP |

## Related Tools

- [Hash Generator](https://github.com/soufnow/hash-generator) - MD5/SHA hashing
- [Password Generator](https://github.com/soufnow/password-generator) - Secure passwords
- [Subnet Calculator](https://entrytocyber.com/subnet-mask-calculator.html) - Network subnetting
- [Entry To Cyber](https://entrytocyber.com) - Cybersecurity resources

## Author

**Soufiane Taoufik** - [entrytocyber.com](https://entrytocyber.com)

## License

MIT License
