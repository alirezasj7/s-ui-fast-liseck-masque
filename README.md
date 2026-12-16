# Fast Liseck MASQUE

A standalone S-UI panel for MASQUE CONNECT-IP over HTTP/2 and TCP. Multiple clients can share a port with individual credentials and traffic quotas. The Clients page exports a .masque file for Next1971 MASQUE VPN and a JSON profile for Throne Fast Liseck.

## Resource use

Linux releases precompress panel scripts and styles during the build and use WOFF2 for icons. Background tabs pause dashboard, statistics and session polling. Server traffic accounting and quota checks continue on their original schedules.

The H2 sender reuses buffers for individual packets and bursts. The queue still holds up to 1024 packets per session, sends immediately when no other packets are waiting and groups at most 12 packets per write. The tunnel MTU stays at 1280.

## Install on Linux

Run as root on a systemd host with curl installed.

```sh
bash <(curl -fsSL https://raw.githubusercontent.com/alirezasj7/s-ui-fast-liseck-masque/main/install.sh)
```

The installer starts `s-ui-masque.service` and prints the initial administrator credentials. It uses its own database in `/var/lib/s-ui-masque`. The default web address is `http://127.0.0.1:2095/masque/`. Reach it remotely through an SSH local forward.

```sh
ssh -N -L 2095:127.0.0.1:2095 root@YOUR_SERVER
```

For a public HTTPS panel, pass `SUI_MASQUE_LISTEN=0.0.0.0`, `SUI_MASQUE_CERT` and `SUI_MASQUE_KEY` to the installer on first install. Set `SUI_MASQUE_PORT` to use a different management port. Re-run the installer to update the binary and keep existing settings.

## Create a profile

1. Add a TLS certificate under **TLS**.
2. Add a MASQUE inbound and choose the TCP listen port and certificate. On a NAT host, enter the public address and mapped external TCP port.
3. Assign the inbound to each account. Download a .masque file per device and select **TCP only** in [MASQUE VPN](https://github.com/Next1971/masque-vpn). See [device setup](NEXT1971.md) for TLS requirements. The server and JSON profiles use MTU 1280. In MASQUE VPN, set MTU to 1280 on each device. Existing H2 files still work.

Based on [S-UI](https://github.com/alireza0/s-ui) and [s-ui-fast-liseck](https://github.com/alirezasj7/s-ui-fast-liseck). Distributed under the upstream [license](LICENSE).
