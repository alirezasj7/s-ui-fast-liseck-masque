# Fast Liseck MASQUE

A standalone S-UI panel for MASQUE CONNECT-IP. The inbound form offers HTTP/2 over TCP and HTTP/3 over UDP. HTTP/2 is the default. A new HTTP/3 profile starts with 1510-byte UDP padding enabled, which can be turned off per inbound. Manage clients, traffic quotas, TLS, and routing in the panel. Download the JSON profiles from the Clients page.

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
2. Add a MASQUE inbound and select **HTTP/2 (TCP)** or **HTTP/3 (UDP)**. Choose the listen port and certificate. On a NAT host, enter the public address and mapped external port.
3. Assign a client to the inbound and download its JSON profile from **Clients**. Use a client that supports Fast Liseck MASQUE.

Based on [S-UI](https://github.com/alireza0/s-ui) and [s-ui-fast-liseck](https://github.com/alirezasj7/s-ui-fast-liseck). Distributed under the upstream [license](LICENSE).
