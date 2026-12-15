#!/usr/bin/env bash
set -euo pipefail
umask 077

repo=alirezasj7/s-ui-fast-liseck-masque
install_dir=/usr/local/s-ui-masque
state_dir=/var/lib/s-ui-masque
unit=s-ui-masque.service

[[ $EUID == 0 ]] || { echo "Run this installer as root." >&2; exit 1; }
case $(uname -m) in
  x86_64) arch=amd64 ;;
  aarch64) arch=arm64 ;;
  *) echo "Unsupported architecture." >&2; exit 1 ;;
esac
if (( $# != 0 )) && { (( $# != 2 )) || [[ $1 != --archive ]]; }; then
  echo "Usage: install.sh [--archive /path/to/archive]" >&2
  exit 1
fi
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
asset=s-ui-masque-linux-${arch}.tar.gz
if (( $# == 2 )); then
  cp -- "$2" "$work/$asset"
else
  release=https://github.com/$repo/releases/latest/download
  curl -fLSs --retry 3 --output "$work/$asset" "$release/$asset"
  curl -fLSs --retry 3 --output "$work/SHA256SUMS" "$release/SHA256SUMS"
  (cd "$work"; awk -v asset="$asset" '$2 == asset {print}' SHA256SUMS | sha256sum -c --strict -)
fi

tar -xzf "$work/$asset" -C "$work" --no-same-owner sui "$unit"
"$work/sui" -v
if ! id sui-masque >/dev/null 2>&1; then
  useradd --system --user-group --home-dir "$state_dir" --shell /usr/sbin/nologin sui-masque
fi
install -d -m 0755 "$install_dir"
install -d -o sui-masque -g sui-masque -m 0700 "$state_dir"
install -m 0755 "$work/sui" "$install_dir/sui.new"
mv -fT "$install_dir/sui.new" "$install_dir/sui"
install -m 0644 "$work/$unit" "/etc/systemd/system/$unit"
panel() {
  runuser -u sui-masque -- env SUI_DB_FOLDER="$state_dir" "$install_dir/sui" "$@"
}

if [[ ! -e "$state_dir/s-ui.db" ]]; then
  port=${SUI_MASQUE_PORT:-2095}
  listen=${SUI_MASQUE_LISTEN:-127.0.0.1}
  cert=${SUI_MASQUE_CERT:-}
  key=${SUI_MASQUE_KEY:-}
  if [[ $listen != 127.0.0.1 && $listen != ::1 && ( -z $cert || -z $key ) ]]; then
    echo "An HTTPS certificate and key are required for a non-loopback web listener." >&2
    exit 1
  fi
  if [[ -n $cert || -n $key ]]; then
    [[ -n $cert && -n $key ]] || { echo "Supply both TLS files." >&2; exit 1; }
    install -m 0644 -o sui-masque -g sui-masque "$cert" "$state_dir/web-cert.pem"
    install -m 0600 -o sui-masque -g sui-masque "$key" "$state_dir/web-key.pem"
    panel setting -port "$port" -listen "$listen" -path /masque/ -certFile "$state_dir/web-cert.pem" -keyFile "$state_dir/web-key.pem" >/dev/null
  else
    panel setting -port "$port" -listen "$listen" -path /masque/ >/dev/null
  fi
  password=${SUI_MASQUE_PASSWORD:-$(od -An -N24 -tx1 /dev/urandom | tr -d ' \n')}
  panel admin -username admin -password "$password"
fi

systemctl daemon-reload
systemctl restart "$unit"
for _ in {1..20}; do
  if systemctl is-active --quiet "$unit" && panel healthcheck >/dev/null 2>&1; then
    systemctl enable "$unit"
    panel setting -show
    if [[ -v password && -z ${SUI_MASQUE_PASSWORD:-} ]]; then
      printf 'Admin username: admin\nAdmin password: %s\n' "$password"
    fi
    exit 0
  fi
  sleep 1
done
journalctl -u "$unit" -n 20 --no-pager >&2
exit 1
