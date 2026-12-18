#!/usr/bin/env bash
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "Ejecuta este instalador con sudo: sudo ./install.sh" >&2
  exit 1
fi

if [[ "$(. /etc/os-release && echo "${ID}")" != "ubuntu" ]]; then
  echo "Este instalador está preparado para Ubuntu." >&2
  exit 1
fi

for package in bpftrace python3-gi gir1.2-gtk-3.0 gir1.2-ayatanaappindicator3-0.1; do
  if ! dpkg-query -W -f='${Status}' "$package" 2>/dev/null | grep -q 'install ok installed'; then
    echo "Falta el paquete requerido: $package" >&2
    echo "Instálalo con: apt install bpftrace python3-gi gir1.2-gtk-3.0 gir1.2-ayatanaappindicator3-0.1" >&2
    exit 1
  fi
done

installer_user="${SUDO_USER:-}"
if [[ -z "$installer_user" || "$installer_user" == "root" ]]; then
  echo "Ejecuta sudo desde la sesión de escritorio del usuario que usará el indicador." >&2
  exit 1
fi

script_dir="$(cd -- "$(dirname -- "$0")" && pwd)"
user_home="$(getent passwd "$installer_user" | cut -d: -f6)"
user_group="$(id -gn "$installer_user")"
if [[ -z "$user_home" || ! -d "$user_home" ]]; then
  echo "No se pudo encontrar el directorio personal de $installer_user." >&2
  exit 1
fi

groupadd --system --force netmeter
usermod -a -G netmeter "$installer_user"
install -d -m 0755 /usr/local/lib/netmeter
install -m 0755 "$script_dir/collector.py" /usr/local/lib/netmeter/collector.py
install -m 0644 "$script_dir/monitor.bt" /usr/local/lib/netmeter/monitor.bt
install -m 0755 "$script_dir/app.py" /usr/local/lib/netmeter/app.py
icon_theme_dir=/usr/share/icons/hicolor
install -d -m 0755 \
  "$icon_theme_dir/scalable/apps" \
  "$icon_theme_dir/symbolic/apps"
install -m 0644 "$script_dir/io.netmeter.Netmeter.svg" "$icon_theme_dir/scalable/apps/io.netmeter.Netmeter.svg"
install -m 0644 "$script_dir/io.netmeter.Netmeter-symbolic.svg" "$icon_theme_dir/symbolic/apps/io.netmeter.Netmeter-symbolic.svg"
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
  gtk-update-icon-cache -f "$icon_theme_dir"
fi
install -m 0644 "$script_dir/netmeter.service" /etc/systemd/system/netmeter.service
install -d -o "$installer_user" -g "$user_group" -m 0755 "$user_home/.config/autostart"
install -o "$installer_user" -g "$user_group" -m 0644 "$script_dir/netmeter.desktop" "$user_home/.config/autostart/netmeter.desktop"
install -d -o "$installer_user" -g "$user_group" -m 0755 "$user_home/.local/share/applications"
install -o "$installer_user" -g "$user_group" -m 0644 "$script_dir/netmeter-panel.desktop" "$user_home/.local/share/applications/netmeter-panel.desktop"

systemctl daemon-reload
systemctl enable netmeter.service
systemctl restart netmeter.service

echo "Netmeter instalado. Cierra sesión y vuelve a entrar para aplicar el grupo netmeter."
