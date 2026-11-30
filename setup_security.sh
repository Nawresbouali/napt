#!/bin/bash
# NAPT_SETUP_SECURITY — isolation de msfconsole (reserve de securite #2)
# Cree un utilisateur systeme restreint 'napt_msf' sous lequel msfconsole s'execute,
# au lieu de tourner avec les droits du serveur principal.
# Idempotent : peut etre relance sans risque.
set -e

MSF_USER="napt_msf"
MSF_HOME="/home/$MSF_USER"
RUN_USER="${SUDO_USER:-$USER}"

echo "=== Installation securite N.A.P.T (isolation msfconsole) ==="

echo "[1/4] Compte systeme restreint '$MSF_USER'..."
if id "$MSF_USER" &>/dev/null; then
  echo "       deja present"
else
  sudo useradd --system --home-dir "$MSF_HOME" --shell /usr/sbin/nologin "$MSF_USER"
  echo "       cree"
fi

echo "[2/4] Dossier de travail $MSF_HOME..."
sudo mkdir -p "$MSF_HOME"
sudo chown "$MSF_USER:$MSF_USER" "$MSF_HOME"
sudo chmod 700 "$MSF_HOME"
echo "       ok"

echo "[3/4] Autorisation sudo (lancer msfconsole sans mot de passe)..."
MSF_PATH="$(command -v msfconsole || true)"
if [ -z "$MSF_PATH" ]; then
  echo "       ATTENTION : msfconsole introuvable. Installe Metasploit puis relance ce script."
else
  echo "$RUN_USER ALL=($MSF_USER) NOPASSWD: $MSF_PATH" | sudo tee /etc/sudoers.d/napt_msf >/dev/null
  sudo chmod 440 /etc/sudoers.d/napt_msf
  echo "       ok -> $MSF_PATH"
fi

echo "[4/4] Initialisation de msfconsole pour '$MSF_USER' (une seule fois)..."
if [ -n "$MSF_PATH" ]; then
  echo "no" | sudo -H -u "$MSF_USER" msfconsole -q -x "version; exit -y" >/dev/null 2>&1 || true
  echo "       ok"
else
  echo "       ignore (msfconsole absent)"
fi

echo ""
echo "Termine. msfconsole s'executera desormais isole sous le compte '$MSF_USER'."
