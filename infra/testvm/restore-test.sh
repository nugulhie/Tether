#!/usr/bin/env bash
# New-server restore test (docs/operations.md, "새 서버로"; docs/release.md): install <version> on the clean VM and
# use it, back it up with the key archive on separate media, then wipe the VM (the server is lost) and rebuild it
# from the bundle and the backup: tether-restore --config-only -> tether-install -> tether-restore --data-only.
# Run on the VM host, from the repository root:
#   bash infra/testvm/restore-test.sh <dir with the signed bundle> <version> <release key sha256>
# Checks after the rebuild: the audit event taken last before the backup has the same hash, the CAs and the policy
# signing public key are the old ones, a person's certificate issued by the old server still signs in, the policy
# signing private key is not needed, tether-doctor and e2e pass.
# Exit status: 0 only if every step passes.
set -euo pipefail
src=${1:?directory with the signed bundle}; v=${2:?version}; fp=${3:?release key fingerprint}
cd "$(dirname "$0")/../.."
vm() { bash infra/testvm/testvm.sh "$@"; }
DIR=${TESTVM_DIR:-$HOME/tether-testvm}
DR=$DIR/dr                     # what survives the lost server: the backup, the key archive, a person's folder
copy() { scp -q -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -i "$DIR/id_ed25519" \
           -P "${TESTVM_SSH_PORT:-2222}" "$@" ubuntu@127.0.0.1:; }
t0=$(date +%s)
step() { printf '\n### %s (%ds)\n' "$*" $(( $(date +%s) - t0 )); }
fingerprints() {  # the keys that must survive: both CAs and the policy signing public key
  vm ssh 'sudo sha256sum /etc/tether/pki/ca/service-ca.crt /etc/tether/pki/ca/user-ca.crt /etc/tether/policy/bundle.pub' | awk '{print $1}'
}
cert_signin() {  # the person's folder from the old server signs in over the people listener
  vm ssh 'cd dr-person && curl -fsS --cacert service-ca.crt --cert cert.pem --key key.pem -X POST https://10.0.2.15/v1/auth/token' \
    | python3 -c 'import json,sys; print("certificate sign-in ok:", json.load(sys.stdin)["user_id"])'
}

step "install $v and use it (install-test.sh)"
bash infra/testvm/install-test.sh "$src" "$v" "$fp"

step "a person's certificate, issued by this server"
vm ssh 'sudo tether-admin user dr-person >/dev/null && sudo rm -rf dr-person && sudo cp -r /etc/tether/pki/ca/users/dr-person . \
  && sudo chown -R ubuntu: dr-person && ls dr-person'
cert_signin

step "back up, key archive on the removable media"
vm ssh 'sudo tether-backup --label dr --keys-out /mnt/usb' | sed 's/^ *//'
name=$(vm ssh "sudo bash -c 'basename \$(ls -1d /var/lib/tether/backups/*-dr | tail -1)'")
read -r ev_id ev_hash < <(vm ssh "sudo python3 -c 'import json; a=json.load(open(\"/var/lib/tether/backups/$name/backup.json\"))[\"audit\"]; print(a[\"head_id\"], a[\"head_hash\"])'")
before=$(fingerprints)
echo "backup $name; audit head event $ev_id"

step "keep the backup, the key archive and the person's folder off the server"
rm -rf "$DR"; mkdir -p "$DR"; chmod 700 "$DR"
vm ssh "sudo tar -C /var/lib/tether/backups -cf - $name" > "$DR/backup.tar"
vm ssh "sudo cat /mnt/usb/$name-keys.tar.gz" > "$DR/$name-keys.tar.gz"
vm ssh 'tar -cf - dr-person' > "$DR/person.tar"
(cd "$DR" && du -h -- *)

step "the server is lost: wipe the VM"
vm reset

step "new server: Docker Engine, the bundle checked before unpacking"
vm ssh 'sudo bash -s' < infra/testvm/prereq-docker.sh >/dev/null
copy "$src/tether-$v.tar" "$src/tether-$v.tar.sha256" "$src/tether-$v.tar.sha256.sig" "$src/tether-$v/release-key.pub"
vm ssh "set -e; [ \"\$(openssl pkey -pubin -in release-key.pub -outform DER | sha256sum | cut -d' ' -f1)\" = $fp ]
  openssl pkeyutl -verify -pubin -inkey release-key.pub -rawin -in tether-$v.tar.sha256 -sigfile tether-$v.tar.sha256.sig
  sha256sum -c tether-$v.tar.sha256 && tar -xf tether-$v.tar"
copy "$DR/backup.tar" "$DR/$name-keys.tar.gz" "$DR/person.tar"
vm ssh "sudo install -d -m 700 /root/dr && sudo tar -C /root/dr -xf backup.tar && tar -xf person.tar && rm backup.tar person.tar"

step "tether-restore --config-only"
vm ssh "sudo ./tether-$v/install/tether-restore --config-only --keys $name-keys.tar.gz /root/dr/$name" | sed 's/^ *//'
# No removable media on the new server: the policy signing public key comes from the backup, the private key stays
# where it was exported to and is not needed to rebuild.
vm ssh '[ ! -e /mnt/usb ]' || { echo "/mnt/usb exists on the new server"; exit 1; }

step "tether-install with the restored /etc/tether"
rc=0; vm ssh "sudo ./tether-$v/install/tether-install /etc/tether/tether.conf" > "$DIR/dr-install.log" 2>&1 || rc=$?
vm ssh 'sudo /opt/tether/current/tether-install confirm-firewall' || true
[ "$rc" = 0 ] || { tail -30 "$DIR/dr-install.log"; echo "tether-install failed ($rc)"; exit 1; }
grep -E 'already set up|kept|existing' "$DIR/dr-install.log" | sed 's/^ *//' || true

step "tether-restore --data-only"
vm ssh "sudo tether-restore --data-only --keys $name-keys.tar.gz /root/dr/$name" > "$DIR/dr-restore.log" 2>&1 \
  || { tail -40 "$DIR/dr-restore.log"; echo "tether-restore --data-only failed"; exit 1; }
grep -E '^\s+\[ok\] (migrations|audit|the backup|credential)|^restored ' "$DIR/dr-restore.log" | sed 's/^ *//'

step "the rebuilt server is the old one"
got=$(vm ssh "sudo docker exec tether-policy-api-1 python -m app.audit_chain $ev_id")
[ "$got" = "$ev_hash" ] || { echo "audit event $ev_id is $got on the new server, was $ev_hash"; exit 1; }
echo "audit event $ev_id has the same hash as before"
[ "$(fingerprints)" = "$before" ] || { echo "service CA, user CA or policy signing key changed"; exit 1; }
echo "service CA, user CA and policy signing public key are the old ones"
cert_signin

step "tether-doctor and e2e"
vm ssh 'sudo tether-doctor' > "$DIR/doctor.log" 2>&1 || { cat "$DIR/doctor.log"; echo "tether-doctor failed"; exit 1; }
tail -1 "$DIR/doctor.log"
tar -czf - --exclude __pycache__ infra/staging/50-e2e.py services/sandbox-orchestrator/orchestrator > "$DIR/e2e.tgz"
copy "$DIR/e2e.tgz"
vm ssh 'rm -rf e2e && mkdir e2e && tar -xzf e2e.tgz -C e2e 2>/dev/null && cd e2e && sudo env HOME=/var/lib/tether \
  XDG_CONFIG_HOME=/var/lib/tether/.config XDG_STATE_HOME=/var/lib/tether/.local/state \
  TETHER_E2E_ENV=/etc/tether/compose.env E2E_NO_LOCAL_MODEL=1 python3 infra/staging/50-e2e.py' > "$DIR/e2e.log" 2>&1 \
  || { tail -30 "$DIR/e2e.log"; echo "e2e failed"; exit 1; }
tail -1 "$DIR/e2e.log"
rm -rf "$DR"
step "passed"
