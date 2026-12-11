#!/bin/sh
set -eu
host=${HOST:-}
[ -n "$host" ] || { echo 'Set HOST to the SSH destination of the edge host, for example HOST=edge.example.com.' >&2; exit 1; }
app=${APP:-/data/srv/apps/kproxy.service}
target=${TARGET:-x86_64-unknown-freebsd}
binary=${BINARY:-target/$target/release/kproxy}
case "$app" in /*) ;; *) echo 'APP must be an absolute path.' >&2; exit 1 ;; esac
case "$app" in /|'') echo 'APP must name a service directory.' >&2; exit 1 ;; esac
[ -f "$binary" ] || { echo "Missing binary: $binary; run make build-freebsd first." >&2; exit 1; }
# ELF64, little-endian, FreeBSD ABI, and the selected machine architecture.
header=$(od -An -tx1 -N20 "$binary" | tr -d ' \n')
case "$target:$header" in
    x86_64-unknown-freebsd:7f454c4602010109*3e00) machine=amd64 ;;
    aarch64-unknown-freebsd:7f454c4602010109*b700) machine=arm64 ;;
    *) echo "Refusing to deploy a binary that is not $target." >&2; exit 1 ;;
esac
quote() { printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\\\\''/g")"; }
stage=$(ssh "$host" 'umask 077; mktemp -d /tmp/kproxy-deploy.XXXXXX')
case "$stage" in /tmp/kproxy-deploy.*) ;; *) echo 'Invalid remote staging directory.' >&2; exit 1 ;; esac
cleanup() { ssh "$host" "rm -rf -- $(quote "$stage")" || true; }
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
scp -q "$binary" "$host:$stage/kproxy.bin"
scp -q deploy/kproxy.service/ansible.yaml rc.d/kproxy "$host:$stage/"
ssh "$host" "sudo sh -s -- $(quote "$stage") $(quote "$app") $(quote "$machine")" <<'REMOTE'
set -eu
stage=$1
app=$2
machine=$3
[ "$(uname -s)" = FreeBSD ] && [ "$(uname -m)" = "$machine" ] || { echo 'Remote OS/architecture does not match the binary.' >&2; exit 1; }
[ -f "$app/env" ] || { echo "Missing existing edge credentials: $app/env" >&2; exit 1; }
command -v ansible-playbook >/dev/null
install -d -m 0755 -o root -g wheel "$app/bin" "$app/rc.d" "$app/data"
backup=$(mktemp -d "$app/data/backup-$(date -u +%Y%m%dT%H%M%SZ).XXXXXX")
for path in bin/kproxy ansible.yaml rc.d/kproxy; do
    if [ -f "$app/$path" ]; then
        mkdir -p "$backup/$(dirname "$path")"
        cp -p "$app/$path" "$backup/$path"
    fi
done
echo "backup: $backup"
next=$(mktemp "$app/bin/.kproxy.XXXXXX")
trap 'rm -f "$next"' EXIT
trap 'exit 1' HUP INT TERM
install -m 0500 -o root -g wheel "$stage/kproxy.bin" "$next"
mv -f "$next" "$app/bin/kproxy"
install -m 0644 -o root -g wheel "$stage/ansible.yaml" "$app/ansible.yaml"
install -m 0555 -o root -g wheel "$stage/kproxy" "$app/rc.d/kproxy"
cd "$app"
printf "kproxy_dir: '%s'\n" "$(printf '%s' "$app" | sed "s/'/''/g")" > "$stage/deploy-vars.yaml"
ansible-playbook ansible.yaml --extra-vars "@$stage/deploy-vars.yaml"
service kproxy status
fetch -qo - http://127.0.0.1:9090/readyz
echo
REMOTE
