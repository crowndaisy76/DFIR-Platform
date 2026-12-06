#!/usr/bin/env bash
# Guest only. Run as root on a Debian/Ubuntu or Rocky/RHEL base.
# The optional argument is the local Splunk Linux amd64 .tgz.
set -euo pipefail
[[ $EUID == 0 ]] || { echo "Run inside the guest as root." >&2; exit 1; }
[[ $# -le 1 ]] || { echo "Usage: $0 [splunkforwarder-linux-amd64.tgz]" >&2; exit 2; }
receiver=${RECEIVER_HOST:-10.10.10.1}
protocol=${SYSLOG_PROTOCOL:-udp}
[[ $receiver =~ ^[a-zA-Z0-9.-]+$ && ($protocol == tcp || $protocol == udp) ]] || exit 2
package=${1:-}
if [[ -n $package ]]; then
    [[ -f $package && $(uname -m) == x86_64 ]] || { echo "An x86_64 guest and local tarball are required." >&2; exit 1; }
    # Match Splunk's published SHA512 before installing an archive as root.
    expected=${SPLUNK_SHA512:-ff1ea725728e1cebbea3307b6c3366c3f987a3966273baab7bd078d3b2dd6f4cc40b9334590a8eb7901f6e21939631a7ad712b596bd7dcb27ea63d8ea3c62d89}
    printf '%s  %s\n' "$expected" "$package" | sha512sum -c -
fi
if command -v apt-get >/dev/null; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update
    apt-get install -y auditd rsyslog
elif command -v dnf >/dev/null; then
    dnf install -y audit rsyslog
else
    echo "Unsupported guest package manager." >&2; exit 1
fi
# Add our rules without clearing the distribution's rules.
install -d /etc/audit/rules.d /etc/rsyslog.d
{
    echo '-a always,exit -F arch=b64 -S execve -k dfir_exec'
    if [[ $(uname -m) == x86_64 ]]; then echo '-a always,exit -F arch=b32 -S execve -k dfir_exec'; fi
    echo '-w /etc/passwd -p wa -k dfir_accounts'
    echo '-w /etc/group -p wa -k dfir_accounts'
} > /etc/audit/rules.d/70-dfir.rules
chmod 0640 /etc/audit/rules.d/70-dfir.rules
systemctl enable --now auditd
augenrules --load
auditctl -l | grep -F 'dfir_exec' >/dev/null
printf '*.* action(type="omfwd" target="%s" port="5140" protocol="%s")\n' "$receiver" "$protocol" > /etc/rsyslog.d/70-dfir.conf
rsyslogd -N1
systemctl enable rsyslog
systemctl restart rsyslog
systemctl is-active --quiet rsyslog
if [[ -z $package ]]; then exit 0; fi

prefix=/opt/splunkforwarder
[[ ! -L $prefix ]] || { echo "Unexpected symlink at $prefix." >&2; exit 1; }
if [[ ! -x $prefix/bin/splunk ]]; then
    [[ ! -e $prefix ]] || { echo "Incomplete forwarding installation at $prefix." >&2; exit 1; }
    tar -xzf "$package" -C /opt --no-same-owner
fi
localdir=$prefix/etc/apps/dfir_inputs/local
install -d -m 0755 "$localdir"
cat > "$localdir/outputs.conf" <<EOF
[tcpout]
defaultGroup = dfir
[tcpout:dfir]
server = $receiver:9997
EOF
cat > "$localdir/inputs.conf" <<'EOF'
[monitor:///var/log/audit/audit.log]
disabled = 0
sourcetype = linux:audit
EOF
if [[ ! -f /etc/systemd/system/SplunkForwarder.service && ! -f /etc/systemd/system/Splunkd.service ]]; then
    if ! id splunkfwd >/dev/null 2>&1; then
        useradd --system --user-group --home-dir "$prefix" --shell /usr/sbin/nologin splunkfwd
    fi
    chown -R --no-dereference splunkfwd: "$prefix"
    runuser -u splunkfwd -- "$prefix/bin/splunk" start --accept-license --answer-yes --no-prompt --gen-and-print-passwd >/dev/null
    runuser -u splunkfwd -- "$prefix/bin/splunk" stop
    "$prefix/bin/splunk" enable boot-start -systemd-managed 1 -user splunkfwd --accept-license --answer-yes --no-prompt
fi
unit=SplunkForwarder.service
if ! systemctl cat "$unit" >/dev/null 2>&1; then unit=Splunkd.service; fi
systemctl daemon-reload
systemctl enable "$unit"
systemctl restart "$unit"
systemctl is-active --quiet "$unit"
