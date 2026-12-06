#!/bin/sh
set -eu
app=/opt/splunk/etc/apps/dfir_base
if ! printf '%s\n' "$SPLUNK_HEC_TOKEN" | grep -Eq '^[[:xdigit:]]{8}(-[[:xdigit:]]{4}){3}-[[:xdigit:]]{12}$'; then
    echo 'SPLUNK_HEC_TOKEN must be a UUID' >&2
    exit 2
fi
sudo -u splunk mkdir -p "$app/default" "$app/local" "$app/metadata"
for conf in /tmp/dfir_base/default/*.conf; do
    [ "${conf##*/}" = inputs.conf ] && continue
    sudo -u splunk install -m 644 "$conf" "$app/default/"
done
sudo -u splunk install -m 644 /tmp/dfir_base/metadata/default.meta "$app/metadata/"
# Keep the private token on ext4. Preserve UI edits in local/inputs.conf.
printf '%s\n' "$SPLUNK_HEC_TOKEN" | sudo -u splunk sh -ec '
    umask 077
    IFS= read -r token
    out=$(mktemp "$1/default/.inputs.XXXXXX")
    while IFS= read -r line || [ -n "$line" ]; do
        printf "%s\n" "$line"
        if [ "$line" = "[http://dfir_hec]" ]; then printf "token = %s\n" "$token"; fi
    done < /tmp/dfir_base/default/inputs.conf > "$out"
    mv -f "$out" "$1/default/inputs.conf"
' sh "$app"
# The app owns this token. Avoid provisioning the same UUID a second time.
export SPLUNK_HEC_TOKEN=''
exec /sbin/entrypoint.sh start-service
