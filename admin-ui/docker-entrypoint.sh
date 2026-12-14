#!/bin/sh
set -eu

template_dir="${ADMIN_UI_NGINX_TEMPLATE_DIR:-/etc/nginx}"
conf_dir="${ADMIN_UI_NGINX_CONF_DIR:-/etc/nginx/conf.d}"
html_dir="${ADMIN_UI_HTML_DIR:-/usr/share/nginx/html}"
scheme="${ADMIN_UI_SCHEME:-http}"
conf_file="${conf_dir}/default.conf"
tmp_file="${conf_dir}/.default.conf.$$"

cleanup() {
    rm -f "$tmp_file"
}
trap cleanup EXIT HUP INT TERM

mkdir -p "$conf_dir"
write_runtime_config() {
    authority="${VITE_OIDC_AUTHORITY:-}"
    if [ -z "$authority" ] && [ "$scheme" = "https" ]; then
        authority="https://${ADMIN_UI_PUBLIC_HOST:-${SWG_MGMT_IP:-}}:8443/realms/ai-swg"
    fi
    if [ -z "$authority" ]; then
        authority="${OIDC_AUTHORITY:-}"
    fi
    config_tmp="${html_dir}/.config.json.$$"
    {
        printf '{'
        if [ -n "$authority" ]; then
            printf '"oidcAuthority":%s' "$(printf '%s' "$authority" | sed 's/\\/\\\\/g; s/"/\\"/g; s/.*/"&"/')"
        fi
        printf '}\n'
    } >"$config_tmp"
    chmod 0644 "$config_tmp"
    mv -f "$config_tmp" "${html_dir}/config.json"
}

case "$scheme" in
    http)
        cp "${template_dir}/nginx.http.conf" "$tmp_file"
        rm -f "${html_dir}/config.json" 2>/dev/null || true
        ;;
    https)
        mgmt_ip="${SWG_MGMT_IP:-}"
        if ! printf '%s\n' "$mgmt_ip" | awk -F. '
            NF != 4 { exit 1 }
            {
                for (i = 1; i <= 4; i++) {
                    if ($i !~ /^[0-9]+$/ || $i < 0 || $i > 255) exit 1
                }
            }
        '; then
            echo "ERROR: SWG_MGMT_IP must be a valid IPv4 address when ADMIN_UI_SCHEME=https" >&2
            exit 1
        fi
        fqdn="$(printf '%s' "${SWG_ADMIN_FQDN:-}" | tr -d '\r' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
        if [ -n "$fqdn" ] && ! printf '%s' "$fqdn" | grep -Eq '^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$'; then
            echo "ERROR: SWG_ADMIN_FQDN is not a valid hostname" >&2
            exit 1
        fi
        export ADMIN_UI_PUBLIC_HOST="${fqdn:-$mgmt_ip}"
        export ADMIN_UI_HSTS_MAX_AGE="${ADMIN_UI_HSTS_MAX_AGE:-86400}"
        cert="${ADMIN_UI_CERT_PATH:-/certs/admin-ui.crt}"
        key="${ADMIN_UI_KEY_PATH:-/certs/admin-ui.key}"
        if [ ! -r "$cert" ] || [ ! -s "$cert" ]; then
            echo "ERROR: HTTPS Admin UI certificate is missing or unreadable: $cert" >&2
            exit 1
        fi
        if [ ! -r "$key" ] || [ ! -s "$key" ]; then
            echo "ERROR: HTTPS Admin UI private key is missing or unreadable: $key" >&2
            exit 1
        fi
        envsubst '${ADMIN_UI_HSTS_MAX_AGE}' \
            < "${template_dir}/nginx.https.security-headers.inc" \
            > "${conf_dir}/security-headers.inc"
        cp "${template_dir}/nginx.https.security-csp-default.inc" "${conf_dir}/security-csp-default.inc"
        envsubst '${ADMIN_UI_PUBLIC_HOST}' \
            < "${template_dir}/nginx.https.conf.template" > "$tmp_file"
        hatch="${ADMIN_UI_HTTP_HATCH:-0}"
        case "$hatch" in
            1|true|yes|on)
                hatch_tmp="${conf_dir}/.hatch.conf.$$"
                {
                    cat "${template_dir}/nginx.http.conf"
                    printf '\n'
                    awk '
                        BEGIN { skip=0; seen=0 }
                        /^server \{/ && seen == 0 { skip=1; seen=1; next }
                        skip == 1 && /^}$/ { skip=0; next }
                        skip == 0 { print }
                    ' "$tmp_file"
                } >"$hatch_tmp"
                mv -f "$hatch_tmp" "$tmp_file"
                ;;
        esac
        write_runtime_config
        ;;
    *)
        echo "ERROR: ADMIN_UI_SCHEME must be http or https (got $scheme)" >&2
        exit 2
        ;;
esac

chmod 0644 "$tmp_file"
mv -f "$tmp_file" "$conf_file"
trap - EXIT HUP INT TERM
nginx -t

# W2-K2: when the HTTPS leaf changes on disk, reload nginx (no Docker socket / no rotator exec).
# Reload only when both certificate and key have changed and belong together (public-key match);
# a half-written pair is not loaded.
# The watcher always runs with the server, whatever PID the server has (an init process in
# front of it must not switch certificate reloads off). It holds none of the caller's pipes and
# ends by itself within one poll once the process this script execs is gone, so a short-lived
# invocation (the tests exec `true`) leaves nothing behind.
if [ "$scheme" = "https" ]; then
    watch_cert="${ADMIN_UI_CERT_PATH:-/certs/admin-ui.crt}"
    watch_key="${ADMIN_UI_KEY_PATH:-/certs/admin-ui.key}"
    main_pid=$$
    (
        # Compare the files' contents, not their timestamps: a one-second timestamp cannot tell
        # two replacements within the same second apart, and that rotation would never load.
        pair_sig() { cat "$watch_cert" "$watch_key" 2>/dev/null | sha256sum | cut -d' ' -f1; }
        last_sig=$(pair_sig)
        while true; do
            sleep 2
            kill -0 "$main_pid" 2>/dev/null || exit 0
            now_sig=$(pair_sig)
            if [ "$now_sig" = "$last_sig" ]; then
                continue
            fi
            # Both files must be present, and nginx itself must accept the pair: `nginx -t` loads
            # the certificate and the key the configuration names and fails on a half-written
            # file or a key that does not belong to the certificate. (The image has no openssl
            # command; a check that needs one would never reload.)
            if [ ! -s "$watch_cert" ] || [ ! -s "$watch_key" ]; then
                continue
            fi
            nginx -t -q 2>/dev/null || continue
            # Remember exactly the pair that was checked; if it changed again meanwhile, the next
            # poll sees a different signature and reloads again.
            if nginx -s reload; then
                last_sig=$now_sig
            fi
        done
    ) </dev/null >/dev/null 2>&1 &
fi

exec "$@"
