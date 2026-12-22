#!/bin/bash
# disposable WordPress + Coraza test environment (rootless podman, bound to 127.0.0.1 only)
#   18080 -> Caddy + Coraza (CRS + candidate rules) -> WordPress
#   18090 -> WordPress directly, no WAF
# usage: testenv.sh up | down | reset | snapshot | restore | fresh | plugin <slug> <version>
#                   | warm | wp <wp-cli args> | php < file.php | sql "<query>" | rules <file> | reload | validate
#   reset    rebuild everything from the images (slow); ends with a snapshot of the clean site
#   restore  put the site (files + database) back to that snapshot in seconds; plugins and logins are gone
#   fresh    restore, or reset when there is no usable snapshot or it is older than 7 days
set -euo pipefail
VP=$HOME/vp
POD=vp
HOSTNAME_WP=wp.test
# other local ports for a second environment on the same machine (another user): VP_WAF_PORT / VP_DIRECT_PORT in ports.env
VP_WAF_PORT=18080; VP_DIRECT_PORT=18090
[ ! -f "$VP/testenv/ports.env" ] || . "$VP/testenv/ports.env"
# local-only credentials of the disposable env: random, generated on first use, kept on the server (never in git)
SECRETS=$VP/testenv/.secrets
if [ ! -s "$SECRETS" ]; then
    umask 077; printf 'DB_PASS=%s\nADMIN_PASS=%s\n' "$(head -c 18 /dev/urandom | base64 | tr -dc A-Za-z0-9)" "$(head -c 18 /dev/urandom | base64 | tr -dc A-Za-z0-9)" > "$SECRETS"
fi
. "$SECRETS"

SNAP=$VP/testenv/snap
SNAP_VERSION=2   # raise when the contents of the clean site change: old snapshots are then rebuilt

# one long-running wp-cli container (starting a container per call was most of the wp-cli time)
cli_up() {
    [ "$(podman inspect -f '{{.State.Running}}' vp-cli 2>/dev/null)" = true ] && return 0
    podman rm -f -t 0 vp-cli >/dev/null 2>&1 || true
    podman run -d --name vp-cli --pod $POD --user 33:33 -v vp_wp:/var/www/html --entrypoint sleep \
        -e WORDPRESS_DB_HOST=127.0.0.1 -e WORDPRESS_DB_USER=wp -e WORDPRESS_DB_PASSWORD=$DB_PASS -e WORDPRESS_DB_NAME=wp \
        -v vp_cache:/tmp/wp-cli:U -e WP_CLI_CACHE_DIR=/tmp/wp-cli docker.io/library/wordpress:cli-php8.1 infinity >/dev/null
}
# downloads from wordpress.org fail now and then (502 when many are requested): retry those, nothing else
wp() {
    cli_up
    [[ "${1:-} ${2:-}" =~ ^(plugin|theme|core)\ (install|update)$ ]] || { podman exec vp-cli wp --skip-themes "$@"; return; }
    local out rc try
    for try in 1 2 3 4; do
        rc=0; out=$(podman exec vp-cli wp --skip-themes "$@" 2>&1) || rc=$?
        grep -qE 'HTTP code (429|5[0-9][0-9])|Download failed|Bad Gateway|cURL error' <<<"$out" || break
        [ $try = 4 ] || sleep $((try * 4))
    done
    printf '%s\n' "$out"; return $rc
}

snapshot() {
    mkdir -p "$SNAP"; rm -f "$SNAP/ok"
    podman exec vp-wp tar -C /var/www/html -cf - . > "$SNAP/files.tar"
    podman exec vp-db mariadb-dump -uroot -p$DB_PASS --databases wp --add-drop-database > "$SNAP/db.sql"
    echo $SNAP_VERSION > "$SNAP/ok"
}

restore() {
    [ "$(cat "$SNAP/ok" 2>/dev/null)" = "$SNAP_VERSION" ] || { echo "no snapshot"; return 1; }
    for c in vp-db vp-wp vp-caddy; do
        [ "$(podman inspect -f '{{.State.Running}}' $c 2>/dev/null)" = true ] || { echo "$c is not running"; return 1; }
    done
    podman exec -i vp-wp sh -c 'find /var/www/html -mindepth 1 -delete; tar -C /var/www/html -xpf -' < "$SNAP/files.tar" || return 1
    podman exec -i vp-db mariadb -uroot -p$DB_PASS < "$SNAP/db.sql" || return 1
    podman exec vp-db sh -c ': > /var/lib/mysql/general.log' || true
    rm -rf $VP/testenv/auth   # cached login sessions belong to the old database
    podman exec vp-wp apache2ctl -k graceful >/dev/null 2>&1 || true   # drops opcache
    wait_http $VP_DIRECT_PORT || return 1
    echo restored
}

# WooCommerce is part of the clean site, set up as a small open shop: many plugins need it
woocommerce() {
    wp plugin install woocommerce --activate >/dev/null || { echo "WooCommerce not installed"; return 0; }
    podman exec -i vp-cli wp --skip-themes eval-file - <<'PHP' || echo "WooCommerce setup incomplete"
<?php
WC_Install::create_pages();
foreach (['woocommerce_coming_soon' => 'no', 'woocommerce_store_pages_only' => 'no', 'woocommerce_default_country' => 'US:CA',
          'woocommerce_currency' => 'USD', 'woocommerce_enable_guest_checkout' => 'yes',
          'woocommerce_onboarding_profile' => ['skipped' => true], 'woocommerce_task_list_hidden' => 'yes'] as $k => $v) update_option($k, $v);
update_option('woocommerce_cod_settings', ['enabled' => 'yes', 'title' => 'Cash on delivery'] + (array) get_option('woocommerce_cod_settings', []));
delete_transient('_wc_activation_redirect');
$p = new WC_Product_Simple();
$p->set_name('VP Product'); $p->set_slug('vp-product'); $p->set_sku('VP-SIMPLE'); $p->set_regular_price('10');
$p->set_virtual(true); $p->set_status('publish'); $p->save();
flush_rewrite_rules();
echo 'WooCommerce ', WC_VERSION, ', product id ', $p->get_id(), "\n";
PHP
}

# install + activate a plugin version, with the free plugins its header requires
plugin() {
    local slug=$1 ver=$2 dep deps
    wp plugin install "$slug" --version="$ver" --force
    deps=$(podman exec vp-wp sh -c "grep -rhim1 --include='*.php' '^[[:space:]*]*Requires Plugins:' /var/www/html/wp-content/plugins/$slug --exclude-dir=vendor | head -1" \
           | sed 's/.*: *//' | tr -d '\r ' | tr ',' ' ') || true
    for dep in $deps; do
        [[ "$dep" =~ ^[a-z0-9-]+$ ]] || continue
        wp plugin is-active "$dep" || wp plugin install "$dep" --activate || echo "required plugin $dep not installed"
    done
    wp plugin activate "$slug"
    warm
}

# many plugins redirect the first admin request after activation to a welcome page (admin-ajax included):
# take those redirects here, so they do not swallow the request being tested
warm() {
    local cookie
    cookie=$($VP/bin/auth administrator | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["cookie"])') || return 0
    for _ in 1 2 3; do
        [ "$(curl -s -o /dev/null -w '%{http_code}' --max-time 30 -H "Host: $HOSTNAME_WP" -H "Cookie: $cookie" http://127.0.0.1:$VP_DIRECT_PORT/wp-admin/)" = 200 ] && break
    done
    return 0
}

caddy_up() {
    podman run -d --name vp-caddy --pod $POD \
        -v $VP/testenv/Caddyfile:/etc/caddy/Caddyfile:ro,Z \
        -v $VP/testenv/coraza-base.conf:/vp/coraza-base.conf:ro,Z \
        -v $VP/testenv/rules:/vp/rules:ro,Z \
        -v $VP/coreruleset:/crs:ro,Z \
        -v $VP/testenv/log:/vp/log:Z \
        docker.io/openpanel/caddy-coraza:latest caddy run --config /etc/caddy/Caddyfile --adapter caddyfile >/dev/null
}

wait_http() { for _ in $(seq 1 60); do curl -s -o /dev/null -H "Host: $HOSTNAME_WP" "http://127.0.0.1:$1/" && return 0; sleep 1; done; return 1; }

case "${1:-}" in
up)
    mkdir -p $VP/testenv/rules $VP/testenv/log
    [ -f $VP/testenv/rules/candidate.conf ] || echo "# no candidate rules" > $VP/testenv/rules/candidate.conf
    podman pod exists $POD || podman pod create --name $POD -p 127.0.0.1:$VP_WAF_PORT:8080 -p 127.0.0.1:$VP_DIRECT_PORT:80 >/dev/null
    podman run -d --name vp-db --pod $POD -e MARIADB_ROOT_PASSWORD=$DB_PASS -e MARIADB_DATABASE=wp \
        -e MARIADB_USER=wp -e MARIADB_PASSWORD=$DB_PASS docker.io/library/mariadb:11 \
        --general-log=1 --general-log-file=/var/lib/mysql/general.log >/dev/null
    podman run -d --name vp-wp --pod $POD -v vp_wp:/var/www/html \
        -e WORDPRESS_DB_HOST=127.0.0.1 -e WORDPRESS_DB_USER=wp -e WORDPRESS_DB_PASSWORD=$DB_PASS -e WORDPRESS_DB_NAME=wp \
        -e WORDPRESS_DEBUG=1 docker.io/library/wordpress:php8.1-apache >/dev/null
    caddy_up
    wait_http $VP_DIRECT_PORT || { echo "wordpress did not start"; exit 1; }
    for _ in $(seq 1 30); do wp db check >/dev/null 2>&1 && break; sleep 2; done
    wp core is-installed 2>/dev/null || wp core install --url="http://$HOSTNAME_WP" --title=vp --admin_user=admin \
        --admin_password="$ADMIN_PASS" --admin_email=admin@wp.test --skip-email >/dev/null
    # pretty permalinks like a real site (otherwise /wp-json/... and plugin rewrite routes do not exist)
    podman exec vp-wp sh -c 'a2enmod -q rewrite && apache2ctl -k graceful' >/dev/null 2>&1 || true
    podman exec -i vp-wp sh -c 'cat > /var/www/html/.htaccess && chown 33:33 /var/www/html/.htaccess' <<'HT'
# BEGIN WordPress
<IfModule mod_rewrite.c>
RewriteEngine On
RewriteRule .* - [E=HTTP_AUTHORIZATION:%{HTTP:Authorization}]
RewriteBase /
RewriteRule ^index\.php$ - [L]
RewriteCond %{REQUEST_FILENAME} !-f
RewriteCond %{REQUEST_FILENAME} !-d
RewriteRule . /index.php [L]
</IfModule>
# END WordPress
HT
    wp option update permalink_structure '/%postname%/' >/dev/null && wp rewrite flush >/dev/null
    # the image ships an old core; current plugin versions refuse to install on it
    wp core update >/dev/null 2>&1 && wp core update-db >/dev/null 2>&1 || echo "core update failed, staying on $(wp core version)"
    wait_http $VP_DIRECT_PORT || { echo "wordpress did not come back after enabling rewrites"; exit 1; }
    wait_http $VP_WAF_PORT || { echo "caddy did not start"; exit 1; }
    woocommerce
    warm
    snapshot
    echo "up: waf http://127.0.0.1:$VP_WAF_PORT  direct http://127.0.0.1:$VP_DIRECT_PORT  (Host: $HOSTNAME_WP)"
    ;;
down)
    podman pod rm -f $POD >/dev/null 2>&1 || true
    podman volume rm -f vp_wp >/dev/null 2>&1 || true
    rm -rf "$SNAP"
    rm -rf $VP/testenv/auth   # cached login sessions belong to the old database
    echo down
    ;;
reset)
    "$0" down; "$0" up
    ;;
snapshot) snapshot; echo "snapshot saved" ;;
restore) restore ;;
fresh)
    if [ -n "$(find "$SNAP/ok" -mtime -7 2>/dev/null)" ] && restore; then exit 0; fi
    "$0" reset
    ;;
plugin)
    plugin "${2:?slug}" "${3:?version}"
    ;;
warm) warm ;;
wp)
    shift; wp "$@"
    ;;
php)
    cli_up; podman exec -i vp-cli wp --skip-themes eval-file -
    ;;
sql)
    podman exec vp-db mariadb -uroot -p$DB_PASS wp -e "$2"
    ;;
rules)
    cp "$2" $VP/testenv/rules/candidate.conf; "$0" reload
    ;;
validate)
    podman run --rm -v $VP/testenv/Caddyfile:/etc/caddy/Caddyfile:ro,Z -v $VP/testenv/coraza-base.conf:/vp/coraza-base.conf:ro,Z \
        -v $VP/testenv/rules:/vp/rules:ro,Z -v $VP/coreruleset:/crs:ro,Z -v $VP/testenv/log:/vp/log:Z \
        docker.io/openpanel/caddy-coraza:latest caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile 2>&1 | tail -1
    ;;
reload)
    podman rm -f -t 0 vp-caddy >/dev/null 2>&1 || true
    caddy_up; wait_http $VP_WAF_PORT || { echo "caddy did not start"; podman logs --tail 5 vp-caddy; exit 1; }
    echo reloaded
    ;;
*)
    sed -n 2,9p "$0"; exit 1
    ;;
esac
