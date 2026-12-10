#!/bin/bash
# disposable WordPress + Coraza test environment (rootless podman, bound to 127.0.0.1 only)
#   18080 -> Caddy + Coraza (CRS + candidate rules) -> WordPress
#   18090 -> WordPress directly, no WAF
# usage: testenv.sh up | down | reset | wp <wp-cli args> | sql "<query>" | rules <file> | reload | validate
set -euo pipefail
VP=$HOME/vp
POD=vp
HOSTNAME_WP=wp.test
# local-only credentials of the disposable env: random, generated on first use, kept on the server (never in git)
SECRETS=$VP/testenv/.secrets
if [ ! -s "$SECRETS" ]; then
    umask 077; printf 'DB_PASS=%s\nADMIN_PASS=%s\n' "$(head -c 18 /dev/urandom | base64 | tr -dc A-Za-z0-9)" "$(head -c 18 /dev/urandom | base64 | tr -dc A-Za-z0-9)" > "$SECRETS"
fi
. "$SECRETS"

wp() { podman run --rm --pod $POD --user 33:33 -v vp_wp:/var/www/html \
        -e WORDPRESS_DB_HOST=127.0.0.1 -e WORDPRESS_DB_USER=wp -e WORDPRESS_DB_PASSWORD=$DB_PASS -e WORDPRESS_DB_NAME=wp \
        docker.io/library/wordpress:cli-php8.1 wp --skip-themes "$@"; }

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
    podman pod exists $POD || podman pod create --name $POD -p 127.0.0.1:18080:8080 -p 127.0.0.1:18090:80 >/dev/null
    podman run -d --name vp-db --pod $POD -e MARIADB_ROOT_PASSWORD=$DB_PASS -e MARIADB_DATABASE=wp \
        -e MARIADB_USER=wp -e MARIADB_PASSWORD=$DB_PASS docker.io/library/mariadb:11 \
        --general-log=1 --general-log-file=/var/lib/mysql/general.log >/dev/null
    podman run -d --name vp-wp --pod $POD -v vp_wp:/var/www/html \
        -e WORDPRESS_DB_HOST=127.0.0.1 -e WORDPRESS_DB_USER=wp -e WORDPRESS_DB_PASSWORD=$DB_PASS -e WORDPRESS_DB_NAME=wp \
        -e WORDPRESS_DEBUG=1 docker.io/library/wordpress:php8.1-apache >/dev/null
    caddy_up
    wait_http 18090 || { echo "wordpress did not start"; exit 1; }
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
    wait_http 18090 || { echo "wordpress did not come back after enabling rewrites"; exit 1; }
    wait_http 18080 || { echo "caddy did not start"; exit 1; }
    echo "up: waf http://127.0.0.1:18080  direct http://127.0.0.1:18090  (Host: $HOSTNAME_WP)"
    ;;
down)
    podman pod rm -f $POD >/dev/null 2>&1 || true
    podman volume rm -f vp_wp >/dev/null 2>&1 || true
    rm -rf $VP/testenv/auth   # cached login sessions belong to the old database
    echo down
    ;;
reset)
    "$0" down; "$0" up
    ;;
wp)
    shift; wp "$@"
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
    podman rm -f vp-caddy >/dev/null 2>&1 || true
    caddy_up; wait_http 18080 || { echo "caddy did not start"; podman logs --tail 5 vp-caddy; exit 1; }
    echo reloaded
    ;;
*)
    sed -n 2,6p "$0"; exit 1
    ;;
esac
