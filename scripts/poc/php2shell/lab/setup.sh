#!/bin/bash
set -euo pipefail

# This lab is vulnerable on purpose (LFI to RCE). It is confined as follows:
#   - it refuses to start unless ARTEX_ALLOW_UNSAFE_LAB=1 is set;
#   - the only published port is nginx on 127.0.0.1:18080;
#   - php-fpm (the component that gets code execution) sits only on an
#     internal network: no published port, no route to the internet or LAN;
#   - no privileged mode, default seccomp profile, capabilities dropped,
#     no-new-privileges, read-only config and webroot mounts, pid/memory caps.
# Stop it when done: docker compose down
if [ "${ARTEX_ALLOW_UNSAFE_LAB:-0}" != "1" ]; then
  echo "[BLOCKED] Refusing to start the vulnerable PHP lab without ARTEX_ALLOW_UNSAFE_LAB=1" >&2
  exit 1
fi

echo "Setting up isolated PHP 8.2.34 lab environment (loopback-only, unprivileged)..."

cd "$(dirname "$0")"

# Create webroot
mkdir -p webroot/app webroot/api webroot/reader

cat > webroot/index.php << 'EOF'
<?php
session_start();
echo "PHP " . PHP_VERSION . "\n";
echo "SAPI " . php_sapi_name() . "\n";
echo "upload_progress " . ini_get('session.upload_progress.enabled') . "\n";
echo "OK\n";
EOF

cat > webroot/nosession.php << 'EOF'
<?php
echo "PHP " . PHP_VERSION . "\nno session_start\n";
EOF

# Directory with php_serialize handler
echo "session.serialize_handler = php_serialize" > webroot/app/.user.ini
cp webroot/nosession.php webroot/app/upload.php

# Directory with php handler
echo "session.serialize_handler = php" > webroot/api/.user.ini
cp webroot/nosession.php webroot/api/endpoint.php

# LFI simulation (for Chain 1 verification)
cat > webroot/vuln.php << 'EOF'
<?php
$page = $_GET['page'] ?? 'home';
include($page);
EOF

# PHP configuration
cat > php.ini << 'EOF'
[Session]
session.save_handler = files
session.save_path = /tmp/sessions
session.use_strict_mode = 0
session.use_cookies = 1
session.use_only_cookies = 0
session.upload_progress.enabled = On
session.upload_progress.cleanup = Off
session.upload_progress.prefix = upload_progress_
session.upload_progress.name = PHP_SESSION_UPLOAD_PROGRESS
session.upload_progress.freq = 1%
session.upload_progress.min_freq = 0

[PHP]
display_errors = On
error_reporting = E_ALL
file_uploads = On
post_max_size = 128M
upload_max_filesize = 128M
EOF

# Nginx config
cat > nginx.conf << 'EOF'
server {
    listen 80;
    root /var/www/html;
    index index.php;
    client_max_body_size 128m;
    location / { try_files $uri $uri/ /index.php?$query_string; }
    location ~ \.php$ {
        fastcgi_pass php:9000;
        fastcgi_index index.php;
        fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
        include fastcgi_params;
        fastcgi_request_buffering off;
    }
}
EOF

# Docker Compose
# nginx needs a non-internal network for its loopback port to be published
# (Docker does not publish ports of containers attached only to internal
# networks); php-fpm stays on the internal network alone.
cat > docker-compose.yml << 'EOF'
services:
  php:
    image: php:8.2-fpm
    container_name: php2shell-lab
    expose: ["9000"]
    volumes:
      - ./webroot:/var/www/html:ro
      - ./php.ini:/usr/local/etc/php/php.ini:ro
    security_opt: ["no-new-privileges:true"]
    cap_drop: ["ALL"]
    cap_add: ["SETUID", "SETGID", "CHOWN", "DAC_OVERRIDE", "KILL"]
    pids_limit: 256
    mem_limit: 1g
    networks: [lab_internal]
    command: >
      bash -c "mkdir -p /tmp/sessions && chmod 1777 /tmp/sessions && php-fpm"

  nginx:
    image: nginx:alpine
    container_name: php2shell-nginx
    ports: ["127.0.0.1:18080:80"]
    volumes:
      - ./webroot:/var/www/html:ro
      - ./nginx.conf:/etc/nginx/conf.d/default.conf:ro
    security_opt: ["no-new-privileges:true"]
    cap_drop: ["ALL"]
    cap_add: ["SETUID", "SETGID", "CHOWN", "DAC_OVERRIDE", "NET_BIND_SERVICE"]
    pids_limit: 128
    mem_limit: 256m
    networks: [lab_internal, lab_edge]
    depends_on: [php]

networks:
  lab_internal:
    internal: true
  lab_edge: {}
EOF

echo "Starting containers..."
docker compose up -d

echo ""
echo "Lab ready!"
echo "  HTTP: http://127.0.0.1:18080"
echo "  FCGI: not published (php-fpm is reachable only from nginx)"
echo ""
echo "Stop:  docker compose down   (run from this lab directory)"
echo ""
echo "Run POCs:"
echo "  python3 ../poc/verify_session_injection.py"
echo "  python3 ../poc/verify_handler_mismatch.py"
