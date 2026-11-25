client_max_body_size 0;

# Reserved names are never served, including files added outside the application.
location ~ ^/[_.][^/]*$ {
    return 404;
}

location ~* ^/[^/_.][^/]*\.(mp4|webm|mov|m4v|ogv)$ {
    root /srv/data/files;
    autoindex off;
    disable_symlinks on;
    try_files $uri @files_app;
    sendfile on;
    tcp_nopush on;
    etag off;
    if_modified_since off;

    add_header Strict-Transport-Security "max-age=31536000" always;
    add_header X-Content-Type-Options "nosniff" always;
    add_header Cache-Control "public, no-cache" always;
    add_header Cross-Origin-Resource-Policy "cross-origin" always;
}

location ~ ^/[^/]+$ {
    root /srv/data/files;
    autoindex off;
    disable_symlinks on;
    try_files $uri @files_app;
    sendfile on;
    tcp_nopush on;
    etag off;
    if_modified_since off;

    set $file_disposition "";
    if ($uri ~* "\.(html?|svg|xml|js)$") {
        set $file_disposition "attachment";
    }

    add_header Strict-Transport-Security "max-age=31536000" always;
    add_header Content-Disposition $file_disposition always;
    add_header X-Content-Type-Options "nosniff" always;
    add_header Content-Security-Policy "sandbox; default-src 'none'; img-src 'self'; media-src 'self'; style-src 'unsafe-inline'" always;
    add_header Cache-Control "public, no-cache" always;
    add_header Cross-Origin-Resource-Policy "cross-origin" always;
}

location @files_app {
    proxy_pass http://files.example.com;
    proxy_http_version 1.1;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_request_buffering off;
}