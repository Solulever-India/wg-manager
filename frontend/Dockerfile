FROM nginxinc/nginx-unprivileged:1.27-alpine
ENV WGM_TRUSTED_PROXY=127.0.0.1/32
COPY nginx.conf.template /etc/nginx/templates/default.conf.template
COPY admin /usr/share/nginx/html/admin
COPY invite /usr/share/nginx/html/invite
COPY static /usr/share/nginx/html/static
EXPOSE 8080 8081
