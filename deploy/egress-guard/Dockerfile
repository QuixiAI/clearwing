FROM alpine:3.20

RUN apk add --no-cache \
        bash \
        dnsmasq \
        ipset \
        iptables \
        sqlite \
    && mkdir -p /etc/clearwing-egress /etc/dnsmasq.d /run

COPY entrypoint.sh /usr/local/bin/entrypoint.sh
COPY export-scope.sh /usr/local/bin/export-scope.sh

RUN chmod 0755 /usr/local/bin/entrypoint.sh /usr/local/bin/export-scope.sh

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
