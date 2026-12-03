# Servidor "legacy" del laboratorio: Telnet (23) y FTP anónimo (21) con busybox.
FROM alpine:3.20
RUN apk add --no-cache busybox-extras \
 && mkdir -p /srv/ftp/pub \
 && printf 'db_host=10.0.4.12\ndb_user=backup\ndb_pass=Winter2019!\n' > /srv/ftp/pub/backup.conf
CMD ["sh", "-c", "telnetd -p 23 -l /bin/login && exec tcpsvd -vE 0.0.0.0 21 ftpd -A /srv/ftp"]
