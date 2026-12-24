# syntax=docker/dockerfile:1
FROM debian:12@sha256:0000000000000000000000000000000000000000000000000000000000000000
# openssl with MD5 in a comment runs nothing.
ENV TLS_MIN_VERSION=1.2 \
    COOKIE_CIPHER=camellia-256-cbc
ARG KEY_TYPE
RUN apt-get update && apt-get install -y openssl ca-certificates
RUN curl -fsSL --tlsv1.3 https://example.com/tool -o /usr/bin/tool \
    # checked before it runs
    && echo "2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae  /usr/bin/tool" | sha256sum -c -
RUN ssh-keygen -q -t ecdsa -b 521 -N '' -f /etc/ssh/ssh_host_ecdsa_key
RUN openssl genpkey -algorithm $KEY_TYPE -out /etc/key.pem
RUN <<EOF
openssl dhparam -out /etc/dh.pem 2048
EOF
CMD ["openssl", "s_server", "-tls1_2", "-key", "/etc/key.pem"]
