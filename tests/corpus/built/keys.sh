#!/usr/bin/env bash
# md5sum in a comment runs nothing.
set -euo pipefail
echo "this only prints AES and RC4"
openssl enc -aes-256-cbc -pbkdf2 -md sha512 -in a -out b -pass pass:hunter2-hunter2
digest=$(sha1sum < a | cut -d' ' -f1)
openssl genrsa -out key.pem 2048
openssl ecparam -name secp256k1 -genkey -noout -out ec.pem
openssl dgst -sha256 -hmac hunter2-hunter2 a
printf '%s' "$digest" | openssl dgst "-$ALGORITHM"
keytool -genkeypair -alias a -keyalg DSA -keysize 2048 -storepass hunter2-hunter2
cat > /etc/nginx/conf.d/web.conf <<EOF
server {
  listen 443 ssl;
  ssl_protocols TLSv1.2;
  server_name $HOST;
}
EOF
ssh -c aes128-gcm@openssh.com host true
gpg --batch --symmetric --cipher-algo TWOFISH a
