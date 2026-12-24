#!/bin/sh
# A client that chooses nothing.
exec openssl s_client -connect "127.0.0.1:$1"
