from socket import AF_ALG, SOCK_SEQPACKET, socket

def configure():
    alg = socket(AF_ALG, SOCK_SEQPACKET, 0)
    alg.bind(("aead", "authenc(hmac(sha256),cbc(aes))"))
    return alg
