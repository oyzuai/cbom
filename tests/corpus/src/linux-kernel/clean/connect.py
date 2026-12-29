import socket

def configure():
    conn = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    conn.bind(("localhost", 8000))
    return conn
