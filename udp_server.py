import socket

with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
    s.bind(('127.0.0.1', 9000))
    while True:
        data, addr = s.recvfrom(65535)
        s.sendto(data, addr)
