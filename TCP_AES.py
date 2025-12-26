__author__ = 'Ido Kaplan'
from tcp_by_size import recv_by_size, send_with_size
import socket
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
from Crypto.Random import get_random_bytes


def send_with_AES(sock: socket.socket, bdata: str | bytearray | bytes, key: str | bytearray | bytes):
    if not isinstance(bdata, bytes):
        if isinstance(bdata, str):
            bdata = bdata.encode()
        else:
            bdata = bytes(bdata)
    bdata = pad(bdata, AES.block_size)

    if not isinstance(key, bytes):
        if isinstance(key, str):
            key = key.encode()
        else:
            key = bytes(key)

    if len(key) not in (16, 24, 32):
        print('Wrong key length.\n'
              'For AES-128 use a 16 byte key\n'
              'For AES-192 use a 24 byte key\n'
              'For AES-256 use a 32 byte key\n')

    iv = get_random_bytes(16)
    AES_encrypt = AES.new(key, AES.MODE_CBC, iv)
    cypher_data = AES_encrypt.encrypt(bdata)

    send_with_size(sock, iv + cypher_data)


def recv_with_AES(sock: socket.socket, key: str | bytearray | bytes) -> bytes:
    encrypted_bdata = recv_by_size(sock)

    if not isinstance(key, bytes):
        if isinstance(key, str):
            key = key.encode()
        else:
            key = bytes(key)

    iv = encrypted_bdata[:16]
    cypher_data = encrypted_bdata[16:]

    AES_decrypt = AES.new(key, AES.MODE_CBC, iv)
    original_bdata = AES_decrypt.decrypt(cypher_data)
    original_bdata = unpad(original_bdata, AES.block_size)

    return original_bdata
