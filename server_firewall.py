import wx
import socket
import threading
import hashlib
from Crypto.Random import get_random_bytes
from tcp_by_size import send_with_size, recv_by_size
from TCP_AES import send_with_AES, recv_with_AES
from RSA import RSA_CLASS
import random

DEFAULT_IP = "0.0.0.0"
DEFAULT_PORT = 12333