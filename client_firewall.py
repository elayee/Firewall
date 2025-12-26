import wx
import socket
import threading
import hashlib
from Crypto.Random import get_random_bytes
from tcp_by_size import send_with_size, recv_by_size
from TCP_AES import send_with_AES, recv_with_AES
from RSA import RSA_CLASS
import random

DEFAULT_IP = "127.0.0.1"
DEFAULT_PORT = 12333

def generate_private_key():
    return random.randint(1000, 9999)

def derive_aes_key(shared_secret: int) -> bytes:
    return hashlib.sha256(str(shared_secret).encode()).digest()

class LoginWindow(wx.Frame):
    def __init__(self, parent):
        super(LoginWindow, self).__init__(parent, title="Login", size=(400, 300))
        panel = wx.Panel(self)

        self.selected_method = None
        self.rsa_obj = None
        self.aes_key = None

        self.username_input = wx.TextCtrl(panel, pos=(75, 20), size=(250, 30))
        self.password_input = wx.TextCtrl(panel, pos=(75, 60), size=(250, 30), style=wx.TE_PASSWORD)
        self.login_btn = wx.Button(panel, label="Login", pos=(75, 140), size=(100, 30))
        self.login_btn.Bind(wx.EVT_BUTTON, self.on_login)
        self.signup_btn = wx.Button(panel, label="Sign Up", pos=(225, 140), size=(100, 30))
        self.signup_btn.Bind(wx.EVT_BUTTON, self.on_signup)
        self.status_label = wx.StaticText(panel, label="", pos=(20, 190), size=(360, 20))
        self.error_label = wx.StaticText(panel, label="", pos=(20, 210), size=(360, 20))
        self.error_label.SetForegroundColour("red")
        self.selected_method = "rsa"



    def connect_to_server(self):
        if self.selected_method not in ["rsa"]:
            self.error_label.SetLabel("Please select RSA or DH before continuing.")
            return False
        try:
            self.sock = socket.socket()
            self.sock.connect((DEFAULT_IP, DEFAULT_PORT))
            send_with_size(self.sock, self.selected_method.encode())
            if self.selected_method == "dh":
                self.do_dh_encryption()
            elif self.selected_method == "rsa":
                self.do_rsa_encryption()
            return True
        except:
            self.error_label.SetLabel("Couldn't connect to server.")
            return False


    def do_rsa_encryption(self):
        self.rsa_obj = RSA_CLASS()
        server_public_key = recv_by_size(self.sock)
        self.rsa_obj.set_other_public(server_public_key)
        send_with_size(self.sock, self.rsa_obj.public_key)
        aes_key = get_random_bytes(16)
        self.aes_key = aes_key
        encrypted_key = self.rsa_obj.encrypt_RSA(aes_key)
        send_with_size(self.sock, encrypted_key)

    def on_login(self, event):
        self.error_label.SetLabel("")
        if not self.connect_to_server():
            return
        username = self.username_input.GetValue()
        password = self.password_input.GetValue()
        send_with_AES(self.sock, f"login~{username}~{password}", self.aes_key)
        response = recv_with_AES(self.sock, self.aes_key).decode()
        if response == "OK":
            self.Hide()
            #ChatWindow(None, username, self.sock, self.aes_key).Show()
        else:
            self.error_label.SetLabel("Login failed")

    def on_signup(self, event):
        self.error_label.SetLabel("")
        if not self.connect_to_server():
            return
        username = self.username_input.GetValue()
        password = self.password_input.GetValue()
        send_with_AES(self.sock, f"signup~{username}~{password}", self.aes_key)
        response = recv_with_AES(self.sock, self.aes_key).decode()
        if response == "OK":
            self.status_label.SetLabel("Signup successful! Now, please log in...")
            self.Hide()
            LoginWindow(None).Show()
        else:
            self.error_label.SetLabel("Signup failed")


def main():
    app = wx.App(False)
    LoginWindow(None).Show()
    app.MainLoop()

if __name__ == "__main__":
    main()
