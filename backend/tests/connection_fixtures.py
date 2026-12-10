"""Controlled localhost servers for the connection tests (CON-03, CON-05, CON-08, CON-09).

Everything binds to 127.0.0.1 on an ephemeral port. Nothing here contacts another address, downloads anything or stores a real secret.
"""
from __future__ import annotations

import datetime
import logging
import shutil
import socket
import ssl
import tempfile
import threading
import time
from pathlib import Path

import paramiko
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

USER, SECRET = "audit", "fixture-only-secret-value"
HOST = "127.0.0.1"


class _ProbeNoise(logging.Filter):
    """A port probe (the collector's own reachability check) connects to the fixture and hangs up without an SSH banner. paramiko then logs
    "Error reading SSH protocol banner" and a stack trace from the fixture's transport thread. That is expected, not a failure; the rest of that
    thread's error records (the trace lines) are dropped with it. Errors of any other transport thread are left alone."""

    def __init__(self):
        super().__init__()
        self._local = threading.local()

    def filter(self, record):
        if "Error reading SSH protocol banner" in record.getMessage():
            self._local.quiet = True
        return not (record.levelno >= logging.ERROR and getattr(self._local, "quiet", False))


logging.getLogger("paramiko.transport").addFilter(_ProbeNoise())


def closed_port() -> int:
    """A port that was just free and has nothing listening: connecting to it is refused."""
    with socket.socket() as probe:
        probe.bind((HOST, 0))
        return probe.getsockname()[1]


class SilentServer:
    """Accepts TCP connections and never sends or reads anything (a firewall that drops the conversation after the handshake)."""

    def __init__(self):
        self.socket = socket.socket()
        self.socket.bind((HOST, 0))
        self.socket.listen(8)
        self.port = self.socket.getsockname()[1]
        self.held = []
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        try:
            while True:
                connection, _ = self.socket.accept()
                self.held.append(connection)
        except OSError:
            pass

    def close(self):
        self.socket.close()
        for connection in self.held:
            try:
                connection.close()
            except OSError:
                pass


class GarbageServer:
    """Accepts a connection, sends a line that is neither SSH nor TLS and closes (a different service on the port)."""

    def __init__(self, payload=b"HTTP/1.1 400 Bad Request\r\n\r\n"):
        self.payload = payload
        self.socket = socket.socket()
        self.socket.bind((HOST, 0))
        self.socket.listen(8)
        self.port = self.socket.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        try:
            while True:
                connection, _ = self.socket.accept()
                try:
                    connection.sendall(self.payload)
                except OSError:
                    pass
                connection.close()
        except OSError:
            pass

    def close(self):
        self.socket.close()


def self_signed_pem(directory: Path, name="not-the-expected-name.invalid"):
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    certificate = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key())
                   .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=1))
                   .not_valid_after(now + datetime.timedelta(days=30))
                   .add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), critical=False).sign(key, hashes.SHA256()))
    cert_path, key_path = directory / "server.pem", directory / "server.key"
    cert_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return cert_path, key_path


class TlsServer:
    """A TLS listener with a self-signed certificate that nobody trusts. It completes the handshake only for clients that accept it, then closes."""

    def __init__(self):
        self.temp = tempfile.mkdtemp()
        cert, key = self_signed_pem(Path(self.temp))
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.load_cert_chain(str(cert), str(key))
        self.cert = cert
        self.socket = socket.socket()
        self.socket.bind((HOST, 0))
        self.socket.listen(8)
        self.port = self.socket.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        try:
            while True:
                connection, _ = self.socket.accept()
                try:
                    wrapped = self.context.wrap_socket(connection, server_side=True)
                    wrapped.close()
                except (ssl.SSLError, OSError):
                    connection.close()
        except OSError:
            pass

    def close(self):
        self.socket.close()
        shutil.rmtree(self.temp, ignore_errors=True)


class MethodServer(paramiko.ServerInterface):
    """An SSH server that records every authentication attempt by method, so a test can prove which methods the client offered and how many times."""

    def __init__(self, allowed=("password", "publickey"), accept_password=True, authorized_key=None):
        self.allowed = ",".join(allowed)
        self.accept_password = accept_password
        self.authorized_key = authorized_key
        self.attempts = []
        self.lock = threading.Lock()

    def get_allowed_auths(self, username):
        return self.allowed

    def check_auth_password(self, username, password):
        with self.lock:
            self.attempts.append("password")
        ok = self.accept_password and (username, password) == (USER, SECRET)
        return paramiko.AUTH_SUCCESSFUL if ok else paramiko.AUTH_FAILED

    def check_auth_publickey(self, username, key):
        with self.lock:
            self.attempts.append("publickey")
        ok = self.authorized_key is not None and username == USER and key == self.authorized_key
        return paramiko.AUTH_SUCCESSFUL if ok else paramiko.AUTH_FAILED

    def check_channel_request(self, kind, chanid):
        return paramiko.OPEN_SUCCEEDED if kind == "session" else paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_exec_request(self, channel, command):
        def answer():
            time.sleep(0.03)
            try:
                channel.send_exit_status(77)
                channel.shutdown_write()
                channel.close()
            except OSError:
                pass
        threading.Thread(target=answer, daemon=True).start()
        return True


class SshHost:
    """A localhost SSH server plus a known_hosts file. ``trust`` is ``match`` (the server's key), ``other`` (a different key) or ``empty``."""

    def __init__(self, trust="match", **server_options):
        self.key = paramiko.ECDSAKey.generate()
        self.client_key = paramiko.Ed25519Key.generate() if hasattr(paramiko.Ed25519Key, "generate") else paramiko.RSAKey.generate(2048)
        server_options.setdefault("authorized_key", self.client_key)
        self.server = MethodServer(**server_options)
        self.socket = socket.socket()
        self.socket.bind((HOST, 0))
        self.socket.listen(8)
        self.port = self.socket.getsockname()[1]
        self.temp = tempfile.mkdtemp()
        self.known_hosts = Path(self.temp) / "known_hosts"
        if trust == "empty":
            self.known_hosts.write_text("")
        else:
            known = self.key if trust == "match" else paramiko.ECDSAKey.generate()
            self.known_hosts.write_text(f"[{HOST}]:{self.port} {known.get_name()} {known.get_base64()}\n")
        self.transports = []
        threading.Thread(target=self._accept, daemon=True).start()

    def private_key_pem(self, passphrase=None) -> str:
        import io
        buffer = io.StringIO()
        self.client_key.write_private_key(buffer, password=passphrase)
        return buffer.getvalue()

    def _accept(self):
        try:
            while True:
                connection, _ = self.socket.accept()
                transport = paramiko.Transport(connection)
                transport.add_server_key(self.key)
                self.transports.append(transport)
                try:
                    transport.start_server(server=self.server)
                except (paramiko.SSHException, EOFError, OSError):
                    pass
        except OSError:
            pass

    def credential(self, **extra):
        return {"id": "cred-fixture", "kind": "ssh", "username": USER, "password": SECRET, "knownHostsPath": str(self.known_hosts), "port": self.port,
                "scope": HOST, **extra}

    def close(self):
        self.socket.close()
        for transport in self.transports:
            transport.close()
        shutil.rmtree(self.temp, ignore_errors=True)
