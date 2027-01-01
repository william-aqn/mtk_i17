"""Disposable test-only CA and endpoints. All keys live in a temporary directory."""

import os
import shutil
import ssl
import subprocess
from contextlib import contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory

_CONFIG = """[req]
prompt = no
distinguished_name = subject
[subject]
CN = i17 loopback test
[ca]
basicConstraints = critical,CA:TRUE,pathlen:0
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
[leaf]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = IP:127.0.0.1
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
"""


def _check(ok, message):
    if not ok:
        raise AssertionError(message)


@contextmanager
def authority(*, san="IP:127.0.0.1", rsa=False):
    """Yield separate server and verifying client contexts. No system trust changes."""
    git = Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Git/usr/bin/openssl.exe"
    openssl = str(git) if git.is_file() else shutil.which("openssl")
    if not openssl:
        raise RuntimeError("Для теста нужен OpenSSL 3 из Git for Windows или PATH.")

    with TemporaryDirectory(prefix="i17-loopback-") as folder:
        work = Path(folder)
        config = work / "test.cnf"
        config.write_text(_CONFIG.replace("IP:127.0.0.1", san), encoding="ascii")
        # All files, including optional OpenSSL state, stay in the temporary
        # directory. Only the OpenSSL subprocess receives these settings.
        env = dict(os.environ, OPENSSL_CONF=str(config), RANDFILE=str(work / "random"))

        def run(*args):
            subprocess.run(
                [openssl, *args],
                cwd=work,
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                timeout=15,
                check=True,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )

        ec = ("ec", "-pkeyopt", "ec_paramgen_curve:prime256v1")

        def request(*args, key="ec"):
            run(
                "req",
                "-new",
                "-newkey",
                *(ec if key == "ec" else (key,)),
                "-noenc",
                "-sha256",
                "-config",
                "test.cnf",
                *args,
            )

        request(
            "-x509",
            "-days",
            "30",
            "-extensions",
            "ca",
            "-subj",
            "/CN=i17 disposable CA",
            "-keyout",
            "ca.key",
            "-out",
            "ca.pem",
            key="rsa:4096" if rsa else "ec",
        )
        client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        client.load_verify_locations(cafile=work / "ca.pem")
        client.verify_flags |= ssl.VERIFY_X509_STRICT
        _check(
            client.verify_mode == ssl.CERT_REQUIRED and client.check_hostname,
            "Client certificate checks must be enabled",
        )

        def issue(serial, name=san):
            config.write_text(_CONFIG.replace("IP:127.0.0.1", name), encoding="ascii")
            request("-keyout", "server.key", "-out", "server.csr", key="rsa:2048" if rsa else "ec")
            run(
                "x509",
                "-req",
                "-in",
                "server.csr",
                "-CA",
                "ca.pem",
                "-CAkey",
                "ca.key",
                "-set_serial",
                str(serial),
                "-days",
                "1",
                "-sha256",
                "-extfile",
                "test.cnf",
                "-extensions",
                "leaf",
                "-out",
                "server.pem",
            )
            server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            server.load_cert_chain(work / "server.pem", work / "server.key")
            leaf = ssl.PEM_cert_to_DER_cert((work / "server.pem").read_text(encoding="ascii"))
            return server, leaf

        yield issue, client, work / "ca.pem"


@contextmanager
def local_contexts():
    """Only for the compatibility test of the original V315 browser."""
    with authority() as (issue, client, _):
        server, _ = issue(2)
    yield server, client
