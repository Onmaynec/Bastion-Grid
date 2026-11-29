"""Synthetic TLS CA and peers, exclusively for local integration tests."""
from datetime import datetime, timedelta, timezone
import ipaddress
from pathlib import Path
import ssl
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


class Certificates:
    def __init__(self, directory):
        self.root = Path(directory)
        self.ca_key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'Bastion QA CA')])
        self.ca_cert = self.builder(name, name, self.ca_key.public_key()).add_extension(
            x509.BasicConstraints(ca=True,path_length=0),critical=True).add_extension(
            x509.KeyUsage(False,False,False,False,False,True,True,None,None),critical=True
        ).sign(self.ca_key,hashes.SHA256())
        self.ca = str(self.root/'ca.pem')
        Path(self.ca).write_bytes(self.ca_cert.public_bytes(serialization.Encoding.PEM))
        self.server = self.leaf('server',True)
        self.client = self.leaf('client')
        self.other = self.leaf('other')

    @staticmethod
    def builder(subject,issuer,key):
        now = datetime.now(timezone.utc)
        return x509.CertificateBuilder().subject_name(subject).issuer_name(issuer).public_key(key).serial_number(
            x509.random_serial_number()).not_valid_before(now-timedelta(minutes=5)).not_valid_after(now+timedelta(days=1))

    def leaf(self, name, server=False):
        key=ec.generate_private_key(ec.SECP256R1())
        subject=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,name)])
        cert=self.builder(subject,self.ca_cert.subject,key.public_key()).add_extension(
            x509.BasicConstraints(ca=False,path_length=None),critical=True).add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH if server else ExtendedKeyUsageOID.CLIENT_AUTH]),
            critical=False)
        if server:
            cert=cert.add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address('127.0.0.1'))]),False)
        cert=cert.sign(self.ca_key,hashes.SHA256())
        certpath,keypath=self.root/(name+'.pem'),self.root/(name+'-key.pem')
        certpath.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        keypath.write_bytes(key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,
                                             serialization.NoEncryption()))
        return {'certificate':str(certpath),'key':str(keypath),'ca':self.ca,
                'fingerprint':cert.fingerprint(hashes.SHA256()).hex()}

    def client_context(self, leaf=None):
        context=ssl.create_default_context(cafile=self.ca)
        if leaf:
            context.load_cert_chain(leaf['certificate'],leaf['key'])
        return context
