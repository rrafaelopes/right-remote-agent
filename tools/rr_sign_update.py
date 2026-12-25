#!/usr/bin/env python3
# Added by the Right Remote project on 2026-12-25.
# Part of a modified version of RustDesk, distributed under the AGPL-3.0.
"""Signs a Right Remote agent package for the automatic updater (rr_update.rs).

Runs on the publisher's own PC. The private key never leaves it: it is not
sent to the portal, to GitHub or anywhere else by this script.

Needs Python 3.8+ and the "cryptography" package:
    py -m pip install cryptography

    py rr_sign_update.py keygen  --key publicacao.pem
    py rr_sign_update.py sign    --key publicacao.pem --exe RightRemote-install.exe --version 11
    py rr_sign_update.py verify  --pk <RR_UPDATE_PK> --update RightRemote-11.update.json --exe RightRemote-install.exe

"keygen" prints the value of the build variable RR_UPDATE_PK.
"sign" writes RightRemote-<version>.update.json next to the exe; that file
and the exe are what goes to the portal.
"""
import argparse
import base64
import datetime
import getpass
import hashlib
import json
import os
import re
import sys

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

# Must match rr_update.rs.
CONTEXT = b"RightRemote update v1\n"
APP = "RightRemote"
MAX_SIZE = 300 * 1024 * 1024
VERSION = re.compile(r"^(0|[1-9][0-9]{0,5})(\.(0|[1-9][0-9]{0,5})){0,2}$")


def fail(message):
    sys.exit("ERRO: " + message)


def ask_passphrase(confirm):
    env = os.environ.get("RR_SIGN_PASSPHRASE")
    if env is not None:
        return env.encode()
    first = getpass.getpass("Senha da chave de publicacao: ")
    if confirm:
        if len(first) < 12:
            fail("use uma senha de pelo menos 12 caracteres.")
        if getpass.getpass("Repita a senha: ") != first:
            fail("as senhas nao conferem.")
    return first.encode()


def public_text(public_key):
    raw = public_key.public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    return base64.b64encode(raw).decode()


def load_private(path):
    with open(path, "rb") as f:
        data = f.read()
    try:
        key = serialization.load_pem_private_key(data, ask_passphrase(False))
    except (ValueError, TypeError):
        fail("nao foi possivel abrir a chave (senha errada ou arquivo invalido).")
    if not isinstance(key, Ed25519PrivateKey):
        fail("o arquivo nao e uma chave Ed25519.")
    return key


def file_digest(path):
    digest = hashlib.sha256()
    size = 0
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(block)
            size += len(block)
    return size, digest.hexdigest()


def keygen(args):
    if os.path.exists(args.key):
        fail(args.key + " ja existe. Nao sobrescrevo uma chave.")
    key = Ed25519PrivateKey.generate()
    pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(ask_passphrase(True)),
    )
    with open(args.key, "xb") as f:
        f.write(pem)
    print("Chave privada gravada em " + os.path.abspath(args.key))
    print("Guarde esse arquivo e a senha. Faca uma copia fora deste PC.")
    print("Sem eles nao ha como publicar atualizacao para os agentes ja instalados.")
    print()
    print("Chave publica (variavel de build RR_UPDATE_PK):")
    print(public_text(key.public_key()))


def sign(args):
    if not VERSION.match(args.version):
        fail("versao invalida: use numeros separados por ponto, como 11 ou 1.4.2.")
    name = os.path.basename(args.exe)
    if not name.lower().endswith(".exe"):
        fail("o pacote precisa ser um .exe.")
    size, sha256 = file_digest(args.exe)
    if not 0 < size <= MAX_SIZE:
        fail("tamanho do pacote fora do limite aceito pelo agente.")
    key = load_private(args.key)
    manifest = json.dumps(
        {
            "v": 1,
            "app": APP,
            "flavor": args.flavor,
            "platform": "windows",
            "arch": args.arch,
            "version": args.version,
            "file": name,
            "size": size,
            "sha256": sha256,
            "date": datetime.date.today().isoformat(),
        },
        separators=(",", ":"),
    ).encode()
    signature = key.sign(CONTEXT + manifest)
    out = args.out or os.path.join(
        os.path.dirname(os.path.abspath(args.exe)),
        "{}-{}.update.json".format(APP, args.version),
    )
    envelope = {
        "manifest": base64.b64encode(manifest).decode(),
        "sig": base64.b64encode(signature).decode(),
    }
    with open(out, "w", encoding="ascii", newline="\n") as f:
        json.dump(envelope, f)
    print("Pacote : " + name)
    print("Versao : " + args.version + "  (" + args.flavor + ", " + args.arch + ")")
    print("Tamanho: " + str(size))
    print("SHA-256: " + sha256)
    print("Chave  : " + public_text(key.public_key()))
    print("Gravado: " + out)
    print("Envie ao portal esse arquivo e o exe, sem alterar nenhum dos dois.")


def verify(args):
    try:
        public = Ed25519PublicKey.from_public_bytes(base64.b64decode(args.pk))
    except ValueError:
        fail("chave publica invalida.")
    with open(args.update, "rb") as f:
        envelope = json.load(f)
    manifest = base64.b64decode(envelope["manifest"])
    try:
        public.verify(base64.b64decode(envelope["sig"]), CONTEXT + manifest)
    except InvalidSignature:
        fail("a assinatura NAO confere com essa chave publica.")
    fields = json.loads(manifest)
    print("Assinatura confere.")
    print(json.dumps(fields, indent=2))
    if args.exe:
        size, sha256 = file_digest(args.exe)
        if size != fields["size"] or sha256 != fields["sha256"]:
            fail("o exe NAO e o que foi assinado (tamanho ou SHA-256 diferentes).")
        print("O exe e o que foi assinado.")


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    commands = parser.add_subparsers(dest="command", required=True)

    p = commands.add_parser("keygen", help="gera o par de chaves de publicacao")
    p.add_argument("--key", required=True, help="arquivo .pem a criar")
    p.set_defaults(run=keygen)

    p = commands.add_parser("sign", help="assina o pacote de uma versao")
    p.add_argument("--key", required=True, help="arquivo .pem da chave privada")
    p.add_argument("--exe", required=True, help="RightRemote-install.exe do build")
    p.add_argument("--version", required=True, help="RR_VERSION desse build")
    p.add_argument("--flavor", default="cliente")
    p.add_argument("--arch", default="x86_64")
    p.add_argument("--out", help="arquivo .update.json a gravar")
    p.set_defaults(run=sign)

    p = commands.add_parser("verify", help="confere um .update.json")
    p.add_argument("--pk", required=True, help="chave publica (RR_UPDATE_PK)")
    p.add_argument("--update", required=True)
    p.add_argument("--exe")
    p.set_defaults(run=verify)

    args = parser.parse_args()
    args.run(args)


if __name__ == "__main__":
    main()
