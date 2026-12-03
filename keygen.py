# keygen.py
# This program makes an RSA key pair for one person
# The keys get saved into .pem files so the other person can just read the public key file 

import sys
from cryptography.hazmat.primitives.asymmetric import rsa   # for making the RSA keys
from cryptography.hazmat.primitives import serialization    # for saving keys to files

#20248 bit modulus is considered safe
RSA_KEY_SIZE = 2048
# 65537 is the standard public exponent everyone uses
PUBLIC_EXPONENT = 65537


def generate_key_pair(name):
    # make the private key 
    private_key = rsa.generate_private_key(
        public_exponent=PUBLIC_EXPONENT,
        key_size=RSA_KEY_SIZE,
    )

    # save the private key to a file that only the owner uses
    with open(name + "_private.pem", "wb") as f:
        f.write(private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        ))

    # get the public key and save it, the other "person" reads this file to get the public key
    public_key = private_key.public_key()
    with open(name + "_public.pem", "wb") as f:
        f.write(public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ))

    print("[keygen] Created " + name + "_private.pem and " + name + "_public.pem")

if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("How to use: python keygen.py <name>")
        sys.exit(1)
    generate_key_pair(sys.argv[1])