# sender.py
# This is the sender's program. What it does:
#   1. reads the message from a .txt file
#   2. makes a random AES key and a random HMAC key
#   3. encrypts the message with AES
#   4. encrypts the AES key + HMAC key with the receiver's RSA public key
#   5. makes a MAC over all the encrypted stuff
#   6. writes everything into the file "Transmitted_Data"
# How to run:
#   python sender.py message.txt receiver_public.pem

import os
import sys
import json
import base64
from cryptography.hazmat.primitives import serialization, hashes, hmac, padding
from cryptography.hazmat.primitives.asymmetric import padding as asym_padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

AES_KEY_LEN = 32    # 32 bytes = 256 bit AES key
MAC_KEY_LEN = 32    # 32 bytes = 256 bit key for HMAC
IV_LEN = 16         # AES block size is 16 bytes so the IV is 16 too
OUTPUT_FILE = "Transmitted_Data"   # this file is our "network"


# helper to turn bytes into a string so we can put it in the json file
def b64(data):
    return base64.b64encode(data).decode("ascii")


# encrypts the message with AES-256 in CBC mode
# returns the IV and the ciphertext 
def aes_encrypt(key, plaintext):
    # new random IV every time so the same message won't encrypt the same way twice
    iv = os.urandom(IV_LEN)

    # CBC needs the data to be a multiple of 16 bytes so we pad it 
    padder = padding.PKCS7(128).padder()
    padded_data = padder.update(plaintext) + padder.finalize()

    encryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    ciphertext = encryptor.update(padded_data) + encryptor.finalize()
    return iv, ciphertext


# encrypts the keys with the receiver's RSA public key
# using OAEP padding w/ SHA-256 
def rsa_encrypt(public_key, data):
    return public_key.encrypt(
        data,
        asym_padding.OAEP(
            mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )


# makes the MAC using HMAC-SHA256
def compute_mac(mac_key, data):
    h = hmac.HMAC(mac_key, hashes.SHA256())
    h.update(data)
    return h.finalize()


def main(message_file, receiver_pubkey_file):
    # read in the message we want to send
    with open(message_file, "rb") as f:
        plaintext = f.read()

    # load the receiver's public key from their file
    with open(receiver_pubkey_file, "rb") as f:
        receiver_public_key = serialization.load_pem_public_key(f.read())

    # make random keys for this message using 2 different keys (one for AES, one for the MAC) 
    aes_key = os.urandom(AES_KEY_LEN)
    mac_key = os.urandom(MAC_KEY_LEN)

    # encrypt the actual message
    iv, ciphertext = aes_encrypt(aes_key, plaintext)

    # encrypt both keys together with RSA
    encrypted_keys = rsa_encrypt(receiver_public_key, aes_key + mac_key)

    # make the MAC doing encrypt-then-MAC, so the MAC goes over the encrypted data
    mac = compute_mac(mac_key, encrypted_keys + iv + ciphertext)

    # put everything in the Transmitted_Data file
    data_to_send = {
        "encrypted_keys": b64(encrypted_keys),
        "iv": b64(iv),
        "ciphertext": b64(ciphertext),
        "mac": b64(mac),
    }
    with open(OUTPUT_FILE, "w") as f:
        json.dump(data_to_send, f, indent=2)

    print("[sender] Encrypted " + str(len(plaintext)) + " bytes from " + message_file)
    print("[sender] Saved everything to " + OUTPUT_FILE)


if __name__ == "__main__":
    if len(sys.argv) != 3:
        print("Usage: python sender.py <message.txt> <receiver_public.pem>")
        sys.exit(1)
    main(sys.argv[1], sys.argv[2])