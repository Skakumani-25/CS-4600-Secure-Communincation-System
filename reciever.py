# receiver.py
#   1. reads the Transmitted_Data file the sender made
#   2. uses its RSA private key to get the AES key and HMAC key back
#   3. checks the MAC to make sure nothing was changed
#   4. if the MAC is good, decrypts the message with AES and prints it
# How to run:
#   python receiver.py receiver_private.pem
#   python receiver.py receiver_private.pem decrypted.txt 

import sys
import json
import base64
from cryptography.hazmat.primitives import serialization, hashes, hmac, padding
from cryptography.hazmat.primitives.asymmetric import padding as asym_padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.exceptions import InvalidSignature

AES_KEY_LEN = 32   # first 32 bytes of the decrypted keys = AES key, rest = MAC key
INPUT_FILE = "Transmitted_Data"


# decrypt the keys with our RSA private key
def rsa_decrypt(private_key, data):
    return private_key.decrypt(
        data,
        asym_padding.OAEP(
            mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )


# recalculate the MAC and see if it matches the one we got
# verify() compares them in constant time, which is better than
def verify_mac(mac_key, data, received_mac):
    h = hmac.HMAC(mac_key, hashes.SHA256())
    h.update(data)
    try:
        h.verify(received_mac)
        return True
    except InvalidSignature:
        return False


# decrypt with AES-256-CBC and take the padding off
def aes_decrypt(key, iv, ciphertext):
    decryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    padded_data = decryptor.update(ciphertext) + decryptor.finalize()
    unpadder = padding.PKCS7(128).unpadder()
    return unpadder.update(padded_data) + unpadder.finalize()


def main(private_key_file, output_file):
    # read what the sender "sent" us
    with open(INPUT_FILE) as f:
        received = json.load(f)

    # everything was base64 so we have to decode it back to bytes
    encrypted_keys = base64.b64decode(received["encrypted_keys"])
    iv = base64.b64decode(received["iv"])
    ciphertext = base64.b64decode(received["ciphertext"])
    received_mac = base64.b64decode(received["mac"])

    # load our private key
    with open(private_key_file, "rb") as f:
        private_key = serialization.load_pem_private_key(f.read(), password=None)

    #get the keys back if this fails it means wrong private key or the data got messed up
    try:
        keys = rsa_decrypt(private_key, encrypted_keys)
    except ValueError:
        print("[receiver] REJECTED: couldn't decrypt the keys (wrong private key or bad data)")
        sys.exit(1)

    # split them back into the AES key and the MAC key
    aes_key = keys[:AES_KEY_LEN]
    mac_key = keys[AES_KEY_LEN:]

    # check the MAC BEFORE decrypting anything if it doesn't match, someone changed the data so we stop here
    if not verify_mac(mac_key, encrypted_keys + iv + ciphertext, received_mac):
        print("[receiver] REJECTED: MAC check failed, data was changed!")
        sys.exit(1)
    print("[receiver] MAC is good - message wasn't changed")
    #MAC was fine so now we can decrypt the message
    plaintext = aes_decrypt(aes_key, iv, ciphertext)

    # save it to a file if one was given
    if output_file:
        with open(output_file, "wb") as f:
            f.write(plaintext)
        print("[receiver] Saved decrypted message to " + output_file)

    print("[receiver] The message is:")
    print(plaintext.decode("utf-8"))


if __name__ == "__main__":
    if len(sys.argv) == 2:
        main(sys.argv[1], None)
    elif len(sys.argv) == 3:
        main(sys.argv[1], sys.argv[2])
    else:
        print("How to use: python receiver.py <receiver_private.pem> [output.txt]")
        sys.exit(1)