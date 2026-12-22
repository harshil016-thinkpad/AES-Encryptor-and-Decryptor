"""
AES Encryption / Decryption — Streamlit deployment version

The AES encryption and decryption functions below are kept the same as in
the original coursework code. The Tkinter interface has been replaced with
Streamlit controls because Streamlit Cloud cannot run a Tkinter desktop window.
"""

import base64
import streamlit as st

from Crypto.Cipher import AES
from Crypto.Protocol.KDF import PBKDF2
from Crypto.Random import get_random_bytes


# ---------------------------------------------------------------------------
# THEME: colours and fonts
# ---------------------------------------------------------------------------

BG = "#EAF2FB"
HEADER_BG = "#1E3A8A"
TEXT_DARK = "#0F2A5C"
BORDER = "#93B5E8"
FOCUS = "#2563EB"
BTN_ENCRYPT = "#2563EB"
BTN_DECRYPT = "#0284C7"
BTN_SHOW = "#475569"
BTN_HOVER = "#1E40AF"
OK_COLOUR = "#15803D"
BAD_COLOUR = "#B91C1C"

MIN_KEY_LENGTH = 16  # minimum number of characters (16 characters = 128 bits)


# ---------------------------------------------------------------------------
# PART 1: ENCRYPTION LOGIC
# Kept the same as the original code.
# ---------------------------------------------------------------------------

def make_key(password, salt):
    """Turn the user's typed key into a 256-bit (32-byte) AES key.

    PBKDF2 mixes the password with a random 'salt' and repeats the work
    100,000 times. This means the same password gives a different AES key
    for every message, and guessing passwords becomes very slow.
    """
    return PBKDF2(password, salt, dkLen=32, count=100000)


def encrypt(plaintext, password):
    """Encrypt a text message and return it as a Base64 string."""
    salt = get_random_bytes(16)                      # random salt, new for every message
    key = make_key(password, salt)                   # build the AES key from the password

    cipher = AES.new(key, AES.MODE_GCM)              # create the AES cipher (GCM mode)
    ciphertext, tag = cipher.encrypt_and_digest(     # encrypt; the 'tag' lets us detect
        plaintext.encode("utf-8"))                   # a wrong key or tampered data

    # Pack everything needed for decryption into one piece of data.
    # (salt, nonce and tag are not secret, so it is safe to store them.)
    data = salt + cipher.nonce + tag + ciphertext
    return base64.b64encode(data).decode("utf-8")    # convert to text for display


def decrypt(ciphertext_b64, password):
    """Decrypt a Base64 string and return the original text."""
    data = base64.b64decode(ciphertext_b64)          # text back to binary

    # Split the data back into its parts (sizes: 16, 16, 16 bytes, then the rest)
    salt = data[:16]
    nonce = data[16:32]
    tag = data[32:48]
    ciphertext = data[48:]

    key = make_key(password, salt)                   # rebuild the SAME key
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce) # create the cipher with the same nonce

    # Decrypt and check the tag. If the key is wrong, this raises an error.
    plaintext = cipher.decrypt_and_verify(ciphertext, tag)
    return plaintext.decode("utf-8")


# ---------------------------------------------------------------------------
# PART 2: STREAMLIT INTERFACE
# This replaces only the Tkinter window and button code.
# ---------------------------------------------------------------------------

st.set_page_config(
    page_title="AES Encryption / Decryption",
    page_icon="🔒",
    layout="centered"
)

st.markdown(
    """
    <style>
    .stApp {
        background-color: #EAF2FB;
    }
    .main-title {
        background-color: #1E3A8A;
        color: white;
        padding: 18px;
        border-radius: 10px;
        text-align: center;
        font-size: 27px;
        font-weight: bold;
        margin-bottom: 22px;
    }
    div.stButton > button {
        border-radius: 7px;
        font-weight: bold;
        min-height: 42px;
    }
    </style>
    """,
    unsafe_allow_html=True
)

st.markdown(
    '<div class="main-title">🔒 AES Encryption Tool</div>',
    unsafe_allow_html=True
)

st.markdown("### Plaintext message")
message = st.text_area(
    "Enter the message you want to encrypt",
    height=120,
    placeholder="Type your message here..."
)

st.markdown("### Secret key (minimum 16 characters)")
password = st.text_input(
    "Enter your secret key",
    type="password",
    help="Your key must contain at least 16 characters."
)

characters = len(password)
bits = len(password.encode("utf-8")) * 8

if password:
    if characters >= MIN_KEY_LENGTH:
        st.success(f"{characters} characters | {bits} bits (OK)")
    else:
        st.error(
            f"{characters} characters | {bits} bits "
            f"({MIN_KEY_LENGTH - characters} more needed)"
        )
else:
    st.caption("0 characters | 0 bits")

if "ciphertext_result" not in st.session_state:
    st.session_state.ciphertext_result = ""

if "decrypted_result" not in st.session_state:
    st.session_state.decrypted_result = ""

if st.button("Encrypt", type="primary", use_container_width=True):
    if len(password) < MIN_KEY_LENGTH:
        st.error("The key must be at least 16 characters (128 bits).")
    elif message == "":
        st.error("Please enter a message to encrypt.")
    else:
        st.session_state.ciphertext_result = encrypt(message, password)
        st.session_state.decrypted_result = ""
        st.success("Message encrypted successfully.")

st.markdown("### Ciphertext")
ciphertext_input = st.text_area(
    "Encrypted message",
    value=st.session_state.ciphertext_result,
    height=130,
    placeholder="The encrypted message will appear here. You can also paste ciphertext here.",
    key="ciphertext_input"
)

# Keep the latest text in session state so a pasted ciphertext can be decrypted.
st.session_state.ciphertext_result = ciphertext_input

if st.button("Decrypt", use_container_width=True):
    if len(password) < MIN_KEY_LENGTH:
        st.error("The key must be at least 16 characters (128 bits).")
    elif ciphertext_input.strip() == "":
        st.error("Please enter ciphertext to decrypt.")
    else:
        try:
            st.session_state.decrypted_result = decrypt(ciphertext_input.strip(), password)
            st.success("Message decrypted successfully.")
        except Exception:
            st.session_state.decrypted_result = ""
            st.error("Decryption failed. Wrong key, or the ciphertext is invalid.")

st.markdown("### Decrypted message")
st.text_area(
    "Original message",
    value=st.session_state.decrypted_result,
    height=120,
    disabled=True,
    placeholder="The original message will appear here."
)

st.caption("AES Encryption / Decryption Coursework")
