import base64
import binascii

import streamlit as st
from Crypto.Cipher import AES
from Crypto.Protocol.KDF import PBKDF2
from Crypto.Random import get_random_bytes


# ---------------------------------------------------------------------
# AES encryption settings
# ---------------------------------------------------------------------
MIN_KEY_LENGTH = 16
SALT_SIZE = 16
NONCE_SIZE = 16
TAG_SIZE = 16
PBKDF2_ITERATIONS = 100_000
AES_KEY_SIZE = 32  # 32 bytes = 256-bit AES key


def make_key(password: str, salt: bytes) -> bytes:
    """Derive a 256-bit AES key from the user's password and a random salt."""
    return PBKDF2(
        password.encode("utf-8"),
        salt,
        dkLen=AES_KEY_SIZE,
        count=PBKDF2_ITERATIONS,
    )


def encrypt(plaintext: str, password: str) -> str:
    """Encrypt text with AES-GCM and return a Base64-encoded package."""
    salt = get_random_bytes(SALT_SIZE)
    key = make_key(password, salt)

    cipher = AES.new(key, AES.MODE_GCM)
    ciphertext, tag = cipher.encrypt_and_digest(plaintext.encode("utf-8"))

    # Store the salt, nonce, authentication tag and ciphertext together.
    package = salt + cipher.nonce + tag + ciphertext
    return base64.b64encode(package).decode("ascii")


def decrypt(ciphertext_b64: str, password: str) -> str:
    """Verify and decrypt a Base64-encoded AES-GCM package."""
    try:
        package = base64.b64decode(ciphertext_b64.strip(), validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("The ciphertext is not valid Base64 text.") from exc

    minimum_size = SALT_SIZE + NONCE_SIZE + TAG_SIZE
    if len(package) < minimum_size:
        raise ValueError("The ciphertext is incomplete or invalid.")

    salt = package[:SALT_SIZE]
    nonce = package[SALT_SIZE:SALT_SIZE + NONCE_SIZE]
    tag = package[SALT_SIZE + NONCE_SIZE:SALT_SIZE + NONCE_SIZE + TAG_SIZE]
    ciphertext = package[minimum_size:]

    key = make_key(password, salt)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    plaintext = cipher.decrypt_and_verify(ciphertext, tag)
    return plaintext.decode("utf-8")


# ---------------------------------------------------------------------
# Streamlit page configuration and styling
# ---------------------------------------------------------------------
st.set_page_config(
    page_title="AES Encryption & Decryption",
    page_icon="🔐",
    layout="centered",
)

st.markdown(
    """
    <style>
        .stApp {
            background: linear-gradient(180deg, #eef5ff 0%, #f8fbff 55%, #ffffff 100%);
        }
        .main-title {
            color: #173b83;
            font-size: 2rem;
            font-weight: 750;
            margin-bottom: 0.2rem;
        }
        .subtitle {
            color: #526782;
            margin-bottom: 1.2rem;
        }
        div.stButton > button {
            border-radius: 9px;
            font-weight: 650;
            min-height: 2.7rem;
        }
        .info-note {
            background: #e8f1ff;
            border-left: 4px solid #2563eb;
            padding: 0.8rem 1rem;
            border-radius: 6px;
            color: #173b83;
        }
    </style>
    """,
    unsafe_allow_html=True,
)

st.markdown('<div class="main-title">🔐 AES Encryption Tool</div>', unsafe_allow_html=True)
st.markdown(
    '<div class="subtitle">Securely encrypt a message and decrypt it again using a secret key.</div>',
    unsafe_allow_html=True,
)

st.info(
    "This application uses AES-256 in GCM mode. The secret key you enter is "
    "processed with PBKDF2 to derive the AES key."
)

# Keep generated ciphertext available between Streamlit reruns.
if "ciphertext" not in st.session_state:
    st.session_state.ciphertext = ""
if "ciphertext_area" not in st.session_state:
    st.session_state.ciphertext_area = ""
if "decrypted_message" not in st.session_state:
    st.session_state.decrypted_message = ""

st.subheader("1. Enter your message")
plaintext = st.text_area(
    "Plaintext message",
    height=130,
    placeholder="Type the message you want to encrypt...",
    key="plaintext_input",
)

st.subheader("2. Enter your secret key")
password = st.text_input(
    "Secret key (minimum 16 characters)",
    type="password",
    help="Use at least 16 characters. The key is not stored by this application.",
)

if password:
    character_count = len(password)
    byte_count = len(password.encode("utf-8"))
    bit_count = byte_count * 8
    if character_count >= MIN_KEY_LENGTH:
        st.success(f"{character_count} characters | {bit_count} UTF-8 bits — key length accepted.")
    else:
        st.warning(
            f"{character_count} characters | {bit_count} UTF-8 bits — "
            f"{MIN_KEY_LENGTH - character_count} more characters needed."
        )
else:
    st.caption("Enter a secret key containing at least 16 characters.")

encrypt_col, decrypt_col = st.columns(2)

with encrypt_col:
    encrypt_clicked = st.button("🔒 Encrypt message", type="primary", use_container_width=True)

with decrypt_col:
    decrypt_clicked = st.button("🔓 Decrypt ciphertext", use_container_width=True)

if encrypt_clicked:
    if len(password) < MIN_KEY_LENGTH:
        st.error("The secret key must contain at least 16 characters.")
    elif not plaintext:
        st.error("Please enter a message to encrypt.")
    else:
        try:
            generated_ciphertext = encrypt(plaintext, password)
            st.session_state.ciphertext = generated_ciphertext
            # Update the widget state before the ciphertext text area is created.
            st.session_state.ciphertext_area = generated_ciphertext
            st.session_state.decrypted_message = ""
            st.success("Encryption completed successfully.")
        except Exception as exc:
            st.error(f"Encryption failed: {exc}")

st.subheader("3. Ciphertext")
ciphertext_input = st.text_area(
    "Encrypted message (Base64)",
    height=150,
    placeholder="Your encrypted message will appear here. You can also paste ciphertext here.",
    key="ciphertext_area",
)

# Keep the app's ciphertext value synchronized with the editable text area.
st.session_state.ciphertext = ciphertext_input

if st.session_state.ciphertext:
    st.download_button(
        "⬇️ Download ciphertext",
        data=st.session_state.ciphertext,
        file_name="aes_ciphertext.txt",
        mime="text/plain",
    )

if decrypt_clicked:
    if len(password) < MIN_KEY_LENGTH:
        st.error("The secret key must contain at least 16 characters.")
    elif not ciphertext_input.strip():
        st.error("Please enter or generate ciphertext before decrypting.")
    else:
        try:
            st.session_state.decrypted_message = decrypt(ciphertext_input, password)
            st.success("Decryption and authentication completed successfully.")
        except (ValueError, UnicodeDecodeError, KeyError):
            st.session_state.decrypted_message = ""
            st.error("Decryption failed. Check the secret key and ciphertext; it may be incorrect or modified.")
        except Exception:
            st.session_state.decrypted_message = ""
            st.error("Decryption failed. Check the secret key and ciphertext.")

st.subheader("4. Decrypted message")
st.text_area(
    "Original plaintext",
    value=st.session_state.decrypted_message,
    height=130,
    disabled=True,
    placeholder="The recovered original message will appear here.",
)

st.divider()
st.markdown(
    """
    **How it works**
    1. A random salt is generated for each encryption.
    2. PBKDF2 derives a 256-bit AES key from the secret key and salt.
    3. AES-GCM encrypts the message and creates an authentication tag.
    4. The salt, nonce, tag and ciphertext are combined and Base64-encoded.
    5. During decryption, AES-GCM verifies the tag before returning the original message.

    **Important:** Keep your secret key private. You need the same key to decrypt the ciphertext.
    """
)
st.caption("Coursework demonstration • AES-256-GCM • PBKDF2")
