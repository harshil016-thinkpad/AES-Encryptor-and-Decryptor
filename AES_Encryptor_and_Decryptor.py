"""
Simple AES Encryption / Decryption with a Blue-Themed GUI
----------------------------------------------------------
Install the library first:   pip install pycryptodome
Run the program:             python aes_gui.py
"""

import base64                                  # turns binary data into text (and back)
import tkinter as tk                           # the GUI library that comes with Python
from tkinter import messagebox                 # pop-up windows for errors

from Crypto.Cipher import AES                  # the AES cipher itself
from Crypto.Protocol.KDF import PBKDF2         # turns a typed key into a proper AES key
from Crypto.Random import get_random_bytes     # secure random numbers (for the salt)


# ---------------------------------------------------------------------------
# THEME: all colours and fonts in one place, so they are easy to change
# ---------------------------------------------------------------------------

BG          = "#EAF2FB"    # window background (very light blue)
HEADER_BG   = "#1E3A8A"    # top banner (deep navy blue)
TEXT_DARK   = "#0F2A5C"    # label text (dark blue)
BORDER      = "#93B5E8"    # border around the input boxes (soft blue)
FOCUS       = "#2563EB"    # border colour when a box is selected (bright blue)
BTN_ENCRYPT = "#2563EB"    # Encrypt button (royal blue)
BTN_DECRYPT = "#0284C7"    # Decrypt button (sky blue)
BTN_SHOW    = "#475569"    # Show/Hide key button (slate blue-grey)
BTN_HOVER   = "#1E40AF"    # button colour when the mouse is over it (dark blue)
OK_COLOUR   = "#15803D"    # key counter colour when the key is long enough (green)
BAD_COLOUR  = "#B91C1C"    # key counter colour when the key is too short (red)

FONT_BODY   = ("Segoe UI", 10)
FONT_BOLD   = ("Segoe UI", 10, "bold")
FONT_TITLE  = ("Segoe UI", 16, "bold")
FONT_MONO   = ("Consolas", 10)

MIN_KEY_LENGTH = 16        # minimum number of characters (16 characters = 128 bits)


# ---------------------------------------------------------------------------
# PART 1: ENCRYPTION LOGIC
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
# PART 2: BUTTON ACTIONS (connect the GUI to the logic above)
# ---------------------------------------------------------------------------

def check_key():
    """Read the key box and make sure it is at least 16 characters (128 bits).

    Returns the key, or None if it is too short.
    """
    key = key_entry.get()
    if len(key) < MIN_KEY_LENGTH:
        messagebox.showerror("Invalid key", "The key must be at least 16 characters (128 bits).")
        return None
    return key


def toggle_key():
    """Runs when the user clicks 'Show' / 'Hide'.

    Switches the key box between hidden (*) and visible text.
    """
    if key_entry.cget("show") == "*":                # key is currently hidden
        key_entry.config(show="")                    # show the real characters
        show_button.config(text="Hide")
    else:                                            # key is currently visible
        key_entry.config(show="*")                   # hide it again
        show_button.config(text="Show")


def update_counter(*args):
    """Runs every time the key box changes. Updates the character and bit count.

    Bits are counted from the key's bytes (8 bits per byte). For normal
    English letters, numbers and symbols this is simply characters x 8.
    """
    key = key_var.get()
    characters = len(key)
    bits = len(key.encode("utf-8")) * 8

    if characters >= MIN_KEY_LENGTH:
        status = "OK"
        colour = OK_COLOUR
    else:
        status = f"{MIN_KEY_LENGTH - characters} more needed"
        colour = BAD_COLOUR

    counter_label.config(text=f"{characters} characters  |  {bits} bits  ({status})",
                         fg=colour)


def on_encrypt():
    """Runs when the user clicks 'Encrypt'.

    Reads the plaintext and key, encrypts, and shows the ciphertext.
    """
    key = check_key()
    if key is None:
        return
    message = plain_box.get("1.0", "end-1c")         # get all text from the box
    if message == "":
        messagebox.showerror("Error", "Please enter a message to encrypt.")
        return

    cipher_box.delete("1.0", "end")                  # clear the old ciphertext
    cipher_box.insert("1.0", encrypt(message, key))  # show the new ciphertext
    result_box.delete("1.0", "end")                  # clear the old decrypted result


def on_decrypt():
    """Runs when the user clicks 'Decrypt'.

    Reads the ciphertext and key, decrypts, and shows the original message.
    """
    key = check_key()
    if key is None:
        return
    ciphertext = cipher_box.get("1.0", "end-1c").strip()
    try:
        original = decrypt(ciphertext, key)
    except Exception:
        # Wrong key, or the ciphertext was changed/damaged
        messagebox.showerror("Decryption failed", "Wrong key, or the ciphertext is invalid.")
        return

    result_box.delete("1.0", "end")
    result_box.insert("1.0", original)               # show the original message


# ---------------------------------------------------------------------------
# PART 3: THE GRAPHICAL INTERFACE (with the blue theme)
# ---------------------------------------------------------------------------

def make_label(text):
    """Create a small dark-blue heading above an input box."""
    return tk.Label(window, text=text, bg=BG, fg=TEXT_DARK, font=FONT_BOLD)


def make_textbox():
    """Create a white text box with a soft blue border that turns bright blue when selected."""
    return tk.Text(window, height=4, font=FONT_MONO, relief="flat", bd=0,
                   highlightthickness=2, highlightbackground=BORDER,
                   highlightcolor=FOCUS, padx=8, pady=6)


def make_button(text, colour, command, parent=None, padx=30, pady=8):
    """Create a flat coloured button that gets darker when the mouse hovers over it."""
    button = tk.Button(parent or window, text=text, command=command, bg=colour, fg="white",
                       activebackground=BTN_HOVER, activeforeground="white",
                       font=FONT_BOLD, relief="flat", bd=0, cursor="hand2",
                       padx=padx, pady=pady)
    button.bind("<Enter>", lambda e: button.config(bg=BTN_HOVER))   # mouse over
    button.bind("<Leave>", lambda e: button.config(bg=colour))      # mouse away
    return button


window = tk.Tk()                                     # create the main window
window.title("AES Encryption / Decryption")
window.geometry("620x740")
window.configure(bg=BG)

# Top banner with the title
banner = tk.Frame(window, bg=HEADER_BG)
banner.pack(fill="x")
tk.Label(banner, text="🔒  AES Encryption Tool", bg=HEADER_BG, fg="white",
         font=FONT_TITLE, pady=14).pack()

# Plaintext input
make_label("Plaintext message").pack(anchor="w", padx=20, pady=(16, 4))
plain_box = make_textbox()
plain_box.pack(fill="x", padx=20)

# Secret key input (entry box + Show/Hide button side by side)
make_label("Secret key (minimum 16 characters)").pack(anchor="w", padx=20, pady=(14, 4))

key_row = tk.Frame(window, bg=BG)                    # holds the key box and the Show button
key_row.pack(fill="x", padx=20)

key_var = tk.StringVar()                             # tracks what is typed in the key box
key_var.trace_add("write", update_counter)           # call update_counter on every change

key_entry = tk.Entry(key_row, textvariable=key_var, show="*", font=FONT_BODY,
                     relief="flat", bd=0, highlightthickness=2,
                     highlightbackground=BORDER, highlightcolor=FOCUS)
key_entry.pack(side="left", fill="x", expand=True, ipady=6)   # show="*" hides the key

show_button = make_button("Show", BTN_SHOW, toggle_key, parent=key_row, padx=14, pady=4)
show_button.pack(side="left", fill="y", padx=(8, 0))

# Live counter under the key box
counter_label = tk.Label(window, text="", bg=BG, font=FONT_BODY)
counter_label.pack(anchor="w", padx=20, pady=(4, 0))
update_counter()                                     # show "0 characters | 0 bits" at start

make_button("Encrypt", BTN_ENCRYPT, on_encrypt).pack(pady=14)

# Ciphertext output
make_label("Ciphertext").pack(anchor="w", padx=20, pady=(0, 4))
cipher_box = make_textbox()
cipher_box.pack(fill="x", padx=20)

make_button("Decrypt", BTN_DECRYPT, on_decrypt).pack(pady=14)

# Decrypted output
make_label("Decrypted message").pack(anchor="w", padx=20, pady=(0, 4))
result_box = make_textbox()
result_box.pack(fill="x", padx=20)

window.mainloop()                                    # keep the window open and wait for clicks
