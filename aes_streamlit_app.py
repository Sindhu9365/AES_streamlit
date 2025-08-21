import streamlit as st
import os
import base64
import time
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag

# ---------------- Page config ----------------
st.set_page_config(
    page_title="🔐 AES Encryption Suite",
    page_icon="🔐",
    layout="wide",
    initial_sidebar_state="expanded"
)

# ---------------- Helpers ----------------
def b64encode(b: bytes) -> str:
    return base64.b64encode(b).decode("utf-8")

def b64decode(s: str) -> bytes:
    return base64.b64decode(s.encode("utf-8"))

def gen_key(bits: int) -> bytes:
    return os.urandom(bits // 8)

def aesgcm_encrypt(key: bytes, plaintext: bytes, aad: bytes = b""):
    nonce = os.urandom(12)  # 96-bit nonce for GCM
    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce, plaintext, aad)  # ciphertext || tag
    return nonce, ciphertext

def aesgcm_decrypt(key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes = b""):
    aesgcm = AESGCM(key)
    return aesgcm.decrypt(nonce, ciphertext, aad)

# ---------------- Session state ----------------
if "key" not in st.session_state:
    st.session_state.key = None
if "nonce" not in st.session_state:
    st.session_state.nonce = None
if "mode_bits" not in st.session_state:
    st.session_state.mode_bits = 256
if "last_cipher_b64" not in st.session_state:
    st.session_state.last_cipher_b64 = ""

# ---------------- Sidebar ----------------
st.sidebar.header("⚙️ Settings")

st.session_state.mode_bits = st.sidebar.selectbox(
    "AES Key Size (bits)",
    options=[128, 192, 256],
    index=2
)

if st.sidebar.button("🎲 Generate New Key"):
    st.session_state.key = gen_key(st.session_state.mode_bits)
    st.session_state.nonce = None
    st.sidebar.success(f"Generated AES-{st.session_state.mode_bits} key.")

with st.sidebar.expander("🔑 Key / Nonce Management", expanded=False):
    # Download current key+nonce
    if st.session_state.key is not None and st.session_state.nonce is not None:
        bundle = b64encode(st.session_state.key) + "\n" + b64encode(st.session_state.nonce)
        st.download_button(
            "⬇️ Download Key+Nonce (.key)",
            data=bundle.encode("utf-8"),
            file_name="aes_key_nonce.key",
            mime="text/plain"
        )
    else:
        st.caption("Generate a key and run one encryption to create a nonce, then you can download both.")

    # Upload to load key+nonce
    up = st.file_uploader("📂 Load Key+Nonce (.key or .txt)", type=["key", "txt"])
    if up is not None:
        try:
            txt = up.read().decode("utf-8").strip().splitlines()
            key_b64 = txt[0].strip()
            nonce_b64 = txt[1].strip()
            st.session_state.key = b64decode(key_b64)
            st.session_state.nonce = b64decode(nonce_b64)
            st.success("Loaded key and nonce successfully.")
        except Exception as e:
            st.error(f"Failed to load key/nonce: {e}")

with st.sidebar.expander("🔍 Inspect Current State", expanded=False):
    if st.session_state.key is None:
        st.write("No key yet.")
    else:
        st.code(f"Key (Base64): {b64encode(st.session_state.key)}", language="text")
        st.write(f"Key Size: {len(st.session_state.key)*8} bits")
    if st.session_state.nonce is None:
        st.write("No nonce yet.")
    else:
        st.code(f"Nonce (Base64): {b64encode(st.session_state.nonce)}", language="text")
        st.write(f"Nonce Size: {len(st.session_state.nonce)*8} bits")

# ---------------- Main UI ----------------
st.title("🔐 AES Encryption Suite (GCM)")
st.caption("AES-GCM provides confidentiality **and** integrity via an authentication tag.")

col_left, col_right = st.columns(2)

with col_left:
    st.subheader("📝 Input")
    text_in = st.text_area("Plaintext (for Encrypt) **or** Ciphertext Base64 (for Decrypt):", height=180)
    aad_in = st.text_input("🏷️ Additional Authenticated Data (AAD, optional)")
    aad_bytes = aad_in.encode("utf-8") if aad_in else b""

    c1, c2 = st.columns(2)
    with c1:
        if st.button("🔒 Encrypt"):
            if not text_in.strip():
                st.error("Please enter plaintext to encrypt.")
            else:
                if st.session_state.key is None:
                    st.session_state.key = gen_key(st.session_state.mode_bits)

                start = time.time()
                nonce, ct = aesgcm_encrypt(st.session_state.key, text_in.encode("utf-8"), aad_bytes)
                end = time.time()

                st.session_state.nonce = nonce
                ct_b64 = b64encode(ct)
                st.session_state.last_cipher_b64 = ct_b64

                st.success("✅ Encryption successful.")
                st.code(ct_b64, language="text")

                with st.expander("📊 Encryption Stats"):
                    st.write(f"Plaintext size: {len(text_in.encode('utf-8'))} bytes")
                    st.write(f"Ciphertext size (incl. tag): {len(ct)} bytes")
                    st.write(f"Key size: {len(st.session_state.key)*8} bits")
                    st.write(f"Nonce size: {len(nonce)*8} bits")
                    st.write(f"Time taken: {(end-start)*1000:.2f} ms")

    with c2:
        if st.button("🔓 Decrypt"):
            if not text_in.strip():
                st.error("Please paste ciphertext (Base64) to decrypt.")
            elif st.session_state.key is None or st.session_state.nonce is None:
                st.error("No key/nonce available. Generate/load key and have a nonce from encryption.")
            else:
                try:
                    ct = b64decode(text_in.strip())
                    start = time.time()
                    pt = aesgcm_decrypt(st.session_state.key, st.session_state.nonce, ct, aad_bytes)
                    end = time.time()
                    st.success("✅ Decryption successful.")
                    st.info(pt.decode("utf-8"))
                    with st.expander("📊 Decryption Stats"):
                        st.write(f"Ciphertext size (incl. tag): {len(ct)} bytes")
                        st.write(f"Plaintext size: {len(pt)} bytes")
                        st.write(f"Key size: {len(st.session_state.key)*8} bits")
                        st.write(f"Nonce size: {len(st.session_state.nonce)*8} bits")
                        st.write(f"Time taken: {(end-start)*1000:.2f} ms")
                except InvalidTag:
                    st.error("❌ Authentication failed. Wrong key/nonce/AAD, or data was tampered.")
                except Exception as e:
                    st.error(f"❌ Decryption failed: {e}")

with col_right:
    st.subheader("📦 Quick Actions")
    if st.session_state.last_cipher_b64:
        st.code(f"Last Ciphertext (Base64):\n{st.session_state.last_cipher_b64}", language="text")

    st.markdown("---")
    st.markdown("### 💡 Tips")
    st.markdown("- Always keep **key** and **nonce** safe if you want to decrypt later.")
    st.markdown("- AAD must be **identical** on encrypt and decrypt; otherwise decryption will fail.")
    st.markdown("- Use **AES-256** for maximum strength unless your guide specifies otherwise.")
    st.markdown("- Streamlit runs in your browser; do **not** close the terminal while using it.")
