import base64
import hashlib
import hmac
import html
import json
import math
import secrets
import string
import time

import streamlit as st

st.set_page_config(page_title="VaultKey", page_icon="🔐", layout="centered", initial_sidebar_state="collapsed")

CATEGORIES = ["Accounts", "Banking", "Email", "Work", "Others"]
CAT_ICONS = {"Accounts": "🔑", "Banking": "🏦", "Email": "📧", "Work": "💻", "Others": "📁"}
SYMBOLS = "!@#$%^&*()-_=+"


# ---------------------------------------------------------------- security helpers
class InvalidToken(Exception):
    pass


class Fernet:
    """Authenticated encryption using only the standard library (HMAC-SHA256)."""

    def __init__(self, key):
        key = key.encode() if isinstance(key, str) else key
        self.enc = hmac.new(key, b"encrypt", hashlib.sha256).digest()
        self.mac = hmac.new(key, b"authenticate", hashlib.sha256).digest()

    @staticmethod
    def generate_key() -> bytes:
        return base64.urlsafe_b64encode(secrets.token_bytes(32))

    def _xor(self, nonce: bytes, data: bytes) -> bytes:
        stream = b"".join(
            hmac.new(self.enc, nonce + i.to_bytes(8, "big"), hashlib.sha256).digest()
            for i in range((len(data) + 31) // 32)
        )
        return bytes(a ^ b for a, b in zip(data, stream))

    def encrypt(self, data: bytes) -> bytes:
        nonce = secrets.token_bytes(16)
        body = nonce + self._xor(nonce, data)
        return base64.urlsafe_b64encode(body + hmac.new(self.mac, body, hashlib.sha256).digest())

    def decrypt(self, token: bytes) -> bytes:
        try:
            raw = base64.urlsafe_b64decode(token)
        except ValueError:
            raise InvalidToken
        body, tag = raw[:-32], raw[-32:]
        if len(body) < 16 or not hmac.compare_digest(tag, hmac.new(self.mac, body, hashlib.sha256).digest()):
            raise InvalidToken
        return self._xor(body[:16], body[16:])


def derive_key(secret: str, salt: str) -> bytes:
    raw = hashlib.pbkdf2_hmac("sha256", secret.encode(), salt.encode(), 600_000)
    return base64.urlsafe_b64encode(raw)


def wrap_key(dek: str, secret: str) -> dict:
    """Encrypt the vault key with a PIN or recovery key."""
    salt = secrets.token_hex(16)
    return {"salt": salt, "key": Fernet(derive_key(secret, salt)).encrypt(dek.encode()).decode()}


def unwrap_key(record: dict, secret: str):
    """Return the vault key, or None if the PIN / recovery key is wrong."""
    try:
        return Fernet(derive_key(secret, record["salt"])).decrypt(record["key"].encode()).decode()
    except InvalidToken:
        return None


def generate_recovery_key() -> str:
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    chunks = ["".join(secrets.choice(alphabet) for _ in range(4)) for _ in range(3)]
    return "VK-" + "-".join(chunks)


def normalize_recovery_key(raw: str) -> str:
    return raw.strip().upper().replace(" ", "")


def generate_password(length=16, up=True, num=True, sym=True) -> str:
    groups = [string.ascii_lowercase]
    if up:
        groups.append(string.ascii_uppercase)
    if num:
        groups.append(string.digits)
    if sym:
        groups.append(SYMBOLS)
    chars = [secrets.choice(g) for g in groups]  # at least one from each selected group
    pool = "".join(groups)
    chars += [secrets.choice(pool) for _ in range(length - len(chars))]
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def strength(pw: str):
    score = sum([
        len(pw) >= 8,
        len(pw) >= 14,
        any(c.islower() for c in pw) and any(c.isupper() for c in pw),
        any(c.isdigit() for c in pw),
        any(not c.isalnum() for c in pw),
    ])
    if len(pw) < 8:
        score = min(score, 1)
    label = ["Very weak", "Weak", "Fair", "Good", "Strong", "Excellent"][score]
    return score / 5, label


def esc(text: str) -> str:
    return html.escape(text).replace("$", "&#36;")


# ---------------------------------------------------------------- state
def init_state():
    defaults = {
        "theme": "dark",
        "entries": [],
        "disk": None,  # encrypted vault mirrored to the browser; None until loaded
        "dek": None,  # vault key, kept only while unlocked
        "pin_wrap": None,
        "rec_wrap": None,
        "is_locked": True,
        "pin_input": "",
        "first_pin": None,
        "pin_error": "",
        "recovery_mode": False,
        "failed_attempts": 0,
        "lockout_until": 0.0,
        "rec_failed": 0,
        "pending_recovery_key": None,
        "clip_reminder": True,
        "shown_ids": set(),
        "copy_id": None,
        "edit_id": None,
        "delete_confirm_id": None,
        "gen_pass": generate_password(),
        "new_pass": generate_password(),
        "flash": None,
    }
    for key, value in defaults.items():
        if key not in st.session_state:
            st.session_state[key] = value


init_state()


# ---------------------------------------------------------------- browser storage (encrypted)
STORAGE_JS = """
export default function ({ data, setStateValue }) {
  const KEY = "vaultkey_vault_v1";
  try {
    const saved = window.localStorage.getItem(KEY) || "";
    if (data.blob === null) {
      setStateValue("stored", saved);
    } else if (data.blob) {
      let oldRev = 0;
      try { oldRev = JSON.parse(saved).rev || 0; } catch (e) {}
      if (JSON.parse(data.blob).rev > oldRev) window.localStorage.setItem(KEY, data.blob);
    }
  } catch (e) {
    setStateValue("error", true);
    if (data.blob === null) setStateValue("stored", "");
  }
}
"""
browser_storage = st.components.v2.component("vaultkey_storage", js=STORAGE_JS)


def sync_storage():
    result = browser_storage(key="storage", data={"blob": st.session_state.disk},
                             on_stored_change=lambda: None, on_error_change=lambda: None)
    if result.error:
        st.error("This browser is blocking storage, so passwords will not be saved. Try a normal (not private) window.")
    if st.session_state.disk is None and result.stored is not None:
        st.session_state.disk = result.stored
        st.rerun()


def parse_vault(text):
    """Return the saved vault as a dict, or None if there is none or it is invalid."""
    try:
        vault = json.loads(text)
        if all(k in vault for k in ("rev", "pin", "rec", "data")):
            return vault
    except (ValueError, TypeError):
        pass
    return None


def next_rev() -> int:
    old = parse_vault(st.session_state.disk)
    return max(int(time.time() * 1000), (old["rev"] + 1) if old else 0)


def save():
    ss = st.session_state
    data = Fernet(ss.dek.encode()).encrypt(json.dumps(ss.entries).encode()).decode()
    ss.disk = json.dumps({"rev": next_rev(), "pin": ss.pin_wrap, "rec": ss.rec_wrap, "data": data})


def unlock(vault, dek):
    ss = st.session_state
    ss.entries = json.loads(Fernet(dek.encode()).decrypt(vault["data"].encode()))
    ss.dek, ss.pin_wrap, ss.rec_wrap = dek, vault["pin"], vault["rec"]
    ss.failed_attempts = 0
    ss.is_locked = False


def lock_vault():
    st.session_state.entries = []
    st.session_state.dek = None
    st.session_state.shown_ids = set()
    st.session_state.copy_id = None
    st.session_state.edit_id = None
    st.session_state.delete_confirm_id = None
    st.session_state.pending_recovery_key = None
    st.session_state.is_locked = True
    st.session_state.pin_input = ""


# ---------------------------------------------------------------- 3D theme (pure CSS)
CSS = """
.stApp { background: radial-gradient(1200px 700px at 50% -10%, var(--glow), transparent 70%), var(--bg); color: var(--text); }
header[data-testid="stHeader"] { background: transparent; }
[data-testid="stMainBlockContainer"] { position: relative; z-index: 1; padding-top: 3rem; }
.stApp h1, .stApp h2, .stApp h3, .stApp p, .stApp label, .stApp summary { color: var(--text); }

.scene { position: fixed; inset: 0; overflow: hidden; pointer-events: none; z-index: 0; perspective: 800px; }
.floor { position: absolute; left: -50%; width: 200%; bottom: -12vh; height: 55vh; transform-origin: 50% 100%;
  transform: rotateX(68deg); opacity: .35; animation: grid 3s linear infinite;
  background-image: linear-gradient(var(--primary) 1px, transparent 1px), linear-gradient(90deg, var(--primary) 1px, transparent 1px);
  background-size: 60px 60px; -webkit-mask-image: linear-gradient(transparent, #000); mask-image: linear-gradient(transparent, #000); }
@keyframes grid { to { background-position: 0 60px, 0 0; } }
.floater { position: absolute; width: var(--s); height: var(--s); perspective: 500px; animation: bob var(--t) ease-in-out infinite alternate; }
@keyframes bob { from { transform: translateY(-30px); } to { transform: translateY(40px); } }
.cube { width: 100%; height: 100%; position: relative; transform-style: preserve-3d; animation: spin var(--t) linear infinite; }
.face { position: absolute; inset: 0; display: flex; align-items: center; justify-content: center; border-radius: 12%;
  border: 1.5px solid var(--primary); background: rgba(139, 92, 246, .12); box-shadow: inset 0 0 18px rgba(139, 92, 246, .45); }
.face:nth-child(1) { transform: translateZ(calc(var(--s) / 2)); }
.face:nth-child(2) { transform: rotateY(180deg) translateZ(calc(var(--s) / 2)); }
.face:nth-child(3) { transform: rotateY(90deg) translateZ(calc(var(--s) / 2)); }
.face:nth-child(4) { transform: rotateY(-90deg) translateZ(calc(var(--s) / 2)); }
.face:nth-child(5) { transform: rotateX(90deg) translateZ(calc(var(--s) / 2)); }
.face:nth-child(6) { transform: rotateX(-90deg) translateZ(calc(var(--s) / 2)); }
@keyframes spin { from { transform: rotateX(0) rotateY(0); } to { transform: rotateX(360deg) rotateY(360deg); } }

.hero { --s: 84px; height: 190px; position: relative; display: flex; align-items: center; justify-content: center; perspective: 700px; }
.hero .core { width: var(--s); height: var(--s); --t: 12s; }
.hero .face { font-size: 34px; }
.ring { position: absolute; width: 180px; height: 180px; border-radius: 50%; border: 2px solid transparent;
  border-top-color: var(--primary); border-bottom-color: #22D3EE; animation: orbit 5s linear infinite; }
.ring.two { width: 150px; height: 150px; animation: orbit2 7s linear infinite; }
@keyframes orbit { from { transform: rotateX(72deg) rotateZ(0); } to { transform: rotateX(72deg) rotateZ(360deg); } }
@keyframes orbit2 { from { transform: rotateY(68deg) rotateZ(360deg); } to { transform: rotateY(68deg) rotateZ(0); } }

.brand { font-size: 2rem; font-weight: 800; white-space: nowrap; color: var(--text); text-shadow: 0 1px 0 #7C3AED, 0 2px 0 #6D28D9, 0 3px 0 #5B21B6, 0 8px 18px rgba(124,58,237,.55); }
.title { text-align: center; font-size: 1.5rem; font-weight: 800; color: var(--text); }
.sub { text-align: center; color: var(--subtext); margin: 4px 0 8px; }
.dots { text-align: center; margin: 12px 0 18px; }
.pin-dot { display: inline-block; width: 18px; height: 18px; margin: 0 10px; border-radius: 50%; border: 2px solid var(--primary); transition: all .25s; }
.pin-dot.filled { background: radial-gradient(circle at 30% 30%, #fff, var(--primary) 55%, #5B21B6); transform: scale(1.25); box-shadow: 0 0 14px var(--primary); }
.pin-dot.err { border-color: #EF4444; background: #EF4444; animation: shake .4s 2; }
@keyframes shake { 25% { transform: translateX(-6px); } 75% { transform: translateX(6px); } }

.stButton button, .stFormSubmitButton button { border-radius: 14px; font-weight: 700; color: var(--text); background: var(--surface);
  border: 1px solid var(--border); box-shadow: 0 5px 0 var(--edge), 0 10px 18px rgba(0,0,0,.22); transition: transform .12s, box-shadow .12s; }
.stButton button p, .stFormSubmitButton button p { color: inherit; }
.stButton button:hover, .stFormSubmitButton button:hover { transform: translateY(-2px); border-color: var(--primary); color: var(--primary);
  box-shadow: 0 7px 0 var(--edge), 0 14px 22px rgba(124,58,237,.35); }
.stButton button:active, .stFormSubmitButton button:active { transform: translateY(5px); box-shadow: 0 0 0 var(--edge); }
button[data-testid="stBaseButton-primary"], button[data-testid="stBaseButton-primaryFormSubmit"] {
  background: linear-gradient(135deg, #8B5CF6, #6D28D9); color: #fff; border: 0; }
button[data-testid="stBaseButton-primary"]:hover, button[data-testid="stBaseButton-primaryFormSubmit"]:hover { color: #fff; }

.st-key-keypad { max-width: 320px; margin: 0 auto; }
.st-key-keypad [data-testid="stHorizontalBlock"], .st-key-topbar [data-testid="stHorizontalBlock"] { flex-direction: row; flex-wrap: nowrap; }
.st-key-keypad [data-testid="stColumn"] { min-width: 0; flex: 1 1 0; }
.st-key-topbar [data-testid="stColumn"] { min-width: 0; }
.st-key-keypad button { height: 58px; font-size: 1.3rem; }

[data-testid="stExpander"] details, [data-testid="stForm"] { background: var(--surface); border: 1px solid var(--border); border-radius: 16px; }
.stApp input, div[data-baseweb="input"], div[data-baseweb="base-input"], div[data-baseweb="select"] > div, .stSelectbox [role="group"] {
  background: var(--field) !important; color: var(--text) !important; -webkit-text-fill-color: var(--text); }
.stApp input::placeholder { -webkit-text-fill-color: var(--subtext); }
.stApp button[data-testid="stTab"] p, .stApp button[data-baseweb="tab"] p { font-weight: 700; }
[data-testid="stExpander"] summary { background: var(--surface) !important; border-radius: 16px; }
[data-testid="stExpander"] summary p, [data-testid="stExpander"] summary span { color: var(--text) !important; }
[data-testid="stCode"] pre, [data-testid="stCode"] code { background: var(--field); color: var(--text); }

.vault-card { background: linear-gradient(145deg, var(--surface), var(--field)); border: 1px solid var(--border); border-radius: 20px;
  padding: 18px 20px; margin: 8px 0 4px; box-shadow: 0 6px 0 var(--edge), 0 16px 30px rgba(0,0,0,.25);
  transition: transform .35s, box-shadow .35s; animation: flipin .7s ease backwards; }
.vault-card:hover { transform: perspective(700px) rotateX(7deg) rotateY(-5deg) translateY(-5px); box-shadow: 0 10px 0 var(--edge), 0 26px 40px rgba(124,58,237,.4); }
@keyframes flipin { from { opacity: 0; transform: perspective(700px) rotateX(-70deg); } }
.vault-title { font-size: 1.1rem; font-weight: 800; color: var(--text); overflow-wrap: anywhere; }
.vault-sub { font-size: .88rem; color: var(--subtext); overflow-wrap: anywhere; }
.vault-pass { font-family: monospace; margin-top: 8px; color: var(--primary); overflow-wrap: anywhere; }
.recovery-box { background: var(--surface); border: 2px dashed var(--primary); border-radius: 14px; padding: 16px; text-align: center;
  font-family: monospace; font-size: 1.25rem; font-weight: 700; color: var(--primary); margin: 10px 0; }

@media (prefers-reduced-motion: reduce) { .scene *, .hero *, .vault-card, .pin-dot { animation: none !important; } }
"""


def cube(content: str = "") -> str:
    return "<div class='cube'>" + f"<div class='face'>{content}</div>" * 6 + "</div>"


def apply_theme():
    if st.session_state.theme == "dark":
        v = dict(bg="#0B0914", glow="#2E1065", surface="#1A162B", field="#120F20", primary="#C4B5FD",
                 text="#F5F3FF", subtext="#B8B0D4", border="#3B3360", edge="#07050D")
    else:
        v = dict(bg="#F5F3FF", glow="#DDD6FE", surface="#FFFFFF", field="#F1EDFF", primary="#5B21B6",
                 text="#140B29", subtext="#4C4463", border="#D6CCF5", edge="#C4B5FD")
    root = ":root {" + "".join(f"--{k}:{val};" for k, val in v.items()) + "}"
    st.markdown(f"<style>{root}{CSS}</style>", unsafe_allow_html=True)

    # left %, top %, size px, speed s
    spots = [(4, 12, 46, 14), (88, 8, 34, 11), (10, 62, 28, 9), (82, 55, 58, 17),
             (93, 33, 22, 8), (2, 38, 20, 12), (74, 82, 30, 10), (20, 86, 40, 15)]
    floaters = "".join(
        f"<div class='floater' style='left:{x}%;top:{y}%;--s:{s}px;--t:{t}s'>{cube()}</div>" for x, y, s, t in spots
    )
    st.markdown(f"<div class='scene'><div class='floor'></div>{floaters}</div>", unsafe_allow_html=True)


def hero(icon: str):
    st.markdown(
        f"<div class='hero'><div class='ring'></div><div class='ring two'></div><div class='core'>{cube(icon)}</div></div>",
        unsafe_allow_html=True,
    )


def render_top_bar(show_lock=False):
    with st.container(key="topbar"):
        c1, c2, c3 = st.columns([6, 1, 1], vertical_alignment="center")
        c1.markdown("<div class='brand'>🔐 VaultKey</div>", unsafe_allow_html=True)
        if c2.button("☀️" if st.session_state.theme == "dark" else "🌙", key="theme_btn"):
            st.session_state.theme = "light" if st.session_state.theme == "dark" else "dark"
            st.rerun()
        if show_lock and c3.button("🔒", key="lock_btn"):
            lock_vault()
            st.rerun()


# ---------------------------------------------------------------- backup / restore
def restore_backup():
    ss = st.session_state
    file = ss.get("backup_file")
    if file is None:
        return
    vault = parse_vault(file.getvalue().decode("utf-8", errors="ignore"))
    if vault is None:
        ss.pin_error = "That file is not a VaultKey backup."
        return
    vault["rev"] = next_rev()
    ss.disk = json.dumps(vault)
    ss.first_pin = None
    ss.pin_error = ""
    lock_vault()


def erase_vault():
    ss = st.session_state
    ss.disk = json.dumps({"rev": next_rev()})
    ss.first_pin = None
    ss.pin_error = ""
    ss.erase_ok = False
    lock_vault()


def backup_restore():
    with st.expander("💾 Restore backup or reset"):
        st.file_uploader("Backup file", type="json", key="backup_file")
        st.button("Restore backup (replaces the vault in this browser)", on_click=restore_backup)
        if parse_vault(st.session_state.disk):
            sure = st.checkbox("I want to permanently delete the saved vault", key="erase_ok")
            st.button("Erase vault", disabled=not sure, on_click=erase_vault)


# ---------------------------------------------------------------- lock screen
def handle_digit(digit: str, is_creating: bool):
    ss = st.session_state
    if ss.lockout_until > time.time() or len(ss.pin_input) >= 4:
        return
    ss.pin_error = ""
    ss.pin_input += digit
    if len(ss.pin_input) < 4:
        return
    entered, ss.pin_input = ss.pin_input, ""

    if is_creating:
        if ss.first_pin is None:
            ss.first_pin = entered
        elif entered == ss.first_pin:
            if ss.recovery_mode:  # dek was recovered with the recovery key
                ss.pin_wrap = wrap_key(ss.dek, entered)
                save()
                unlock(parse_vault(ss.disk), ss.dek)
            else:
                ss.dek = Fernet.generate_key().decode()
                key = generate_recovery_key()
                ss.entries = []
                ss.pin_wrap, ss.rec_wrap = wrap_key(ss.dek, entered), wrap_key(ss.dek, key)
                ss.pending_recovery_key = key
                save()
                ss.is_locked = False
            ss.first_pin = None
            ss.recovery_mode = False
        else:
            ss.first_pin = None
            ss.pin_error = "PINs did not match. Try again."
        return

    vault = parse_vault(ss.disk)
    dek = unwrap_key(vault["pin"], entered)
    if dek:
        unlock(vault, dek)
    else:
        ss.failed_attempts += 1
        if ss.failed_attempts >= 5:
            ss.lockout_until = time.time() + 30
            ss.failed_attempts = 0
        else:
            ss.pin_error = f"Incorrect Master PIN ({ss.failed_attempts}/5)"


def pin_lock_screen():
    ss = st.session_state
    render_top_bar()
    vault = parse_vault(ss.disk)
    is_first_time = vault is None
    is_creating = is_first_time or ss.recovery_mode
    remaining = math.ceil(ss.lockout_until - time.time())
    is_locked_out = remaining > 0

    if is_creating:
        heading = "Set Master PIN" if ss.first_pin is None else "Confirm Master PIN"
        message = "Create a 4-digit Master PIN" if ss.first_pin is None else "Enter the same PIN again"
    else:
        heading, message = "Unlock Vault", "Enter your Master PIN to unlock"

    hero("🛡️" if is_creating else "🔒")
    st.markdown(f"<div class='title'>{heading}</div><div class='sub'>{message}</div>", unsafe_allow_html=True)
    if is_locked_out:
        st.error(f"Too many attempts. Locked for {remaining}s")
    elif ss.pin_error:
        st.error(ss.pin_error)

    err = "err" if (ss.pin_error or is_locked_out) else ""
    dots = "".join(f"<span class='pin-dot {'filled' if i < len(ss.pin_input) else ''} {err}'></span>" for i in range(4))
    st.markdown(f"<div class='dots'>{dots}</div>", unsafe_allow_html=True)

    with st.container(key="keypad"):
        for row in (["1", "2", "3"], ["4", "5", "6"], ["7", "8", "9"], ["", "0", "⌫"]):
            for col, label in zip(st.columns(3), row):
                if label and col.button(label, key=f"pad_{label}", width="stretch", disabled=is_locked_out):
                    if label == "⌫":
                        ss.pin_input = ss.pin_input[:-1]
                    else:
                        handle_digit(label, is_creating)
                    st.rerun()

    if ss.recovery_mode:
        if st.button("Cancel PIN reset", width="stretch"):
            ss.recovery_mode = False
            ss.first_pin = None
            lock_vault()
            st.rerun()
    elif not is_first_time:
        with st.expander("🔑 Forgot PIN? Use Recovery Key"):
            rec_in = st.text_input("Master Recovery Key", placeholder="VK-XXXX-XXXX-XXXX")
            if st.button("Verify Key", disabled=is_locked_out):
                dek = unwrap_key(vault["rec"], normalize_recovery_key(rec_in))
                if dek:
                    unlock(vault, dek)
                    ss.is_locked = True
                    ss.recovery_mode = True
                    ss.first_pin = None
                    ss.pin_input = ""
                    ss.pin_error = ""
                    ss.rec_failed = 0
                    ss.lockout_until = 0.0
                    st.rerun()
                else:
                    ss.rec_failed += 1
                    if ss.rec_failed >= 5:
                        ss.rec_failed = 0
                        ss.lockout_until = time.time() + 30
                        st.rerun()
                    st.error("Invalid Recovery Key. Access denied.")

    if not ss.recovery_mode:
        backup_restore()

    if is_locked_out:
        time.sleep(1)
        st.rerun()


# ---------------------------------------------------------------- vault
def add_entry():
    ss = st.session_state
    title, user, pw = ss.add_title.strip(), ss.add_user.strip(), ss.add_pass
    if not (title and user and pw):
        ss.flash = ("⚠️", "Please fill all required fields.")
        return
    ss.entries.insert(0, {
        "id": secrets.token_hex(8), "title": title, "username": user, "password": pw,
        "category": ss.add_cat, "favorite": ss.add_fav,
    })
    save()
    ss.flash = ("✅", "Entry saved!")
    ss.add_title = ss.add_user = ""
    ss.add_fav = False
    ss.new_pass = generate_password()
    ss.add_pass = ss.new_pass


def entry_card(item):
    ss = st.session_state
    eid = item["id"]
    is_shown = eid in ss.shown_ids
    icon = CAT_ICONS.get(item["category"], "🔑")
    star = " ⭐" if item["favorite"] else ""
    password = esc(item["password"]) if is_shown else "••••••••••••"
    st.markdown(
        f"<div class='vault-card'><div class='vault-title'>{icon} {esc(item['title'])}{star}</div>"
        f"<div class='vault-sub'>{esc(item['username'])} • {item['category']}</div>"
        f"<div class='vault-pass'>{password}</div></div>",
        unsafe_allow_html=True,
    )
    c1, c2, c3, c4 = st.columns(4)
    if c1.button("🙈 Hide" if is_shown else "👁️ Show", key=f"vis_{eid}", width="stretch"):
        ss.shown_ids ^= {eid}
        st.rerun()
    if c2.button("📋 Copy", key=f"cp_{eid}", width="stretch"):
        ss.copy_id = None if ss.copy_id == eid else eid
        st.rerun()
    if c3.button("✏️ Edit", key=f"ed_{eid}", width="stretch"):
        ss.edit_id = None if ss.edit_id == eid else eid
        st.rerun()
    if c4.button("🗑️ Delete", key=f"del_{eid}", width="stretch"):
        ss.delete_confirm_id = None if ss.delete_confirm_id == eid else eid
        st.rerun()

    if ss.copy_id == eid:
        st.code(item["password"], language=None)
        note = "Use the copy icon on the right of the box."
        if ss.clip_reminder:
            note += " Clear your clipboard after about 15 seconds."
        st.caption(note)

    if ss.delete_confirm_id == eid:
        if st.button("Confirm Delete", key=f"yes_{eid}", type="primary"):
            ss.entries = [x for x in ss.entries if x["id"] != eid]
            save()
            ss.delete_confirm_id = None
            ss.shown_ids.discard(eid)
            st.rerun()

    if ss.edit_id == eid:
        with st.form(f"edit_{eid}"):
            title = st.text_input("App / Service", value=item["title"])
            user = st.text_input("Username / Email", value=item["username"])
            pw = st.text_input("Password", value=item["password"], type="password")
            cat = st.selectbox("Category", CATEGORIES, index=CATEGORIES.index(item["category"]))
            fav = st.checkbox("Mark as Favorite", value=item["favorite"])
            if st.form_submit_button("Update Entry", type="primary"):
                if title.strip() and user.strip() and pw:
                    item.update(title=title.strip(), username=user.strip(), password=pw, category=cat, favorite=fav)
                    save()
                    ss.edit_id = None
                    st.rerun()
                else:
                    st.error("Fields cannot be empty.")


def vault_home():
    ss = st.session_state
    render_top_bar(show_lock=True)

    if ss.flash:
        st.toast(ss.flash[1], icon=ss.flash[0])
        ss.flash = None

    if ss.pending_recovery_key:
        st.warning("**Save your Master Recovery Key!** It will not be shown again.")
        st.markdown(f"<div class='recovery-box'>{ss.pending_recovery_key}</div>", unsafe_allow_html=True)
        if st.button("✅ I Have Saved It", type="primary"):
            ss.pending_recovery_key = None
            st.rerun()

    hero("🔐")
    tab_vault, tab_gen, tab_sec = st.tabs(["🛡️ Vault", "✨ Generator", "⚙️ Security"])

    with tab_vault:
        with st.expander("➕ Add New Credential"):
            if "add_pass" not in ss:
                ss.add_pass = ss.new_pass
            with st.form("add_entry_form"):
                st.text_input("App / Service *", placeholder="e.g. GitHub", key="add_title")
                st.text_input("Username / Email *", placeholder="user@example.com", key="add_user")
                st.text_input("Password *", key="add_pass")
                st.selectbox("Category", CATEGORIES, key="add_cat")
                st.checkbox("⭐ Mark as Favorite", key="add_fav")
                st.form_submit_button("Save Entry", type="primary", width="stretch", on_click=add_entry)

        query = st.text_input("Search", placeholder="🔍 Search accounts or categories...", label_visibility="collapsed").lower()
        found = [e for e in ss.entries if any(query in e[f].lower() for f in ("title", "username", "category"))]
        found.sort(key=lambda e: not e["favorite"])  # favourites first
        if not found:
            st.info("No matching accounts." if ss.entries else "No saved passwords yet.")
        for item in found:
            entry_card(item)

    with tab_gen:
        length = st.slider("Length", 8, 32, 16)
        c1, c2, c3 = st.columns(3)
        up = c1.checkbox("Uppercase (A-Z)", True)
        num = c2.checkbox("Numbers (0-9)", True)
        sym = c3.checkbox("Symbols (!@#$%)", True)
        if st.button("🔄 Generate New Password", type="primary", width="stretch"):
            ss.gen_pass = generate_password(length, up, num, sym)
        st.code(ss.gen_pass, language=None)
        score, label = strength(ss.gen_pass)
        st.progress(score, text=f"Strength: {label}")

    with tab_sec:
        ss.clip_reminder = st.toggle("Clipboard clear reminder", value=ss.clip_reminder)
        with st.expander("🔢 Change Master PIN"):
            with st.form("pin_form", clear_on_submit=True):
                p1 = st.text_input("New 4-digit PIN", max_chars=4, type="password")
                p2 = st.text_input("Confirm New PIN", max_chars=4, type="password")
                if st.form_submit_button("Update PIN"):
                    if len(p1) == 4 and all(c in string.digits for c in p1) and p1 == p2:
                        ss.pin_wrap = wrap_key(ss.dek, p1)
                        save()
                        st.success("Master PIN updated!")
                    else:
                        st.error("Enter matching 4-digit numbers.")
        if st.button("🔑 Regenerate Master Recovery Key", width="stretch"):
            key = generate_recovery_key()
            ss.rec_wrap = wrap_key(ss.dek, key)
            save()
            ss.pending_recovery_key = key
            st.rerun()
        st.download_button("⬇️ Download encrypted backup", data=ss.disk, file_name="vaultkey_backup.json",
                           mime="application/json", width="stretch")
        weak = [e for e in ss.entries if len(e["password"]) < 8]
        st.markdown(f"### ⚠️ Weak Passwords: {len(weak)}")
        for w in weak:
            st.error(f"{w['title']} ({w['username']}): less than 8 characters")


apply_theme()
if st.session_state.disk is None:
    st.info("Loading your vault...")
    sync_storage()
else:
    if st.session_state.is_locked:
        sync_storage()
        pin_lock_screen()
    else:
        vault_home()
        sync_storage()
