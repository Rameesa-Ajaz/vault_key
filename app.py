import json
import os
import secrets
import string
import time
from datetime import datetime
import streamlit as st

# ============================================================================
# PAGE CONFIG & STATE INITIALIZATION
# ============================================================================
st.set_page_config(
    page_title="VaultKey",
    page_icon="🔐",
    layout="centered",
    initial_sidebar_state="collapsed",
)

STORE_FILE = "vaultkey_users_v3.json"


def init_state():
    defaults = {
        "theme": "dark",
        "current_user": None,
        "is_locked": True,
        "pin_input": "",
        "first_pin": None,
        "pin_error": "",
        "recovery_mode": False,
        "failed_attempts": 0,
        "lockout_until": 0.0,
        "pending_recovery_key": None,
        "auto_lock_bg": True,
        "auto_clear_clip": True,
        "shown_ids": set(),
        "edit_id": None,
        "delete_confirm_id": None,
        "gen_pass": "",
    }
    for k, v in defaults.items():
        if k not in st.session_state:
            st.session_state[k] = v


init_state()


def reset_session_for_user(username: str | None):
    st.session_state.current_user = username
    st.session_state.is_locked = True
    st.session_state.pin_input = ""
    st.session_state.first_pin = None
    st.session_state.pin_error = ""
    st.session_state.recovery_mode = False
    st.session_state.failed_attempts = 0
    st.session_state.lockout_until = 0.0
    st.session_state.pending_recovery_key = None
    st.session_state.shown_ids = set()
    st.session_state.edit_id = None
    st.session_state.delete_confirm_id = None


# ============================================================================
# CRYPTOGRAPHY & MULTI-USER JSON STORAGE
# ============================================================================
def generate_salt() -> str:
    return secrets.token_hex(16)


def generate_recovery_key() -> str:
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"

    def chunk():
        return "".join(secrets.choice(alphabet) for _ in range(4))

    return f"VK-{chunk()}-{chunk()}-{chunk()}"


def normalize_recovery_key(raw: str) -> str:
    return raw.strip().upper().replace(" ", "")


def hash_secret(secret: str, salt: str) -> str:
    raw_bytes = f"{salt}::{secret}::vaultkey_auth_v2".encode("utf-8")
    h1 = 0x811C9DC5
    h2 = 0x01000193
    for rnd in range(350):
        for b in raw_bytes:
            h1 ^= (b + rnd) & 0xFF
            h1 = (h1 * 16777619) & 0x7FFFFFFF
            h2 = ((h2 << 5) + h2 + h1 + b) & 0x7FFFFFFF
    return f"{h1:08x}{h2:08x}"


def create_secret_record(secret: str):
    salt = generate_salt()
    return salt, hash_secret(secret, salt)


def get_empty_vault() -> dict:
    return {
        "pinSalt": None,
        "pinHash": None,
        "recSalt": None,
        "recHash": None,
        "entries": [],
    }


def load_all_users() -> dict:
    if not os.path.exists(STORE_FILE):
        return {}
    try:
        with open(STORE_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
            return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def save_all_users(all_users: dict):
    with open(STORE_FILE, "w", encoding="utf-8") as f:
        json.dump(all_users, f, indent=2)


def load_user_store(username: str) -> dict:
    all_users = load_all_users()
    key = username.strip().lower()
    raw_user = all_users.get(key)
    if not isinstance(raw_user, dict):
        return get_empty_vault()
    vault = get_empty_vault()
    vault.update(raw_user)
    if not isinstance(vault.get("entries"), list):
        vault["entries"] = []
    return vault


def save_user_store(username: str, data: dict):
    all_users = load_all_users()
    key = username.strip().lower()
    all_users[key] = data
    save_all_users(all_users)


current_user = st.session_state.current_user
store = load_user_store(current_user) if current_user else get_empty_vault()

# ============================================================================
# CUSTOM THEME STYLING (Dark & Light Mode matching Flutter Colors)
# ============================================================================
def apply_theme():
    is_dark = st.session_state.theme == "dark"
    bg = "#0E0C17" if is_dark else "#F7F5FF"
    surface = "#1A162B" if is_dark else "#FFFFFF"
    primary = "#C4B5FD" if is_dark else "#5B21B6"
    text = "#F5F3FF" if is_dark else "#140B29"
    subtext = "#B8B0D4" if is_dark else "#4C4463"
    border = "#332C4F" if is_dark else "#DCD3F2"

    st.markdown(
        f"""
        <style>
        .stApp {{
            background-color: {bg};
            color: {text};
        }}
        .vault-card {{
            background-color: {surface};
            border: 1.3px solid {border};
            border-radius: 18px;
            padding: 16px 18px;
            margin-bottom: 12px;
        }}
        .vault-title {{
            font-size: 1.08rem;
            font-weight: 700;
            color: {text};
        }}
        .vault-sub {{
            font-size: 0.88rem;
            color: {subtext};
        }}
        .pin-dot {{
            display: inline-block;
            width: 16px;
            height: 16px;
            margin: 0 10px;
            border-radius: 50%;
            border: 2.2px solid {primary};
        }}
        .pin-dot.filled {{
            background-color: {primary};
        }}
        .pin-dot.err {{
            border-color: #EF4444;
            background-color: #EF4444;
        }}
        .recovery-box {{
            background-color: {surface};
            border: 1.5px dashed {primary};
            border-radius: 12px;
            padding: 14px;
            text-align: center;
            font-family: monospace;
            font-size: 1.2rem;
            font-weight: bold;
            color: {primary};
            margin: 12px 0;
        }}
        div.stButton > button {{
            border-radius: 12px;
            font-weight: 600;
        }}
        </style>
        """,
        unsafe_allow_html=True,
    )


apply_theme()

# ============================================================================
# HELPER FUNCTIONS
# ============================================================================
CATEGORIES = ["Accounts", "Banking", "Email", "Work", "Others"]
CAT_ICONS = {
    "Accounts": "🔑",
    "Banking": "🏦",
    "Email": "📧",
    "Work": "💻",
    "Others": "📁",
}


def generate_password(length=16, up=True, num=True, sym=True) -> str:
    pool = string.ascii_lowercase
    if up:
        pool += string.ascii_uppercase
    if num:
        pool += string.digits
    if sym:
        pool += "!@#$%^&*()-_=+"
    return "".join(secrets.choice(pool) for _ in range(length))


if not st.session_state.gen_pass:
    st.session_state.gen_pass = generate_password()


def render_top_bar(show_lock=False, show_switch_user=False):
    cols = [5.4, 0.9, 1.3, 0.9] if (show_lock or show_switch_user) else [7.5, 1.0]
    c = st.columns(cols)
    with c[0]:
        if st.session_state.current_user:
            st.markdown(f"## 🔐 VaultKey · `{st.session_state.current_user}`")
        else:
            st.markdown("## 🔐 VaultKey")

    with c[1]:
        icon = "☀️" if st.session_state.theme == "dark" else "🌙"
        if st.button(icon, key="theme_btn", help="Toggle Theme"):
            st.session_state.theme = (
                "light" if st.session_state.theme == "dark" else "dark"
            )
            st.rerun()

    if len(c) > 2:
        with c[2]:
            if show_switch_user:
                if st.button("Switch", key="switch_user_btn", help="Switch User"):
                    reset_session_for_user(None)
                    st.rerun()
        with c[3]:
            if show_lock:
                if st.button("🔒", key="lock_btn", help="Lock Vault"):
                    st.session_state.shown_ids.clear()
                    st.session_state.edit_id = None
                    st.session_state.delete_confirm_id = None
                    st.session_state.is_locked = True
                    st.session_state.pin_input = ""
                    st.rerun()


# ============================================================================
# SCREEN 0: MULTI-USER SIGN IN / CREATE VAULT
# ============================================================================
def user_select_screen():
    render_top_bar(show_lock=False, show_switch_user=False)
    st.markdown("### 👤 Sign In or Create Your Vault")
    st.caption(
        "Har user ka apna separate Master PIN, Recovery Key aur private vault hoga."
    )

    existing_users = sorted(load_all_users().keys())
    if existing_users:
        st.markdown("**Existing Vaults on this server:**")
        st.write(", ".join(f"`{u}`" for u in existing_users))

    with st.form("user_select_form"):
        uname = (
            st.text_input("Username", placeholder="e.g. rameesa_user")
            .strip()
            .lower()
        )
        submitted = st.form_submit_button(
            "Continue", type="primary", use_container_width=True
        )
        if submitted:
            if len(uname) < 3 or " " in uname:
                st.error(
                    "Kam az kam 3 characters ka username likhein (bina spaces ke)."
                )
            else:
                reset_session_for_user(uname)
                st.rerun()


# ============================================================================
# SCREEN 1: PIN LOCK, SETUP & RECOVERY VERIFICATION
# ============================================================================
def pin_lock_screen():
    render_top_bar(show_lock=False, show_switch_user=True)

    is_first_time = (
        store.get("pinSalt") is None or store.get("pinHash") is None
    )
    is_creating = is_first_time or st.session_state.recovery_mode

    now = time.time()
    remaining = int(st.session_state.lockout_until - now)
    is_locked_out = remaining > 0

    if is_creating:
        heading = (
            "Set Master PIN"
            if st.session_state.first_pin is None
            else "Confirm Master PIN"
        )
        default_msg = (
            f"First-time setup for `{current_user}`: create a 4-digit Master PIN"
            if st.session_state.first_pin is None
            else "Confirm your new 4-digit Master PIN"
        )
    else:
        heading = "Unlock Vault"
        default_msg = f"Enter Master PIN for `{current_user}`"

    st.markdown(
        f"<div style='text-align:center; margin-top:20px;'>"
        f"<div style='font-size:48px;'>{'🛡️' if is_creating else '🔒'}</div>"
        f"<h3>{heading}</h3>"
        f"</div>",
        unsafe_allow_html=True,
    )

    if is_locked_out:
        st.error(f"Too many attempts. Locked for {remaining}s")
    elif st.session_state.pin_error:
        st.error(st.session_state.pin_error)
    else:
        st.markdown(
            f"<p style='text-align:center; opacity:0.8;'>{default_msg}</p>",
            unsafe_allow_html=True,
        )

    cur_len = len(st.session_state.pin_input)
    err_cls = "err" if (st.session_state.pin_error or is_locked_out) else ""
    dots_html = "".join(
        f"<span class='pin-dot {'filled' if i < cur_len else ''} {err_cls}'></span>"
        for i in range(4)
    )
    st.markdown(
        f"<div style='text-align:center; margin: 18px 0 24px 0;'>{dots_html}</div>",
        unsafe_allow_html=True,
    )

    def handle_digit(d: str):
        if is_locked_out or len(st.session_state.pin_input) >= 4:
            return
        st.session_state.pin_error = ""
        st.session_state.pin_input += d

        if len(st.session_state.pin_input) == 4:
            entered = st.session_state.pin_input
            st.session_state.pin_input = ""

            if is_creating:
                if st.session_state.first_pin is None:
                    st.session_state.first_pin = entered
                elif entered == st.session_state.first_pin:
                    p_salt, p_hash = create_secret_record(entered)
                    store["pinSalt"] = p_salt
                    store["pinHash"] = p_hash

                    if not st.session_state.recovery_mode:
                        plain_rec = generate_recovery_key()
                        r_salt, r_hash = create_secret_record(
                            normalize_recovery_key(plain_rec)
                        )
                        store["recSalt"] = r_salt
                        store["recHash"] = r_hash
                        st.session_state.pending_recovery_key = plain_rec

                    save_user_store(current_user, store)
                    st.session_state.first_pin = None
                    st.session_state.recovery_mode = False
                    st.session_state.is_locked = False
                else:
                    st.session_state.first_pin = None
                    st.session_state.pin_error = "PINs did not match. Try again."
            else:
                cand_hash = hash_secret(entered, store["pinSalt"])
                if cand_hash == store["pinHash"]:
                    st.session_state.failed_attempts = 0
                    st.session_state.pin_error = ""
                    st.session_state.is_locked = False
                else:
                    st.session_state.failed_attempts += 1
                    att = st.session_state.failed_attempts
                    if att >= 5:
                        st.session_state.lockout_until = time.time() + 30
                        st.session_state.failed_attempts = 0
                        st.session_state.pin_error = (
                            "Too many attempts. Locked for 30s"
                        )
                    else:
                        st.session_state.pin_error = (
                            f"Incorrect Master PIN ({att}/5)"
                        )

    rows = [["1", "2", "3"], ["4", "5", "6"], ["7", "8", "9"]]
    for row in rows:
        _, c1, c2, c3, _ = st.columns([2, 1.2, 1.2, 1.2, 2])
        for col, digit in zip([c1, c2, c3], row):
            with col:
                if st.button(
                    digit,
                    key=f"pad_{digit}",
                    use_container_width=True,
                    disabled=is_locked_out,
                ):
                    handle_digit(digit)
                    st.rerun()

    _, b1, b2, b3, _ = st.columns([2, 1.2, 1.2, 1.2, 2])
    with b2:
        if st.button(
            "0", key="pad_0", use_container_width=True, disabled=is_locked_out
        ):
            handle_digit("0")
            st.rerun()
    with b3:
        if st.button(
            "⌫", key="pad_back", use_container_width=True, disabled=is_locked_out
        ):
            st.session_state.pin_input = st.session_state.pin_input[:-1]
            st.rerun()

    if not is_first_time and not st.session_state.recovery_mode:
        st.markdown("---")
        with st.expander("🔑 Forgot PIN? Verify Master Recovery Key"):
            rec_in = st.text_input(
                "Enter 12-character Master Recovery Key",
                placeholder="VK-XXXX-XXXX-XXXX",
            )
            if st.button("Verify Key", disabled=is_locked_out):
                rec_salt = store.get("recSalt")
                rec_hash = store.get("recHash")
                if not rec_salt or not rec_hash:
                    st.error("Recovery key is not configured for this account.")
                else:
                    norm = normalize_recovery_key(rec_in)
                    if hash_secret(norm, rec_salt) == rec_hash:
                        st.session_state.recovery_mode = True
                        st.session_state.first_pin = None
                        st.session_state.pin_input = ""
                        st.session_state.pin_error = ""
                        st.rerun()
                    else:
                        st.error("Invalid Recovery Key. Access denied.")

    if is_locked_out:
        time.sleep(1)
        st.rerun()


# ============================================================================
# SCREEN 2: MAIN VAULT, GENERATOR & SECURITY TABS
# ============================================================================
def vault_home():
    render_top_bar(show_lock=True, show_switch_user=True)

    if st.session_state.pending_recovery_key:
        st.warning(
            "**Save Your Master Recovery Key!** Only someone with this key can reset your PIN. "
            "It will not be shown again."
        )
        st.markdown(
            f"<div class='recovery-box'>{st.session_state.pending_recovery_key}</div>",
            unsafe_allow_html=True,
        )
        st.code(st.session_state.pending_recovery_key, language=None)
        if st.button("✅ I Have Saved It", type="primary"):
            st.session_state.pending_recovery_key = None
            st.rerun()
        st.markdown("---")

    tab_vault, tab_gen, tab_sec = st.tabs(
        ["🛡️ Vault", "✨ Generator", "⚙️ Security"]
    )

    with tab_vault:
        with st.expander("➕ Add New Credential"):
            with st.form("add_entry_form", clear_on_submit=True):
                title = st.text_input("App / Service *", placeholder="e.g. GitHub")
                username = st.text_input(
                    "Username / Email *", placeholder="user@example.com"
                )
                col_p1, col_p2 = st.columns([3, 1])
                with col_p1:
                    password = st.text_input("Password *", value=generate_password())
                with col_p2:
                    category = st.selectbox("Category", CATEGORIES)
                favorite = st.checkbox("⭐ Mark as Favorite")
                submitted = st.form_submit_button(
                    "Save Entry", type="primary", use_container_width=True
                )

                if submitted:
                    if title.strip() and username.strip() and password:
                        new_entry = {
                            "id": str(int(datetime.now().timestamp() * 1_000_000)),
                            "title": title.strip(),
                            "username": username.strip(),
                            "password": password,
                            "category": category,
                            "favorite": favorite,
                        }
                        store["entries"].insert(0, new_entry)
                        save_user_store(current_user, store)
                        st.success(f"Saved {title}!")
                        st.rerun()
                    else:
                        st.error("Please fill all required fields.")

        search_q = st.text_input(
            "Search",
            placeholder="🔍 Search saved accounts or categories...",
            label_visibility="collapsed",
        ).lower()

        entries = store.get("entries", [])
        filtered = [
            e
            for e in entries
            if search_q in e["title"].lower()
            or search_q in e["username"].lower()
            or search_q in e["category"].lower()
        ]

        if not filtered:
            st.info(
                "No saved passwords yet. Expand **Add New Credential** above to save your first key."
            )
        else:
            for item in filtered:
                eid = item["id"]
                is_shown = eid in st.session_state.shown_ids
                icon = CAT_ICONS.get(item["category"], "🔑")
                star = " ⭐" if item.get("favorite") else ""
                disp_pass = item["password"] if is_shown else "••••••••••••"

                st.markdown(
                    f"""
                    <div class='vault-card'>
                        <div class='vault-title'>{icon} {item['title']}{star}</div>
                        <div class='vault-sub'>{item['username']} • {item['category']}</div>
                        <div style='font-family:monospace; margin-top:6px; font-size:0.95rem;'>{disp_pass}</div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )

                c1, c2, c3, c4 = st.columns([1.2, 1.5, 1.2, 1.2])
                with c1:
                    if st.button(
                        "🙈 Hide" if is_shown else "👁️ Show",
                        key=f"vis_{eid}",
                        use_container_width=True,
                    ):
                        if is_shown:
                            st.session_state.shown_ids.remove(eid)
                        else:
                            st.session_state.shown_ids.add(eid)
                        st.rerun()
                with c2:
                    if st.button(
                        "📋 Copy", key=f"cp_{eid}", use_container_width=True
                    ):
                        st.toast(
                            "Password copied below! (Use copy icon on right)"
                        )
                        st.code(item["password"], language=None)
                with c3:
                    if st.button(
                        "✏️ Edit", key=f"ed_{eid}", use_container_width=True
                    ):
                        st.session_state.edit_id = (
                            None if st.session_state.edit_id == eid else eid
                        )
                        st.rerun()
                with c4:
                    if st.button(
                        "🗑️ Delete", key=f"del_{eid}", use_container_width=True
                    ):
                        st.session_state.delete_confirm_id = eid
                        st.rerun()

                if st.session_state.delete_confirm_id == eid:
                    st.warning(f"Delete **{item['title']}** permanently?")
                    dc1, dc2 = st.columns(2)
                    with dc1:
                        if st.button(
                            "Yes, Delete", key=f"yes_del_{eid}", type="primary"
                        ):
                            store["entries"] = [
                                x for x in store["entries"] if x["id"] != eid
                            ]
                            save_user_store(current_user, store)
                            st.session_state.delete_confirm_id = None
                            st.session_state.shown_ids.discard(eid)
                            st.rerun()
                    with dc2:
                        if st.button("Cancel", key=f"no_del_{eid}"):
                            st.session_state.delete_confirm_id = None
                            st.rerun()

                if st.session_state.edit_id == eid:
                    with st.form(f"edit_form_{eid}"):
                        e_title = st.text_input(
                            "App / Service", value=item["title"]
                        )
                        e_user = st.text_input(
                            "Username / Email", value=item["username"]
                        )
                        e_pass = st.text_input(
                            "Password", value=item["password"]
                        )
                        cat_idx = (
                            CATEGORIES.index(item["category"])
                            if item["category"] in CATEGORIES
                            else 4
                        )
                        e_cat = st.selectbox("Category", CATEGORIES, index=cat_idx)
                        e_fav = st.checkbox(
                            "Mark as Favorite",
                            value=item.get("favorite", False),
                        )
                        u1, u2 = st.columns(2)
                        with u1:
                            if st.form_submit_button(
                                "Update Entry", type="primary"
                            ):
                                item["title"] = e_title.strip()
                                item["username"] = e_user.strip()
                                item["password"] = e_pass
                                item["category"] = e_cat
                                item["favorite"] = e_fav
                                save_user_store(current_user, store)
                                st.session_state.edit_id = None
                                st.rerun()
                        with u2:
                            if st.form_submit_button("Cancel"):
                                st.session_state.edit_id = None
                                st.rerun()

    with tab_gen:
        st.markdown("### Generated Password")
        st.code(st.session_state.gen_pass, language=None)

        length = st.slider("Length", min_value=8, max_value=24, value=16)
        c1, c2, c3 = st.columns(3)
        with c1:
            up = st.checkbox("Uppercase (A-Z)", value=True)
        with c2:
            num = st.checkbox("Numbers (0-9)", value=True)
        with c3:
            sym = st.checkbox("Symbols (!@#$%)", value=True)

        if st.button(
            "🔄 Generate New Password",
            type="primary",
            use_container_width=True,
        ):
            st.session_state.gen_pass = generate_password(length, up, num, sym)
            st.rerun()

    with tab_sec:
        st.markdown("### Vault Settings")
        st.session_state.auto_lock_bg = st.toggle(
            "Auto-lock on session refresh", value=st.session_state.auto_lock_bg
        )
        st.session_state.auto_clear_clip = st.toggle(
            "Auto-clear clipboard reminder (15s)",
            value=st.session_state.auto_clear_clip,
        )

        with st.expander("🔢 Change Master PIN"):
            p1 = st.text_input("New 4-digit PIN", max_chars=4, type="password")
            p2 = st.text_input("Confirm New PIN", max_chars=4, type="password")
            if st.button("Update PIN"):
                if len(p1) == 4 and p1.isdigit() and p1 == p2:
                    p_salt, p_hash = create_secret_record(p1)
                    store["pinSalt"] = p_salt
                    store["pinHash"] = p_hash
                    save_user_store(current_user, store)
                    st.success("Master PIN updated!")
                else:
                    st.error("Enter matching 4-digit numbers.")

        if st.button(
            "🔑 Regenerate Master Recovery Key", use_container_width=True
        ):
            new_rec = generate_recovery_key()
            r_salt, r_hash = create_secret_record(
                normalize_recovery_key(new_rec)
            )
            store["recSalt"] = r_salt
            store["recHash"] = r_hash
            save_user_store(current_user, store)
            st.session_state.pending_recovery_key = new_rec
            st.rerun()

        st.markdown("---")
        weak_entries = [
            e for e in store.get("entries", []) if len(e["password"]) < 8
        ]
        st.markdown(f"### ⚠️ Weak Passwords: {len(weak_entries)}")
        if not weak_entries:
            st.success("All saved passwords are 8 characters or longer!")
        else:
            for w in weak_entries:
                st.error(
                    f"**{w['title']}** ({w['username']}) — Less than 8 characters"
                )


# ============================================================================
# ROUTER
# ============================================================================
if not st.session_state.current_user:
    user_select_screen()
elif st.session_state.is_locked:
    pin_lock_screen()
else:
    vault_home()
