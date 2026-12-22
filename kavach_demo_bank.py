"""
KavachPay V3.1 — Standalone Multi-User Real-Style UPI App + Bank Admin Console
100% Pure UPI App (NO KAVACH-ZERO layer yet — can be plugged in later).

Features:
  - Opens directly to Login / Create Account (per-user PBKDF2-hashed credentials)
  - Bank Admin Console (/admin, default PIN: 0000):
      Manually issue each person's Bank Name, Account Number, IFSC,
      Debit Card Number (16 digits), Expiry (MM/YY), CVV & Balance
  - Real NPCI-style Bank Linking & UPI PIN Setup:
      Verifies Debit Card Last 6 digits + Expiry (MM/YY) before setting 4-digit UPI PIN
  - Set & Change 4-digit UPI PIN per bank account (PBKDF2-hashed)
  - Real atomic User-to-User UPI transfers (debit sender, credit receiver)
  - Pay by Mobile Number, UPI ID, Scan QR, or Registered People
  - Live Balance Check (PIN-protected) + Full Sent/Received History + Share Receipt
  - Persistent SQLite DB (kavachpay_v3.db) + Render/Cloud ready

Run locally:
    python kavach_demo_bank.py
"""

import hashlib
import hmac
import os
import secrets
import sqlite3
import time
import uuid
from typing import Dict, List, Optional

import uvicorn
from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

app = FastAPI(title="KavachPay — UPI Payments")

DB_PATH = os.environ.get("KAVACHPAY_DB", "kavachpay_v3.db")
ADMIN_PIN = os.environ.get("KAVACHPAY_ADMIN_PIN", "0000")

BANK_PRESETS = {
    "SBI": {"name": "State Bank of India", "handle": "oksbi", "color": "#1d4ed8"},
    "HDFC": {"name": "HDFC Bank", "handle": "okhdfcbank", "color": "#b91c1c"},
    "ICICI": {"name": "ICICI Bank", "handle": "okicici", "color": "#c2410c"},
    "AXIS": {"name": "Axis Bank", "handle": "okaxis", "color": "#9d174d"},
    "CANARA": {"name": "Canara Bank", "handle": "okcanara", "color": "#0e7490"},
    "KAVACH": {"name": "Kavach Bank", "handle": "kavachupi", "color": "#5f259f"},
}


# ---------------------------------------------------------------------------
# Security helpers (PBKDF2-HMAC-SHA256)
# ---------------------------------------------------------------------------
def hash_secret(secret: str, salt: Optional[str] = None) -> str:
    salt = salt or secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", secret.encode("utf-8"), salt.encode("utf-8"), 120_000)
    return f"{salt}${dk.hex()}"


def verify_secret(secret: str, stored: Optional[str]) -> bool:
    if not stored or "$" not in stored:
        return False
    salt, expected = stored.split("$", 1)
    dk = hashlib.pbkdf2_hmac("sha256", secret.encode("utf-8"), salt.encode("utf-8"), 120_000)
    return hmac.compare_digest(dk.hex(), expected)


def db_conn() -> sqlite3.Connection:
    con = sqlite3.connect(DB_PATH)
    con.row_factory = sqlite3.Row
    return con


def init_db() -> None:
    con = db_conn()
    cur = con.cursor()
    cur.execute(
        """CREATE TABLE IF NOT EXISTS users (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            mobile TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            created_at INTEGER NOT NULL
        )"""
    )
    cur.execute(
        """CREATE TABLE IF NOT EXISTS sessions (
            token TEXT PRIMARY KEY,
            user_id TEXT NOT NULL,
            created_at INTEGER NOT NULL
        )"""
    )
    cur.execute(
        """CREATE TABLE IF NOT EXISTS issued_accounts (
            id TEXT PRIMARY KEY,
            mobile TEXT NOT NULL,
            holder_name TEXT NOT NULL,
            bank_code TEXT NOT NULL,
            bank_name TEXT NOT NULL,
            account_number TEXT NOT NULL,
            ifsc TEXT NOT NULL,
            card_number TEXT NOT NULL,
            card_last6 TEXT NOT NULL,
            card_expiry TEXT NOT NULL,
            card_cvv TEXT NOT NULL,
            initial_balance INTEGER NOT NULL DEFAULT 50000,
            linked_bank_id TEXT,
            created_at INTEGER NOT NULL
        )"""
    )
    cur.execute(
        """CREATE TABLE IF NOT EXISTS bank_accounts (
            id TEXT PRIMARY KEY,
            user_id TEXT NOT NULL,
            bank_code TEXT NOT NULL,
            bank_name TEXT NOT NULL,
            holder_name TEXT NOT NULL,
            account_number TEXT NOT NULL,
            acct_last4 TEXT NOT NULL,
            ifsc TEXT NOT NULL,
            card_last6 TEXT NOT NULL,
            card_expiry TEXT NOT NULL,
            upi_id TEXT UNIQUE NOT NULL,
            balance INTEGER NOT NULL,
            pin_hash TEXT,
            is_primary INTEGER NOT NULL DEFAULT 0,
            created_at INTEGER NOT NULL
        )"""
    )
    cur.execute(
        """CREATE TABLE IF NOT EXISTS transactions (
            tx_id TEXT PRIMARY KEY,
            created_at INTEGER NOT NULL,
            date_time TEXT NOT NULL,
            sender_user_id TEXT NOT NULL,
            sender_name TEXT NOT NULL,
            sender_upi TEXT NOT NULL,
            sender_bank_id TEXT NOT NULL,
            receiver_user_id TEXT,
            receiver_name TEXT NOT NULL,
            receiver_upi TEXT NOT NULL,
            receiver_bank_id TEXT,
            amount INTEGER NOT NULL,
            note TEXT,
            status TEXT NOT NULL
        )"""
    )
    con.commit()
    con.close()


init_db()


def get_auth_user(authorization: Optional[str]) -> Dict:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(status_code=401, detail="Please login to continue.")
    token = authorization.split(" ", 1)[1].strip()
    con = db_conn()
    row = con.execute(
        """SELECT u.id, u.name, u.mobile
           FROM sessions s JOIN users u ON s.user_id = u.id
           WHERE s.token = ?""",
        (token,),
    ).fetchone()
    con.close()
    if not row:
        raise HTTPException(status_code=401, detail="Session expired. Please login again.")
    return {"id": row["id"], "name": row["name"], "mobile": row["mobile"], "token": token}


def check_admin(x_admin_pin: Optional[str]) -> None:
    if not x_admin_pin or not hmac.compare_digest(x_admin_pin.strip(), ADMIN_PIN):
        raise HTTPException(status_code=401, detail="Invalid Admin PIN.")


def safe_bank_row(r: sqlite3.Row) -> Dict:
    meta = BANK_PRESETS.get(r["bank_code"], {"color": "#5f259f", "handle": "upi"})
    return {
        "id": r["id"],
        "bank_code": r["bank_code"],
        "bank_name": r["bank_name"],
        "holder_name": r["holder_name"],
        "acct_last4": r["acct_last4"],
        "ifsc": r["ifsc"],
        "card_last6": r["card_last6"],
        "card_expiry": r["card_expiry"],
        "upi_id": r["upi_id"],
        "has_pin": bool(r["pin_hash"]),
        "is_primary": bool(r["is_primary"]),
        "color": meta["color"],
    }


def make_unique_upi(con: sqlite3.Connection, mobile: str, handle: str) -> str:
    base = f"{mobile}@{handle}"
    if not con.execute("SELECT 1 FROM bank_accounts WHERE upi_id=?", (base,)).fetchone():
        return base
    for i in range(1, 50):
        cand = f"{mobile}-{i}@{handle}"
        if not con.execute("SELECT 1 FROM bank_accounts WHERE upi_id=?", (cand,)).fetchone():
            return cand
    return f"{mobile}-{secrets.token_hex(2)}@{handle}"


def normalize_expiry(val: str) -> str:
    s = "".join(ch for ch in val if ch.isdigit())
    if len(s) == 4:
        return f"{s[:2]}/{s[2:]}"
    return val.strip()


# ---------------------------------------------------------------------------
# Request models
# ---------------------------------------------------------------------------
class RegisterReq(BaseModel):
    name: str
    mobile: str
    password: str


class LoginReq(BaseModel):
    mobile: str
    password: str


class AdminIssueReq(BaseModel):
    mobile: str
    holder_name: str
    bank_code: str = "SBI"
    account_number: str
    ifsc: str = ""
    card_number: str
    card_expiry: str
    card_cvv: str
    initial_balance: int = 50000


class LinkIssuedReq(BaseModel):
    issued_id: str
    card_last6: str
    card_expiry: str


class AddCustomBankReq(BaseModel):
    bank_code: str = "SBI"
    holder_name: Optional[str] = None
    account_number: str
    ifsc: str = ""
    card_last6: str
    card_expiry: str
    initial_balance: int = 50000


class SetPinReq(BaseModel):
    bank_id: str
    old_pin: Optional[str] = None
    card_last6: Optional[str] = None
    card_expiry: Optional[str] = None
    new_pin: str
    confirm_pin: str


class PrimaryReq(BaseModel):
    bank_id: str


class BalanceReq(BaseModel):
    bank_id: str
    pin: str


class PayReq(BaseModel):
    from_bank_id: str
    to_identifier: str
    to_name: Optional[str] = None
    amount: int
    note: str = ""
    pin: str


# ---------------------------------------------------------------------------
# Health & Admin Bank Issuance APIs
# ---------------------------------------------------------------------------
@app.get("/health")
def health():
    return {"status": "ok", "app": "KavachPay V3.1 Standalone UPI"}


@app.post("/api/admin/login")
def admin_login(x_admin_pin: Optional[str] = Header(default=None)):
    check_admin(x_admin_pin)
    return {"ok": True}


@app.get("/api/admin/overview")
def admin_overview(x_admin_pin: Optional[str] = Header(default=None)):
    check_admin(x_admin_pin)
    con = db_conn()
    issued = [dict(r) for r in con.execute("SELECT * FROM issued_accounts ORDER BY created_at DESC").fetchall()]
    users = [
        dict(r)
        for r in con.execute("SELECT id, name, mobile, created_at FROM users ORDER BY created_at DESC").fetchall()
    ]
    linked = [
        dict(r)
        for r in con.execute(
            """SELECT b.id, u.name AS owner_name, u.mobile, b.bank_name, b.account_number,
                      b.ifsc, b.card_last6, b.card_expiry, b.upi_id, b.balance, b.pin_hash IS NOT NULL AS has_pin
               FROM bank_accounts b JOIN users u ON b.user_id = u.id
               ORDER BY b.created_at DESC"""
        ).fetchall()
    ]
    con.close()
    return {"issued": issued, "users": users, "linked": linked, "bank_presets": BANK_PRESETS}


@app.post("/api/admin/issue-account")
def admin_issue_account(req: AdminIssueReq, x_admin_pin: Optional[str] = Header(default=None)):
    check_admin(x_admin_pin)
    mobile = "".join(ch for ch in req.mobile if ch.isdigit())
    acct = "".join(ch for ch in req.account_number if ch.isdigit())
    card = "".join(ch for ch in req.card_number if ch.isdigit())
    exp = normalize_expiry(req.card_expiry)
    cvv = "".join(ch for ch in req.card_cvv if ch.isdigit())
    code = req.bank_code.upper().strip()

    if len(mobile) != 10:
        raise HTTPException(status_code=400, detail="Mobile number must be 10 digits.")
    if len(acct) < 6:
        raise HTTPException(status_code=400, detail="Enter a valid Bank Account Number (6+ digits).")
    if len(card) < 6:
        raise HTTPException(status_code=400, detail="Enter Card Number (at least last 6 digits, ideally 16).")
    if len(exp) != 5 or "/" not in exp:
        raise HTTPException(status_code=400, detail="Expiry must be MM/YY (e.g., 08/29).")
    if len(cvv) not in (3, 4):
        raise HTTPException(status_code=400, detail="CVV must be 3 or 4 digits.")
    if code not in BANK_PRESETS:
        raise HTTPException(status_code=400, detail="Invalid bank selected.")

    meta = BANK_PRESETS[code]
    ifsc = (req.ifsc.strip().upper() or f"{code[:4].ljust(4, 'X')}0001234")[:11]
    iid = "iss_" + uuid.uuid4().hex[:10]
    card_last6 = card[-6:]
    bal = max(0, min(int(req.initial_balance or 0), 10_000_000))

    con = db_conn()
    con.execute(
        """INSERT INTO issued_accounts (
            id, mobile, holder_name, bank_code, bank_name, account_number, ifsc,
            card_number, card_last6, card_expiry, card_cvv, initial_balance, linked_bank_id, created_at
        ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (iid, mobile, req.holder_name.strip(), code, meta["name"], acct, ifsc, card, card_last6, exp, cvv, bal, None, int(time.time())),
    )
    con.commit()
    row = dict(con.execute("SELECT * FROM issued_accounts WHERE id=?", (iid,)).fetchone())
    con.close()
    return {"issued": row}


@app.delete("/api/admin/issued/{issued_id}")
def admin_delete_issued(issued_id: str, x_admin_pin: Optional[str] = Header(default=None)):
    check_admin(x_admin_pin)
    con = db_conn()
    con.execute("DELETE FROM issued_accounts WHERE id=?", (issued_id,))
    con.commit()
    con.close()
    return {"ok": True}


# ---------------------------------------------------------------------------
# User Auth APIs
# ---------------------------------------------------------------------------
@app.post("/api/auth/register")
def register(req: RegisterReq):
    name = req.name.strip()
    mobile = "".join(ch for ch in req.mobile if ch.isdigit())
    if len(name) < 2:
        raise HTTPException(status_code=400, detail="Enter your full name.")
    if len(mobile) != 10:
        raise HTTPException(status_code=400, detail="Enter a valid 10-digit mobile number.")
    if len(req.password) < 4:
        raise HTTPException(status_code=400, detail="Password must be at least 4 characters.")

    con = db_conn()
    if con.execute("SELECT 1 FROM users WHERE mobile=?", (mobile,)).fetchone():
        con.close()
        raise HTTPException(status_code=409, detail="Mobile already registered. Please login.")

    uid = "usr_" + uuid.uuid4().hex[:12]
    token = secrets.token_urlsafe(32)
    now = int(time.time())
    con.execute(
        "INSERT INTO users (id, name, mobile, password_hash, created_at) VALUES (?,?,?,?,?)",
        (uid, name, mobile, hash_secret(req.password), now),
    )
    con.execute("INSERT INTO sessions (token, user_id, created_at) VALUES (?,?,?)", (token, uid, now))
    con.commit()
    con.close()
    return {"token": token, "user": {"id": uid, "name": name, "mobile": mobile}}


@app.post("/api/auth/login")
def login(req: LoginReq):
    mobile = "".join(ch for ch in req.mobile if ch.isdigit())
    con = db_conn()
    row = con.execute("SELECT * FROM users WHERE mobile=?", (mobile,)).fetchone()
    if not row or not verify_secret(req.password, row["password_hash"]):
        con.close()
        raise HTTPException(status_code=401, detail="Invalid mobile number or password.")
    token = secrets.token_urlsafe(32)
    con.execute("INSERT INTO sessions (token, user_id, created_at) VALUES (?,?,?)", (token, row["id"], int(time.time())))
    con.commit()
    con.close()
    return {"token": token, "user": {"id": row["id"], "name": row["name"], "mobile": row["mobile"]}}


@app.post("/api/auth/logout")
def logout(authorization: Optional[str] = Header(default=None)):
    if authorization and authorization.lower().startswith("bearer "):
        token = authorization.split(" ", 1)[1].strip()
        con = db_conn()
        con.execute("DELETE FROM sessions WHERE token=?", (token,))
        con.commit()
        con.close()
    return {"ok": True}


# ---------------------------------------------------------------------------
# User Dashboard / Banks / Debit Card Verify / PIN
# ---------------------------------------------------------------------------
@app.get("/api/me")
def get_me(authorization: Optional[str] = Header(default=None)):
    u = get_auth_user(authorization)
    con = db_conn()
    banks = con.execute(
        "SELECT * FROM bank_accounts WHERE user_id=? ORDER BY is_primary DESC, created_at ASC",
        (u["id"],),
    ).fetchall()
    pending_issued = con.execute(
        """SELECT id, bank_code, bank_name, holder_name,
                  substr(account_number, -4) AS acct_last4, ifsc, initial_balance
           FROM issued_accounts
           WHERE mobile=? AND linked_bank_id IS NULL
           ORDER BY created_at DESC""",
        (u["mobile"],),
    ).fetchall()
    tx_rows = con.execute(
        """SELECT * FROM transactions
           WHERE sender_user_id=? OR receiver_user_id=?
           ORDER BY created_at DESC LIMIT 80""",
        (u["id"], u["id"]),
    ).fetchall()
    con.close()

    txs: List[Dict] = []
    for r in tx_rows:
        direction = "debit" if r["sender_user_id"] == u["id"] else "credit"
        peer_name = r["receiver_name"] if direction == "debit" else r["sender_name"]
        peer_upi = r["receiver_upi"] if direction == "debit" else r["sender_upi"]
        txs.append(
            {
                "tx_id": r["tx_id"],
                "date_time": r["date_time"],
                "direction": direction,
                "peer_name": peer_name,
                "peer_upi": peer_upi,
                "sender_name": r["sender_name"],
                "sender_upi": r["sender_upi"],
                "receiver_name": r["receiver_name"],
                "receiver_upi": r["receiver_upi"],
                "amount": r["amount"],
                "note": r["note"] or "",
                "status": r["status"],
            }
        )

    return {
        "user": {"id": u["id"], "name": u["name"], "mobile": u["mobile"]},
        "banks": [safe_bank_row(b) for b in banks],
        "pending_issued": [dict(p) for p in pending_issued],
        "bank_presets": BANK_PRESETS,
        "transactions": txs,
    }


@app.post("/api/banks/link-issued")
def link_issued_bank(req: LinkIssuedReq, authorization: Optional[str] = Header(default=None)):
    u = get_auth_user(authorization)
    last6 = "".join(ch for ch in req.card_last6 if ch.isdigit())
    exp = normalize_expiry(req.card_expiry)

    con = db_conn()
    iss = con.execute(
        "SELECT * FROM issued_accounts WHERE id=? AND mobile=? AND linked_bank_id IS NULL",
        (req.issued_id, u["mobile"]),
    ).fetchone()
    if not iss:
        con.close()
        raise HTTPException(status_code=404, detail="Issued bank account not found or already linked.")
    if last6 != iss["card_last6"] or exp != iss["card_expiry"]:
        con.close()
        raise HTTPException(status_code=401, detail="Debit card last 6 digits or Expiry MM/YY does not match bank records.")

    meta = BANK_PRESETS.get(iss["bank_code"], {"handle": "upi"})
    existing = con.execute("SELECT COUNT(*) FROM bank_accounts WHERE user_id=?", (u["id"],)).fetchone()[0]
    upi_id = make_unique_upi(con, u["mobile"], meta["handle"])
    bid = "bnk_" + uuid.uuid4().hex[:12]
    is_primary = 1 if existing == 0 else 0

    con.execute(
        """INSERT INTO bank_accounts (
            id, user_id, bank_code, bank_name, holder_name, account_number, acct_last4,
            ifsc, card_last6, card_expiry, upi_id, balance, pin_hash, is_primary, created_at
        ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (
            bid, u["id"], iss["bank_code"], iss["bank_name"], iss["holder_name"],
            iss["account_number"], iss["account_number"][-4:], iss["ifsc"],
            iss["card_last6"], iss["card_expiry"], upi_id, iss["initial_balance"],
            None, is_primary, int(time.time()),
        ),
    )
    con.execute("UPDATE issued_accounts SET linked_bank_id=? WHERE id=?", (bid, iss["id"]))
    con.commit()
    row = con.execute("SELECT * FROM bank_accounts WHERE id=?", (bid,)).fetchone()
    con.close()
    return {"bank": safe_bank_row(row)}


@app.post("/api/banks/add")
def add_custom_bank(req: AddCustomBankReq, authorization: Optional[str] = Header(default=None)):
    u = get_auth_user(authorization)
    code = req.bank_code.upper().strip()
    if code not in BANK_PRESETS:
        raise HTTPException(status_code=400, detail="Unsupported bank selected.")
    acct = "".join(ch for ch in req.account_number if ch.isdigit())
    last6 = "".join(ch for ch in req.card_last6 if ch.isdigit())
    exp = normalize_expiry(req.card_expiry)
    if len(acct) < 6:
        raise HTTPException(status_code=400, detail="Enter a valid bank account number (6+ digits).")
    if len(last6) != 6:
        raise HTTPException(status_code=400, detail="Enter exact last 6 digits of your debit card.")
    if len(exp) != 5 or "/" not in exp:
        raise HTTPException(status_code=400, detail="Expiry must be MM/YY (e.g., 08/29).")

    meta = BANK_PRESETS[code]
    ifsc = (req.ifsc.strip().upper() or f"{code[:4].ljust(4, 'X')}0001234")[:11]
    holder = (req.holder_name or u["name"]).strip()
    bal = max(0, min(int(req.initial_balance or 0), 10_000_000))

    con = db_conn()
    existing = con.execute("SELECT COUNT(*) FROM bank_accounts WHERE user_id=?", (u["id"],)).fetchone()[0]
    upi_id = make_unique_upi(con, u["mobile"], meta["handle"])
    bid = "bnk_" + uuid.uuid4().hex[:12]
    is_primary = 1 if existing == 0 else 0
    con.execute(
        """INSERT INTO bank_accounts (
            id, user_id, bank_code, bank_name, holder_name, account_number, acct_last4,
            ifsc, card_last6, card_expiry, upi_id, balance, pin_hash, is_primary, created_at
        ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (bid, u["id"], code, meta["name"], holder, acct, acct[-4:], ifsc, last6, exp, upi_id, bal, None, is_primary, int(time.time())),
    )
    con.commit()
    row = con.execute("SELECT * FROM bank_accounts WHERE id=?", (bid,)).fetchone()
    con.close()
    return {"bank": safe_bank_row(row)}


@app.post("/api/banks/primary")
def set_primary_bank(req: PrimaryReq, authorization: Optional[str] = Header(default=None)):
    u = get_auth_user(authorization)
    con = db_conn()
    if not con.execute("SELECT 1 FROM bank_accounts WHERE id=? AND user_id=?", (req.bank_id, u["id"])).fetchone():
        con.close()
        raise HTTPException(status_code=404, detail="Bank account not found.")
    con.execute("UPDATE bank_accounts SET is_primary=0 WHERE user_id=?", (u["id"],))
    con.execute("UPDATE bank_accounts SET is_primary=1 WHERE id=? AND user_id=?", (req.bank_id, u["id"]))
    con.commit()
    con.close()
    return {"ok": True}


@app.delete("/api/banks/{bank_id}")
def delete_bank(bank_id: str, authorization: Optional[str] = Header(default=None)):
    u = get_auth_user(authorization)
    con = db_conn()
    row = con.execute("SELECT is_primary FROM bank_accounts WHERE id=? AND user_id=?", (bank_id, u["id"])).fetchone()
    if not row:
        con.close()
        raise HTTPException(status_code=404, detail="Bank account not found.")
    con.execute("DELETE FROM bank_accounts WHERE id=? AND user_id=?", (bank_id, u["id"]))
    if row["is_primary"]:
        nxt = con.execute("SELECT id FROM bank_accounts WHERE user_id=? ORDER BY created_at ASC LIMIT 1", (u["id"],)).fetchone()
        if nxt:
            con.execute("UPDATE bank_accounts SET is_primary=1 WHERE id=?", (nxt["id"],))
    con.commit()
    con.close()
    return {"ok": True}


@app.post("/api/banks/set-pin")
def set_pin(req: SetPinReq, authorization: Optional[str] = Header(default=None)):
    u = get_auth_user(authorization)
    if not (req.new_pin.isdigit() and len(req.new_pin) == 4):
        raise HTTPException(status_code=400, detail="UPI PIN must be exactly 4 digits.")
    if req.new_pin != req.confirm_pin:
        raise HTTPException(status_code=400, detail="PINs do not match.")

    con = db_conn()
    row = con.execute("SELECT * FROM bank_accounts WHERE id=? AND user_id=?", (req.bank_id, u["id"])).fetchone()
    if not row:
        con.close()
        raise HTTPException(status_code=404, detail="Bank account not found.")

    if row["pin_hash"]:
        if not req.old_pin or not verify_secret(req.old_pin, row["pin_hash"]):
            con.close()
            raise HTTPException(status_code=401, detail="Current UPI PIN is incorrect.")
    else:
        # First-time PIN setup verifies Debit Card last 6 + Expiry MM/YY!
        last6 = "".join(ch for ch in (req.card_last6 or "") if ch.isdigit())
        exp = normalize_expiry(req.card_expiry or "")
        if last6 != row["card_last6"] or exp != row["card_expiry"]:
            con.close()
            raise HTTPException(status_code=401, detail="Debit Card last 6 digits or Expiry MM/YY is incorrect.")

    con.execute("UPDATE bank_accounts SET pin_hash=? WHERE id=?", (hash_secret(req.new_pin), req.bank_id))
    con.commit()
    con.close()
    return {"ok": True}


@app.post("/api/banks/balance")
def check_balance(req: BalanceReq, authorization: Optional[str] = Header(default=None)):
    u = get_auth_user(authorization)
    con = db_conn()
    row = con.execute("SELECT * FROM bank_accounts WHERE id=? AND user_id=?", (req.bank_id, u["id"])).fetchone()
    con.close()
    if not row:
        raise HTTPException(status_code=404, detail="Bank account not found.")
    if not row["pin_hash"]:
        raise HTTPException(status_code=400, detail="Set a UPI PIN for this bank account first.")
    if not verify_secret(req.pin, row["pin_hash"]):
        raise HTTPException(status_code=401, detail="Incorrect UPI PIN.")
    return {"bank_name": row["bank_name"], "acct_last4": row["acct_last4"], "upi_id": row["upi_id"], "balance": int(row["balance"])}


@app.get("/api/directory")
def get_directory(authorization: Optional[str] = Header(default=None)):
    u = get_auth_user(authorization)
    con = db_conn()
    rows = con.execute(
        """SELECT u.name, u.mobile, b.upi_id, b.bank_name, b.bank_code
           FROM users u
           JOIN bank_accounts b ON b.user_id = u.id AND b.is_primary = 1
           WHERE u.id != ?
           ORDER BY u.created_at DESC LIMIT 40""",
        (u["id"],),
    ).fetchall()
    con.close()
    return {
        "people": [
            {
                "name": r["name"],
                "mobile": r["mobile"],
                "upi_id": r["upi_id"],
                "bank_name": r["bank_name"],
                "color": BANK_PRESETS.get(r["bank_code"], {"color": "#5f259f"})["color"],
            }
            for r in rows
        ]
    }


@app.get("/api/lookup")
def lookup_recipient(q: str, authorization: Optional[str] = Header(default=None)):
    get_auth_user(authorization)
    val = q.strip()
    digits = "".join(ch for ch in val if ch.isdigit())
    con = db_conn()
    row = None
    if "@" in val:
        row = con.execute(
            """SELECT u.name, u.mobile, b.upi_id, b.bank_name
               FROM bank_accounts b JOIN users u ON b.user_id = u.id
               WHERE lower(b.upi_id) = lower(?)""",
            (val,),
        ).fetchone()
    elif len(digits) == 10:
        row = con.execute(
            """SELECT u.name, u.mobile, b.upi_id, b.bank_name
               FROM users u JOIN bank_accounts b ON b.user_id = u.id AND b.is_primary = 1
               WHERE u.mobile = ?""",
            (digits,),
        ).fetchone()
    con.close()
    if row:
        return {"found": True, "name": row["name"], "mobile": row["mobile"], "upi_id": row["upi_id"], "bank_name": row["bank_name"]}
    return {"found": False, "query": val}


@app.post("/api/pay")
def make_payment(req: PayReq, authorization: Optional[str] = Header(default=None)):
    u = get_auth_user(authorization)
    if req.amount <= 0:
        raise HTTPException(status_code=400, detail="Enter a valid amount greater than ₹0.")
    if not (req.pin.isdigit() and len(req.pin) == 4):
        raise HTTPException(status_code=400, detail="Enter your 4-digit UPI PIN.")

    con = db_conn()
    con.execute("BEGIN IMMEDIATE")
    try:
        sb = con.execute("SELECT * FROM bank_accounts WHERE id=? AND user_id=?", (req.from_bank_id, u["id"])).fetchone()
        if not sb:
            raise HTTPException(status_code=404, detail="Selected bank account not found.")
        if not sb["pin_hash"]:
            raise HTTPException(status_code=400, detail="Set your UPI PIN first.")
        if not verify_secret(req.pin, sb["pin_hash"]):
            raise HTTPException(status_code=401, detail="Incorrect UPI PIN.")
        if int(sb["balance"]) < req.amount:
            raise HTTPException(status_code=400, detail="Insufficient balance.")

        target = req.to_identifier.strip()
        digits = "".join(ch for ch in target if ch.isdigit())
        rb = None
        if "@" in target:
            rb = con.execute(
                """SELECT b.*, u.name AS owner_name FROM bank_accounts b
                   JOIN users u ON b.user_id = u.id WHERE lower(b.upi_id)=lower(?)""",
                (target,),
            ).fetchone()
        elif len(digits) == 10:
            rb = con.execute(
                """SELECT b.*, u.name AS owner_name FROM bank_accounts b
                   JOIN users u ON b.user_id = u.id WHERE u.mobile=? AND b.is_primary=1""",
                (digits,),
            ).fetchone()

        if rb and rb["id"] == sb["id"]:
            raise HTTPException(status_code=400, detail="Cannot pay the same bank account.")

        con.execute("UPDATE bank_accounts SET balance = balance - ? WHERE id=?", (req.amount, sb["id"]))
        if rb:
            con.execute("UPDATE bank_accounts SET balance = balance + ? WHERE id=?", (req.amount, rb["id"]))
            r_uid, r_name, r_upi, r_bid = rb["user_id"], rb["owner_name"], rb["upi_id"], rb["id"]
        else:
            r_uid, r_name, r_upi, r_bid = None, (req.to_name or target).strip(), (target if "@" in target else f"{digits or target}@upi"), None

        tx_id = "T" + time.strftime("%y%m%d") + str(uuid.uuid4().int)[:10]
        dt = time.strftime("%d %b %Y, %I:%M %p")
        con.execute(
            """INSERT INTO transactions (
                tx_id, created_at, date_time, sender_user_id, sender_name, sender_upi, sender_bank_id,
                receiver_user_id, receiver_name, receiver_upi, receiver_bank_id, amount, note, status
            ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (tx_id, int(time.time()), dt, u["id"], u["name"], sb["upi_id"], sb["id"], r_uid, r_name, r_upi, r_bid, req.amount, req.note.strip(), "Completed"),
        )
        con.commit()
    except HTTPException:
        con.rollback(); con.close(); raise
    except Exception as e:
        con.rollback(); con.close(); raise HTTPException(status_code=500, detail=f"Payment failed: {e}")

    con.close()
    return {
        "tx": {
            "tx_id": tx_id, "date_time": dt, "direction": "debit", "peer_name": r_name, "peer_upi": r_upi,
            "sender_name": u["name"], "sender_upi": sb["upi_id"], "receiver_name": r_name, "receiver_upi": r_upi,
            "amount": req.amount, "note": req.note.strip(), "status": "Completed",
        }
    }



@app.get("/sw.js")
def service_worker():
    from fastapi.responses import Response
    js = """self.addEventListener('install', e => self.skipWaiting());
self.addEventListener('activate', e => e.waitUntil(self.clients.claim()));
self.addEventListener('fetch', e => {});"""
    return Response(content=js, media_type="application/javascript")


@app.get("/manifest.json")
def pwa_manifest():
    return {
        "name": "KavachPay",
        "short_name": "KavachPay",
        "start_url": "/",
        "scope": "/",
        "orientation": "portrait",
        "display": "standalone",
        "background_color": "#5f259f",
        "theme_color": "#5f259f",
        "icons": [
            {
                "src": "data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 192 192'%3E%3Crect width='192' height='192' rx='44' fill='%235f259f'/%3E%3Ctext x='96' y='124' font-size='104' text-anchor='middle' fill='white' font-family='sans-serif' font-weight='bold'%3E₹%3C/text%3E%3C/svg%3E",
                "sizes": "192x192",
                "type": "image/svg+xml",
            }
        ],
    }


# ---------------------------------------------------------------------------
# ADMIN / BANK MANAGER CONSOLE (/admin)
# ---------------------------------------------------------------------------
@app.get("/admin", response_class=HTMLResponse)
def page_admin():
    return """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>KavachPay — Bank Admin Console</title>
<style>
*{box-sizing:border-box;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;}
body{margin:0;background:#f1f5f9;color:#0f172a;padding:16px;max-width:860px;margin:0 auto;}
.top{background:linear-gradient(135deg,#312e81,#5f259f);color:#fff;padding:16px 18px;border-radius:16px;display:flex;justify-content:space-between;align-items:center;margin-bottom:14px;}
.card{background:#fff;border:1px solid #e2e8f0;border-radius:16px;padding:16px;margin-bottom:14px;box-shadow:0 1px 4px rgba(0,0,0,.04);}
h2{margin:0 0 10px;font-size:16px;}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:10px;}
label{display:block;font-size:11.5px;font-weight:700;color:#475569;margin-bottom:4px;}
input,select{width:100%;padding:10px 12px;border:1.5px solid #cbd5e1;border-radius:10px;font-size:13.5px;}
button{padding:11px 16px;border:none;border-radius:10px;background:#5f259f;color:#fff;font-weight:700;font-size:14px;cursor:pointer;}
.btn-sm{padding:6px 10px;font-size:12px;background:#dc2626;border-radius:8px;}
.row{border:1px solid #e2e8f0;border-radius:12px;padding:11px 12px;margin-top:8px;background:#f8fafc;font-size:12.5px;display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap;}
.badge{font-size:10.5px;font-weight:800;padding:3px 8px;border-radius:999px;background:#fef3c7;color:#b45309;}
.badge.ok{background:#dcfce7;color:#15803d;}
.err{background:#fef2f2;color:#b91c1c;padding:9px 12px;border-radius:10px;font-size:12.5px;margin-bottom:10px;display:none;}
.okbox{background:#ecfdf5;color:#166534;padding:9px 12px;border-radius:10px;font-size:12.5px;margin-bottom:10px;display:none;}
</style></head>
<body>
<div class="top">
  <div><div style="font-size:18px;font-weight:900;">KavachPay — Bank Admin Console</div><div style="font-size:11.5px;opacity:.85;">Issue manual Bank Account No. &amp; Debit Card details for every user</div></div>
  <a href="/" style="color:#fff;text-decoration:none;background:rgba(255,255,255,.18);padding:8px 12px;border-radius:10px;font-size:12.5px;font-weight:700;">← Back to App</a>
</div>

<div id="gate" class="card" style="max-width:380px;margin:30px auto;">
  <h2>Enter Admin PIN</h2>
  <div id="gateErr" class="err"></div>
  <label>Admin PIN (default: 0000)</label>
  <input id="adminPinInp" type="password" value="0000" style="margin-bottom:12px;">
  <button style="width:100%;" onclick="loginAdmin()">Open Bank Console</button>
</div>

<div id="panel" style="display:none;">
  <div class="card">
    <h2>1. Issue Bank Account &amp; Debit Card to a Person</h2>
    <div id="issErr" class="err"></div>
    <div id="issOk" class="okbox"></div>
    <div class="grid">
      <div><label>Person Mobile (10 digits)</label><input id="iMob" maxlength="10" placeholder="9876543210"></div>
      <div><label>Account Holder Name</label><input id="iName" placeholder="e.g., Sk. Afaan"></div>
      <div><label>Bank</label><select id="iBank"></select></div>
      <div><label>Bank Account Number</label><input id="iAcct" placeholder="e.g., 402819203344"></div>
      <div><label>IFSC Code</label><input id="iIfsc" placeholder="SBIN0001234"></div>
      <div><label>Debit Card Number (16 digits)</label><input id="iCard" maxlength="19" placeholder="4532 1234 5678 9012"></div>
      <div><label>Expiry (MM/YY)</label><input id="iExp" maxlength="5" placeholder="08/29"></div>
      <div><label>CVV</label><input id="iCvv" maxlength="4" placeholder="123"></div>
      <div><label>Initial Balance (₹)</label><input id="iBal" type="number" value="50000"></div>
    </div>
    <div style="margin-top:12px;display:flex;gap:8px;flex-wrap:wrap;">
      <button onclick="issueAccount()">Issue Account &amp; Debit Card</button>
      <button type="button" onclick="autoFillCard()" style="background:#334155;">Auto-Generate Card #</button>
    </div>
  </div>

  <div class="card">
    <h2>2. All Issued Bank Accounts &amp; Debit Cards</h2>
    <div id="issuedList" style="font-size:12.5px;color:#64748b;">No accounts issued yet.</div>
  </div>

  <div class="card">
    <h2>3. Linked User Accounts (Live Balances)</h2>
    <div id="linkedList" style="font-size:12.5px;color:#64748b;">No user accounts linked yet.</div>
  </div>
</div>

<script>
let APIN = sessionStorage.getItem('kp_admin_pin') || '';
async function adminApi(path, opts={}){
  const r = await fetch(path, {...opts, headers:{'Content-Type':'application/json','x-admin-pin':APIN,...(opts.headers||{})}});
  const d = await r.json().catch(()=>({}));
  if(!r.ok) throw new Error(d.detail || 'Error');
  return d;
}
async function loginAdmin(){
  APIN = document.getElementById('adminPinInp').value.trim();
  const err = document.getElementById('gateErr'); err.style.display='none';
  try{
    await adminApi('/api/admin/login',{method:'POST'});
    sessionStorage.setItem('kp_admin_pin', APIN);
    document.getElementById('gate').style.display='none';
    document.getElementById('panel').style.display='block';
    loadAll();
  }catch(e){ err.textContent=e.message; err.style.display='block'; }
}
function autoFillCard(){
  const p = ()=>String(Math.floor(1000+Math.random()*9000));
  document.getElementById('iCard').value = `4532 ${p()} ${p()} ${p()}`;
  document.getElementById('iExp').value = '09/30';
  document.getElementById('iCvv').value = String(Math.floor(100+Math.random()*900));
  document.getElementById('iAcct').value = '4028' + String(Math.floor(10000000+Math.random()*89999999));
}
async function loadAll(){
  const d = await adminApi('/api/admin/overview');
  const sel = document.getElementById('iBank');
  if(!sel.options.length){
    sel.innerHTML = Object.entries(d.bank_presets).map(([k,v])=>`<option value="${k}">${v.name}</option>`).join('');
  }
  document.getElementById('issuedList').innerHTML = d.issued.length ? d.issued.map(x=>`
    <div class="row">
      <div>
        <b>${x.holder_name}</b> (${x.mobile}) &bull; <b>${x.bank_name}</b><br>
        A/C: <code>${x.account_number}</code> &bull; IFSC: <code>${x.ifsc}</code> &bull; Balance: <b>₹${x.initial_balance.toLocaleString('en-IN')}</b><br>
        Card: <code>${x.card_number}</code> &bull; Last 6: <b>${x.card_last6}</b> &bull; Exp: <b>${x.card_expiry}</b> &bull; CVV: <b>${x.card_cvv}</b>
      </div>
      <div style="display:flex;gap:6px;align-items:center;">
        <span class="badge ${x.linked_bank_id?'ok':''}">${x.linked_bank_id?'LINKED BY USER':'WAITING FOR USER'}</span>
        <button class="btn-sm" onclick="delIssued('${x.id}')">Delete</button>
      </div>
    </div>`).join('') : 'No issued accounts yet.';

  document.getElementById('linkedList').innerHTML = d.linked.length ? d.linked.map(x=>`
    <div class="row">
      <div>
        <b>${x.owner_name}</b> (${x.mobile}) &bull; <b>${x.bank_name}</b> &bull; <code>${x.upi_id}</code><br>
        A/C: <code>${x.account_number}</code> &bull; Card Last 6: <b>${x.card_last6}</b> (${x.card_expiry}) &bull; PIN: <b>${x.has_pin?'SET':'NOT SET'}</b>
      </div>
      <div style="font-size:16px;font-weight:900;color:#15803d;">₹${x.balance.toLocaleString('en-IN')}</div>
    </div>`).join('') : 'No user has linked a bank yet.';
}
async function issueAccount(){
  const err=document.getElementById('issErr'), ok=document.getElementById('issOk');
  err.style.display='none'; ok.style.display='none';
  try{
    const res = await adminApi('/api/admin/issue-account',{method:'POST',body:JSON.stringify({
      mobile:document.getElementById('iMob').value,
      holder_name:document.getElementById('iName').value,
      bank_code:document.getElementById('iBank').value,
      account_number:document.getElementById('iAcct').value,
      ifsc:document.getElementById('iIfsc').value,
      card_number:document.getElementById('iCard').value,
      card_expiry:document.getElementById('iExp').value,
      card_cvv:document.getElementById('iCvv').value,
      initial_balance:Number(document.getElementById('iBal').value||0)
    })});
    ok.textContent = `Issued! Give user Card Last 6: ${res.issued.card_last6} & Expiry: ${res.issued.card_expiry}`;
    ok.style.display='block';
    loadAll();
  }catch(e){ err.textContent=e.message; err.style.display='block'; }
}
async function delIssued(id){ await adminApi('/api/admin/issued/'+id,{method:'DELETE'}); loadAll(); }
if(APIN){ adminApi('/api/admin/login',{method:'POST'}).then(()=>{document.getElementById('gate').style.display='none';document.getElementById('panel').style.display='block';loadAll();}).catch(()=>{}); }
</script></body></html>"""


# ---------------------------------------------------------------------------
# MAIN MOBILE UPI APP (/)
# ---------------------------------------------------------------------------
@app.get("/", response_class=HTMLResponse)
def page_kavachpay():
    return """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,maximum-scale=1,user-scalable=no">
<title>KavachPay</title>
<link rel="manifest" href="/manifest.json">
<meta name="theme-color" content="#5f259f">
<meta name="mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-capable" content="yes">
<style>
:root{--brand:#5f259f;--brand-dark:#421177;--bg:#f2f4f8;--card:#fff;--ink:#111827;--muted:#6b7280;--line:#e5e7eb;}
*{box-sizing:border-box;-webkit-tap-highlight-color:transparent;}
html,body{margin:0;padding:0;background:#e5e9f0;color:var(--ink);font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;}
.app{max-width:440px;margin:0 auto;min-height:100vh;background:var(--bg);position:relative;padding-bottom:74px;box-shadow:0 0 32px rgba(0,0,0,.08);}
.screen{display:none;min-height:100vh;}
.screen.active{display:block;}
.auth-wrap{min-height:100vh;background:linear-gradient(160deg,#5f259f 0%,#3a0f6b 42%,#f2f4f8 42%);padding:34px 18px 28px;}
.auth-brand{text-align:center;color:#fff;margin-bottom:22px;}
.auth-logo{width:64px;height:64px;border-radius:18px;background:#fff;color:#5f259f;font-size:36px;font-weight:900;display:flex;align-items:center;justify-content:center;margin:0 auto 10px;box-shadow:0 10px 24px rgba(0,0,0,.22);}
.auth-card{background:#fff;border-radius:20px;padding:20px 18px;box-shadow:0 8px 28px rgba(15,23,42,.12);}
.topbar{background:linear-gradient(135deg,var(--brand),var(--brand-dark));color:#fff;padding:14px 16px 18px;border-radius:0 0 22px 22px;}
.tb-row{display:flex;align-items:center;justify-content:space-between;gap:10px;}
.tb-left{display:flex;align-items:center;gap:10px;cursor:pointer;}
.avatar-top{width:40px;height:40px;border-radius:13px;background:#fff;color:var(--brand);font-weight:900;font-size:18px;display:flex;align-items:center;justify-content:center;}
.icon-btn{width:35px;height:35px;border-radius:50%;background:rgba(255,255,255,.16);border:none;color:#fff;display:flex;align-items:center;justify-content:center;cursor:pointer;font-size:16px;}
.search-bar{margin-top:14px;background:#fff;border-radius:999px;padding:11px 16px;display:flex;align-items:center;gap:10px;color:#6b7280;font-size:14px;box-shadow:0 4px 12px rgba(0,0,0,.12);cursor:pointer;}
.sec{margin:12px 12px 0;background:var(--card);border-radius:16px;padding:15px 14px;box-shadow:0 1px 4px rgba(15,23,42,.05);}
.sec-h{display:flex;align-items:center;justify-content:space-between;margin-bottom:12px;}
.sec-t{font-size:15px;font-weight:700;}
.sec-link{font-size:12px;font-weight:700;color:var(--brand);cursor:pointer;}
.cta-bank{margin:12px 12px 0;background:#fffbeb;border:1.5px solid #fcd34d;border-radius:15px;padding:13px 14px;display:flex;align-items:center;justify-content:space-between;gap:10px;cursor:pointer;}
.cta-bank.issued{background:#ecfdf5;border-color:#6ee7b7;}
.grid4{display:grid;grid-template-columns:repeat(4,1fr);gap:8px;}
.tile{display:flex;flex-direction:column;align-items:center;gap:6px;cursor:pointer;padding:6px 2px;border-radius:12px;}
.tile-ico{width:46px;height:46px;border-radius:14px;background:var(--brand);color:#fff;display:flex;align-items:center;justify-content:center;box-shadow:0 3px 8px rgba(95,37,159,.22);}
.tile-ico svg{width:22px;height:22px;stroke:currentColor;fill:none;stroke-width:2;stroke-linecap:round;stroke-linejoin:round;}
.tile-lbl{font-size:11.5px;font-weight:600;color:#1f2937;text-align:center;}
.people{display:grid;grid-template-columns:repeat(4,1fr);gap:14px 6px;}
.person{display:flex;flex-direction:column;align-items:center;gap:5px;cursor:pointer;}
.p-ava{width:48px;height:48px;border-radius:50%;display:flex;align-items:center;justify-content:center;font-weight:800;font-size:17px;color:#fff;}
.p-name{font-size:11.5px;max-width:74px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;}
.bcard{border:1.5px solid var(--line);border-radius:14px;padding:13px;margin-bottom:10px;background:#fff;}
.bcard.primary{border-color:#a855f7;background:#faf5ff;}
.bcard-top{display:flex;align-items:center;justify-content:space-between;gap:8px;}
.bbadge{font-size:10px;font-weight:800;padding:3px 8px;border-radius:999px;background:#ede9fe;color:#5b21b6;}
.bbadge.warn{background:#fef3c7;color:#b45309;}
.bbadge.ok{background:#dcfce7;color:#15803d;}
.bactions{display:flex;flex-wrap:wrap;gap:6px;margin-top:10px;}
.chipbtn{padding:6px 11px;border-radius:999px;border:1px solid #d1d5db;background:#fff;font-size:11.5px;font-weight:700;cursor:pointer;}
.chipbtn.pri{background:var(--brand);border-color:var(--brand);color:#fff;}
.chipbtn.red{color:#dc2626;border-color:#fca5a5;}
.bnav{position:fixed;bottom:0;left:50%;transform:translateX(-50%);width:100%;max-width:440px;height:66px;background:#fff;border-top:1px solid var(--line);display:none;align-items:center;justify-content:space-around;z-index:40;}
.bn{display:flex;flex-direction:column;align-items:center;gap:3px;font-size:10.5px;font-weight:600;color:#6b7280;cursor:pointer;flex:1;padding:6px 0;}
.bn.active{color:var(--brand);}
.bn svg{width:22px;height:22px;stroke:currentColor;fill:none;stroke-width:2;stroke-linecap:round;stroke-linejoin:round;}
.bn-scan{width:52px;height:52px;border-radius:50%;background:var(--brand);color:#fff;display:flex;align-items:center;justify-content:center;margin-top:-22px;box-shadow:0 4px 14px rgba(95,37,159,.42);border:3px solid #fff;}
.bn-scan svg{width:24px;height:24px;stroke:#fff;fill:none;stroke-width:2;}
.subhead{background:#fff;padding:12px 14px;display:flex;align-items:center;gap:12px;border-bottom:1px solid var(--line);position:sticky;top:0;z-index:10;}
.back{background:none;border:none;font-size:22px;color:#111827;cursor:pointer;padding:2px 6px;}
.tabs{display:flex;gap:6px;background:#f1f5f9;padding:4px;border-radius:12px;margin-bottom:14px;}
.tab{flex:1;padding:9px 6px;border-radius:9px;text-align:center;font-size:12.5px;font-weight:700;color:#475569;cursor:pointer;}
.tab.active{background:#fff;color:var(--brand);box-shadow:0 1px 4px rgba(0,0,0,.08);}
.field{margin-bottom:12px;text-align:left;}
.field label{display:block;font-size:12px;font-weight:600;color:#374151;margin-bottom:5px;}
.field input,.field select{width:100%;padding:12px 14px;border-radius:12px;border:1.5px solid #d1d5db;font-size:14.5px;background:#fff;outline:none;}
.btn-primary{width:100%;padding:13px;border:none;border-radius:999px;background:var(--brand);color:#fff;font-size:15px;font-weight:700;cursor:pointer;}
.btn-sec{width:100%;padding:11px;border:1.5px solid #d1d5db;border-radius:999px;background:#fff;color:#111827;font-size:14px;font-weight:700;cursor:pointer;}
.err-box{background:#fef2f2;color:#b91c1c;border:1px solid #fecaca;padding:10px 12px;border-radius:10px;font-size:12.5px;margin-bottom:12px;display:none;}
.pay-body{padding:24px 18px 140px;text-align:center;}
.pay-ava{width:64px;height:64px;border-radius:50%;margin:0 auto 10px;display:flex;align-items:center;justify-content:center;font-size:26px;font-weight:800;color:#fff;}
.amt-wrap{display:flex;align-items:center;justify-content:center;gap:4px;margin:26px 0 14px;}
.amt-inp{font-size:46px;font-weight:800;border:none;background:transparent;width:205px;outline:none;text-align:left;}
.note-inp{width:100%;max-width:290px;margin:0 auto;display:block;padding:11px 16px;border-radius:999px;border:1px solid #d1d5db;background:#fff;font-size:13.5px;text-align:center;outline:none;}
.qchips{display:flex;justify-content:center;gap:8px;flex-wrap:wrap;margin-top:16px;}
.qchip{background:#fff;border:1px solid #d1d5db;border-radius:999px;padding:6px 14px;font-size:12.5px;font-weight:600;cursor:pointer;}
.pay-dock{position:fixed;bottom:0;left:50%;transform:translateX(-50%);width:100%;max-width:440px;background:#fff;border-top:1px solid var(--line);padding:12px 16px;z-index:50;}
.pin-screen{background:#fff;min-height:100vh;display:flex;flex-direction:column;justify-content:space-between;}
.pin-top{padding:12px 16px;border-bottom:1px solid var(--line);display:flex;align-items:center;justify-content:space-between;}
.pin-upi-tag{font-size:12px;font-weight:900;color:#1e3a8a;background:#e0e7ff;padding:4px 9px;border-radius:6px;}
.pin-meta{background:#f8fafc;padding:12px 16px;display:flex;justify-content:space-between;font-size:13px;border-bottom:1px solid var(--line);}
.pin-center{flex:1;display:flex;flex-direction:column;align-items:center;justify-content:center;padding:24px 16px;}
.pin-dots{display:flex;gap:18px;margin:16px 0;}
.pdot{width:18px;height:18px;border-radius:50%;border:2px solid #9ca3af;}
.pdot.filled{background:#1e3a8a;border-color:#1e3a8a;}
.pin-err{font-size:12.5px;color:#dc2626;font-weight:600;min-height:18px;text-align:center;}
.keypad{display:grid;grid-template-columns:repeat(3,1fr);background:#f1f5f9;border-top:1px solid #e2e8f0;}
.kbtn{padding:18px 0;font-size:23px;font-weight:600;color:#1e293b;background:#f8fafc;border:0.5px solid #e2e8f0;cursor:pointer;}
.kbtn.submit{background:#1e3a8a;color:#fff;}
.rcpt{min-height:100vh;background:#fff;display:flex;flex-direction:column;align-items:center;justify-content:space-between;padding:44px 20px 26px;text-align:center;}
.rcpt-circle{width:84px;height:84px;border-radius:50%;display:flex;align-items:center;justify-content:center;margin:0 auto 16px;background:#16a34a;color:#fff;}
.rcpt-amt{font-size:40px;font-weight:900;margin:8px 0 4px;}
.rcpt-box{width:100%;background:#f8fafc;border:1px solid var(--line);border-radius:14px;padding:14px;text-align:left;font-size:12.5px;margin-top:16px;}
.rrow{display:flex;justify-content:space-between;padding:6px 0;border-bottom:1px dashed #e5e7eb;gap:10px;}
.rrow:last-child{border-bottom:none;}
.hitem{display:flex;align-items:center;gap:12px;padding:12px 0;border-bottom:1px solid #f1f5f9;cursor:pointer;}
.hico{width:40px;height:40px;border-radius:12px;display:flex;align-items:center;justify-content:center;font-weight:800;flex-shrink:0;}
.hico.debit{background:#eef2ff;color:#4338ca;}
.hico.credit{background:#dcfce7;color:#15803d;}
.hmid{flex:1;min-width:0;}
.hname{font-size:14px;font-weight:700;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;}
.toast{position:fixed;bottom:80px;left:50%;transform:translateX(-50%);background:#111827;color:#fff;padding:10px 18px;border-radius:999px;font-size:12.5px;font-weight:600;z-index:120;display:none;max-width:90%;text-align:center;}
.modal-bg{position:fixed;inset:0;background:rgba(0,0,0,.45);display:none;align-items:flex-end;justify-content:center;z-index:90;}
.modal-bg.open{display:flex;}
.sheet{width:100%;max-width:440px;background:#fff;border-radius:22px 22px 0 0;padding:18px 16px 26px;max-height:88vh;overflow-y:auto;}
.sheet-h{display:flex;justify-content:space-between;align-items:center;margin-bottom:12px;}
</style>
</head>
<body>
<div class="app">

  <!-- 1. AUTH SCREEN (OPENS DIRECTLY HERE) -->
  <div id="scr-auth" class="screen active">
    <div class="auth-wrap">
      <div class="auth-brand">
        <div class="auth-logo">₹</div>
        <div style="font-size:24px;font-weight:900;">KavachPay</div>
        <div style="font-size:12.5px;opacity:.88;margin-top:4px;">Fast &amp; Simple UPI Payments</div>
      </div>
      <div class="auth-card">
        <div class="tabs">
          <div class="tab active" id="atab-login" onclick="switchAuth('login')">Login</div>
          <div class="tab" id="atab-reg" onclick="switchAuth('reg')">Create Account</div>
        </div>
        <div id="authErr" class="err-box"></div>
        <div class="field" id="authNameWrap" style="display:none;"><label>Full Name</label><input id="authName" placeholder="e.g., Sk. Afaan"></div>
        <div class="field"><label>Mobile Number (10 digits)</label><input id="authMobile" type="tel" maxlength="10" placeholder="9876543210"></div>
        <div class="field"><label>Password</label><input id="authPass" type="password" placeholder="Enter password"></div>
        <button class="btn-primary" id="authBtn" onclick="doAuth()">Login</button>
      </div>
      <div style="text-align:center;margin-top:18px;">
        <a href="/admin" style="font-size:12px;color:#64748b;text-decoration:none;font-weight:600;">Bank Admin Console →</a>
      </div>
    </div>
  </div>

  <!-- 2. HOME -->
  <div id="scr-home" class="screen">
    <div class="topbar">
      <div class="tb-row">
        <div class="tb-left" onclick="openTab('scr-banks')">
          <div class="avatar-top" id="userIni">₹</div>
          <div>
            <div style="font-size:16.5px;font-weight:800;" id="homeUserName">KavachPay</div>
            <div style="font-size:11px;opacity:.88;" id="homeUpiSub">Tap to add bank account</div>
          </div>
        </div>
        <div style="display:flex;gap:8px;">
          <button class="icon-btn" onclick="openMyQr()">▦</button>
          <button class="icon-btn" onclick="openProfileMenu()">☰</button>
        </div>
      </div>
      <div class="search-bar" onclick="openSendScreen()"><span>Pay by mobile number or UPI ID</span></div>
    </div>

        <div id="installBanner" class="cta-bank" style="display:none;background:#eef2ff;border-color:#a5b4fc;" onclick="installKavachApp()">
      <div><b style="color:#312e81;font-size:13.5px;display:block;">Install KavachPay App</b><span style="color:#4338ca;font-size:11.5px;">Add to your mobile home screen like PhonePe / GPay</span></div>
      <span style="background:#5f259f;color:#fff;font-size:11.5px;font-weight:800;padding:6px 12px;border-radius:999px;">Install</span>
    </div>

    <div id="issuedBanner" class="cta-bank issued" style="display:none;" onclick="openTab('scr-banks')">
      <div><b style="color:#065f46;font-size:13.5px;display:block;">Bank Account Ready to Link!</b><span style="color:#047857;font-size:11.5px;">Verify with your Debit Card last 6 digits &amp; Expiry</span></div>
      <span style="font-size:20px;font-weight:900;color:#059669;">→</span>
    </div>

    <div id="noBankBanner" class="cta-bank" style="display:none;" onclick="openTab('scr-banks')">
      <div><b style="color:#92400e;font-size:13.5px;display:block;">Link Your Bank Account</b><span style="color:#b45309;font-size:11.5px;">Add bank &amp; verify Debit Card to set your UPI PIN</span></div>
      <span style="font-size:20px;font-weight:900;color:#b45309;">+</span>
    </div>

    <div class="sec">
      <div class="sec-h"><div class="sec-t">Transfer Money</div><div class="sec-link" onclick="openBalancePicker()">Check Balance</div></div>
      <div class="grid4">
        <div class="tile" onclick="openSendScreen('mobile')"><div class="tile-ico"><svg viewBox="0 0 24 24"><path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/></svg></div><div class="tile-lbl">To Mobile</div></div>
        <div class="tile" onclick="openSendScreen('upi')"><div class="tile-ico"><svg viewBox="0 0 24 24"><path d="M3 10l9-6 9 6M4 10v8M9 10v8M15 10v8M20 10v8M2 18h20"/></svg></div><div class="tile-lbl">To UPI ID</div></div>
        <div class="tile" onclick="openTab('scr-banks')"><div class="tile-ico"><svg viewBox="0 0 24 24"><rect x="3" y="6" width="18" height="12" rx="2"/><circle cx="12" cy="12" r="2.5"/></svg></div><div class="tile-lbl">Bank &amp; PIN</div></div>
        <div class="tile" onclick="openBalancePicker()"><div class="tile-ico"><svg viewBox="0 0 24 24"><path d="M12 1v22M17 5H9.5a3.5 3.5 0 0 0 0 7h5a3.5 3.5 0 0 1 0 7H6"/></svg></div><div class="tile-lbl">Balance</div></div>
      </div>
    </div>

    <div class="sec">
      <div class="sec-h"><div class="sec-t">People on KavachPay</div><div class="sec-link" onclick="openSendScreen('mobile')">New Pay</div></div>
      <div id="peopleGrid" class="people"></div>
      <div id="noPeopleMsg" style="font-size:12.5px;color:#6b7280;display:none;">Friends who link their bank appear here automatically.</div>
    </div>

        <div class="sec">
      <div class="sec-h"><div class="sec-t">Recharge &amp; Pay Bills</div></div>
      <div class="grid4">
        <div class="tile" onclick="startPayTo('Jio Prepaid','jio@okaxis','#1d4ed8')"><div class="tile-ico" style="background:#eef2ff;color:#4338ca;box-shadow:none;"><svg viewBox="0 0 24 24"><rect x="7" y="2" width="10" height="20" rx="2"/><path d="M12 18h.01"/></svg></div><div class="tile-lbl">Mobile</div></div>
        <div class="tile" onclick="startPayTo('APSPDCL Power','apspdcl@sbi','#0e7490')"><div class="tile-ico" style="background:#eef2ff;color:#4338ca;box-shadow:none;"><svg viewBox="0 0 24 24"><path d="M13 2L3 14h7l-1 8 10-12h-7l1-8z"/></svg></div><div class="tile-lbl">Electricity</div></div>
        <div class="tile" onclick="startPayTo('Tata Play DTH','tataplay@hdfc','#9d174d')"><div class="tile-ico" style="background:#eef2ff;color:#4338ca;box-shadow:none;"><svg viewBox="0 0 24 24"><rect x="3" y="5" width="18" height="12" rx="2"/><path d="M8 21h8M12 17v4"/></svg></div><div class="tile-lbl">DTH</div></div>
        <div class="tile" onclick="startPayTo('NHAI FASTag','fastag@icici','#c2410c')"><div class="tile-ico" style="background:#eef2ff;color:#4338ca;box-shadow:none;"><svg viewBox="0 0 24 24"><path d="M5 17h14l-1.5-6h-11L5 17z"/><circle cx="7.5" cy="17" r="1.5"/><circle cx="16.5" cy="17" r="1.5"/></svg></div><div class="tile-lbl">FASTag</div></div>
      </div>
    </div>

    <div class="sec" style="margin-bottom:16px;">
      <div class="sec-h"><div class="sec-t">Recent Transactions</div><div class="sec-link" onclick="openTab('scr-history')">View All</div></div>
      <div id="homeRecent" style="font-size:13px;color:var(--muted);">No transactions yet.</div>
    </div>
  </div>

  <!-- 3. BANKS & ISSUED ACCOUNTS -->
  <div id="scr-banks" class="screen">
    <div class="subhead" style="justify-content:space-between;">
      <div style="font-size:18px;font-weight:800;">Banks &amp; UPI PIN</div>
      <button class="chipbtn pri" onclick="openAddBankSheet()">+ Add Bank</button>
    </div>
    <div style="padding:12px;">
      <div id="pendingIssuedWrap"></div>
      <div id="banksList"></div>
    </div>
  </div>

  <!-- 4. HISTORY -->
  <div id="scr-history" class="screen">
    <div class="subhead"><div style="font-size:18px;font-weight:800;">Transaction History</div></div>
    <div class="sec" style="margin-bottom:16px;"><div id="histList" style="font-size:13px;color:var(--muted);">No transactions yet.</div></div>
  </div>

  <!-- 5. SEND RECIPIENT -->
  <div id="scr-send" class="screen" style="background:#fff;">
    <div class="subhead"><button class="back" onclick="openTab('scr-home')">←</button><div style="font-size:17px;font-weight:800;">Send Money</div></div>
    <div style="padding:16px;">
      <div id="sendErr" class="err-box"></div>
      <div class="field"><label id="sendLbl">Mobile Number or UPI ID</label><input id="sendInput" placeholder="9876543210 or name@oksbi"></div>
      <button class="btn-primary" onclick="lookupAndContinue()">Continue</button>
    </div>
  </div>

  <!-- 6. AMOUNT -->
  <div id="scr-pay" class="screen" style="background:#fff;">
    <div class="subhead"><button class="back" onclick="openTab('scr-home')">←</button><div><div style="font-size:15px;font-weight:700;" id="pTopName">Paying...</div><div style="font-size:11.5px;color:var(--muted);" id="pTopUpi"></div></div></div>
    <div class="pay-body">
      <div class="pay-ava" id="pAva" style="background:#5f259f;">R</div>
      <div style="font-size:18px;font-weight:800;" id="pName"></div>
      <div style="font-size:12.5px;color:var(--muted);" id="pUpi"></div>
      <div class="amt-wrap"><span style="font-size:34px;font-weight:700;">₹</span><input id="pAmt" class="amt-inp" type="number" inputmode="numeric" value="100" oninput="updatePayBtn()"></div>
      <input id="pNote" class="note-inp" placeholder="Add a note (optional)">
      <div class="qchips"><div class="qchip" onclick="setAmt(100)">₹100</div><div class="qchip" onclick="setAmt(500)">₹500</div><div class="qchip" onclick="setAmt(1000)">₹1,000</div><div class="qchip" onclick="setAmt(5000)">₹5,000</div></div>
    </div>
    <div class="pay-dock">
      <div class="field" style="margin-bottom:8px;"><select id="payFromBank"></select></div>
      <button class="btn-primary" id="payNowBtn" onclick="startPayPin()">Pay ₹100</button>
    </div>
  </div>

  <!-- 7. UPI PIN KEYPAD -->
  <div id="scr-pin" class="screen">
    <div class="pin-screen">
      <div>
        <div class="pin-top"><div><div style="font-size:11px;color:#64748b;font-weight:600;" id="pinBankMeta">BANK</div><div style="font-size:14px;font-weight:700;" id="pinTitleLabel">Enter UPI PIN</div></div><div class="pin-upi-tag">UPI</div></div>
        <div class="pin-meta"><span id="pinMetaLeft"></span><b id="pinMetaRight"></b></div>
      </div>
      <div class="pin-center">
        <div style="font-size:13px;font-weight:700;letter-spacing:.08em;color:#374151;" id="pinPrompt">ENTER 4-DIGIT UPI PIN</div>
        <div class="pin-dots"><div class="pdot" id="d0"></div><div class="pdot" id="d1"></div><div class="pdot" id="d2"></div><div class="pdot" id="d3"></div></div>
        <div class="pin-err" id="pinErr"></div>
        <button onclick="cancelPin()" style="margin-top:16px;background:none;border:none;color:#64748b;font-size:12.5px;font-weight:600;cursor:pointer;">Cancel</button>
      </div>
      <div class="keypad">
        <button class="kbtn" onclick="pressKey('1')">1</button><button class="kbtn" onclick="pressKey('2')">2</button><button class="kbtn" onclick="pressKey('3')">3</button>
        <button class="kbtn" onclick="pressKey('4')">4</button><button class="kbtn" onclick="pressKey('5')">5</button><button class="kbtn" onclick="pressKey('6')">6</button>
        <button class="kbtn" onclick="pressKey('7')">7</button><button class="kbtn" onclick="pressKey('8')">8</button><button class="kbtn" onclick="pressKey('9')">9</button>
        <button class="kbtn" onclick="pressKey('back')">⌫</button><button class="kbtn" onclick="pressKey('0')">0</button><button class="kbtn submit" onclick="submitPin()">✓</button>
      </div>
    </div>
  </div>

  <!-- 8. RECEIPT -->
  <div id="scr-receipt" class="screen">
    <div class="rcpt">
      <div style="width:100%;">
        <div class="rcpt-circle"><svg width="42" height="42" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3"><path d="M20 6L9 17l-5-5"/></svg></div>
        <div id="rcptHeading" style="font-size:21px;font-weight:800;color:#15803d;">Paid Successfully</div>
        <div id="rcptAmt" class="rcpt-amt">₹0</div>
        <div id="rcptPeer" style="font-size:15px;font-weight:700;"></div>
        <div id="rcptPeerUpi" style="font-size:12.5px;color:var(--muted);"></div>
        <div class="rcpt-box">
          <div class="rrow"><span>UPI Ref No.</span><b id="rcptRef"></b></div>
          <div class="rrow"><span>Date &amp; Time</span><b id="rcptTime"></b></div>
          <div class="rrow"><span>From</span><b id="rcptFrom"></b></div>
          <div class="rrow"><span>To</span><b id="rcptTo"></b></div>
          <div class="rrow"><span>Note</span><b id="rcptNote">-</b></div>
        </div>
      </div>
      <div style="width:100%;display:flex;flex-direction:column;gap:10px;margin-top:20px;">
        <button class="btn-sec" onclick="shareReceipt()">Share Receipt</button>
        <button class="btn-primary" onclick="openTab('scr-home')">Done</button>
      </div>
    </div>
  </div>

  <!-- BOTTOM NAV -->
  <div class="bnav" id="bottomNav">
    <div class="bn active" id="nav-home" onclick="openTab('scr-home')"><svg viewBox="0 0 24 24"><path d="M3 10.5L12 3l9 7.5V20a1 1 0 0 1-1 1h-5v-6H9v6H4a1 1 0 0 1-1-1z"/></svg><span>Home</span></div>
    <div class="bn" id="nav-banks" onclick="openTab('scr-banks')"><svg viewBox="0 0 24 24"><path d="M3 10l9-6 9 6M4 10v8M9 10v8M15 10v8M20 10v8M2 18h20"/></svg><span>Banks</span></div>
    <div class="bn" id="nav-history" onclick="openTab('scr-history')"><svg viewBox="0 0 24 24"><path d="M12 8v4l3 2"/><circle cx="12" cy="12" r="9"/></svg><span>History</span></div>
  </div>
</div>

<div class="modal-bg" id="sheetModal" onclick="if(event.target===this)closeSheet()"><div class="sheet" id="sheetBody"></div></div>
<div class="toast" id="toast"></div>

<script>
let TOKEN = localStorage.getItem('kp_token') || '';
let ME = null, authMode = 'login', curPay = null, lastTx = null, pinCtx = null, pinBuf = '';

async function api(path, opts={}){
  const headers = {'Content-Type':'application/json', ...(opts.headers||{})};
  if(TOKEN) headers['Authorization'] = 'Bearer ' + TOKEN;
  const r = await fetch(path, {...opts, headers});
  let d = {}; try{ d = await r.json(); }catch(e){}
  if(!r.ok){ const err = new Error(d.detail || 'Error'); err.status = r.status; throw err; }
  return d;
}
function showScreen(id){
  document.querySelectorAll('.screen').forEach(s=>s.classList.remove('active'));
  document.getElementById(id).classList.add('active');
  document.getElementById('bottomNav').style.display = ['scr-home','scr-banks','scr-history'].includes(id) ? 'flex' : 'none';
}
function openTab(id){
  showScreen(id);
  ['home','banks','history'].forEach(k=>document.getElementById('nav-'+k).classList.toggle('active', id==='scr-'+k));
  refreshAll();
}
function switchAuth(m){
  authMode = m;
  document.getElementById('atab-login').classList.toggle('active', m==='login');
  document.getElementById('atab-reg').classList.toggle('active', m==='reg');
  document.getElementById('authNameWrap').style.display = m==='reg' ? 'block' : 'none';
  document.getElementById('authBtn').textContent = m==='reg' ? 'Create Account' : 'Login';
  document.getElementById('authErr').style.display = 'none';
}
async function doAuth(){
  const errEl = document.getElementById('authErr'); errEl.style.display='none';
  try{
    const url = authMode==='reg' ? '/api/auth/register' : '/api/auth/login';
    const body = authMode==='reg'
      ? {name:authName.value.trim(), mobile:authMobile.value.trim(), password:authPass.value}
      : {mobile:authMobile.value.trim(), password:authPass.value};
    const d = await api(url, {method:'POST', body:JSON.stringify(body)});
    TOKEN = d.token; localStorage.setItem('kp_token', TOKEN); authPass.value='';
    await refreshAll(); openTab('scr-home');
  }catch(e){ errEl.textContent=e.message; errEl.style.display='block'; }
}
async function logout(){
  try{ await api('/api/auth/logout',{method:'POST'}); }catch(e){}
  TOKEN=''; ME=null; localStorage.removeItem('kp_token'); closeSheet(); showScreen('scr-auth');
}
async function refreshAll(){
  if(!TOKEN){ showScreen('scr-auth'); return; }
  try{
    ME = await api('/api/me');
    const dir = await api('/api/directory');
    renderHome(dir.people || []);
    renderBanks();
    document.getElementById('histList').innerHTML = renderTxRows(ME.transactions);
  }catch(e){
    if(e.status===401){ TOKEN=''; localStorage.removeItem('kp_token'); showScreen('scr-auth'); }
  }
}
function renderHome(people){
  userIni.textContent = ME.user.name[0].toUpperCase();
  homeUserName.textContent = ME.user.name;
  const p = ME.banks.find(b=>b.is_primary) || ME.banks[0];
  homeUpiSub.textContent = p ? p.upi_id : 'Tap to link bank account';
  issuedBanner.style.display = (ME.pending_issued && ME.pending_issued.length) ? 'flex' : 'none';
  noBankBanner.style.display = (!ME.banks.length && !(ME.pending_issued||[]).length) ? 'flex' : 'none';
  if(!people.length){ peopleGrid.innerHTML=''; noPeopleMsg.style.display='block'; }
  else {
    noPeopleMsg.style.display='none';
    peopleGrid.innerHTML = people.map(x=>`<div class="person" onclick="startPayTo('${esc(x.name)}','${esc(x.upi_id)}','${x.color}')"><div class="p-ava" style="background:${x.color};">${x.name[0].toUpperCase()}</div><div class="p-name">${esc(x.name)}</div></div>`).join('');
  }
  homeRecent.innerHTML = renderTxRows(ME.transactions.slice(0,4));
}
function renderBanks(){
  pendingIssuedWrap.innerHTML = (ME.pending_issued||[]).map(x=>`
    <div class="bcard" style="border-color:#10b981;background:#ecfdf5;">
      <div class="bcard-top">
        <div>
          <div style="font-size:14px;font-weight:800;color:#065f46;">${esc(x.bank_name)} ••${x.acct_last4}</div>
          <div style="font-size:11.5px;color:#047857;">Issued by Bank Admin &bull; Ready to activate</div>
        </div>
        <span class="bbadge ok">READY</span>
      </div>
      <div class="bactions"><button class="chipbtn pri" onclick="openVerifyIssuedSheet('${x.id}','${esc(x.bank_name)} ••${x.acct_last4}')">Verify Debit Card &amp; Link</button></div>
    </div>`).join('');

  banksList.innerHTML = ME.banks.length ? ME.banks.map(b=>`
    <div class="bcard ${b.is_primary?'primary':''}">
      <div class="bcard-top">
        <div>
          <div style="font-size:14.5px;font-weight:800;">${esc(b.bank_name)} ••${b.acct_last4}</div>
          <div style="font-size:12px;color:#6b7280;">${esc(b.upi_id)}</div>
          <div style="font-size:11px;color:#6b7280;">IFSC: ${esc(b.ifsc)} &bull; Card: ••${b.card_last6}</div>
        </div>
        <div style="display:flex;flex-direction:column;gap:4px;align-items:flex-end;">
          ${b.is_primary?'<span class="bbadge">PRIMARY</span>':''}
          <span class="bbadge ${b.has_pin?'ok':'warn'}">${b.has_pin?'PIN SET':'NO PIN'}</span>
        </div>
      </div>
      <div class="bactions">
        <button class="chipbtn pri" onclick="openCheckBalancePin('${b.id}')">Check Balance</button>
        <button class="chipbtn" onclick="openSetPinFlow('${b.id}',${b.has_pin})">${b.has_pin?'Change PIN':'Set UPI PIN'}</button>
        ${b.is_primary?'':`<button class="chipbtn" onclick="setPrimary('${b.id}')">Make Primary</button>`}
        <button class="chipbtn red" onclick="removeBank('${b.id}')">Remove</button>
      </div>
    </div>`).join('') : '<div style="text-align:center;color:#6b7280;padding:18px;font-size:13px;">No linked bank accounts yet.</div>';
}
function renderTxRows(items){
  if(!items || !items.length) return '<div style="font-size:13px;color:#6b7280;text-align:center;padding:12px 0;">No transactions yet.</div>';
  return items.map(x=>{
    const cr = x.direction==='credit';
    return `<div class="hitem" onclick="showTxById('${x.tx_id}')"><div class="hico ${cr?'credit':'debit'}">${cr?'↙':'↗'}</div><div class="hmid"><div class="hname">${cr?'Received from ':'Paid to '}${esc(x.peer_name)}</div><div style="font-size:11.5px;color:#6b7280;">${esc(x.date_time)}</div></div><div style="text-align:right;"><div style="font-size:14.5px;font-weight:800;color:${cr?'#15803d':'#111827'};">${cr?'+':'-'}₹${x.amount.toLocaleString('en-IN')}</div></div></div>`;
  }).join('');
}
function openVerifyIssuedSheet(issuedId, label){
  openSheet(`
    <div class="sheet-h"><b style="font-size:16px;">Verify Debit Card</b><button class="back" onclick="closeSheet()">×</button></div>
    <div style="font-size:12.5px;color:#475569;margin-bottom:10px;">Linking <b>${label}</b>. Enter the exact Debit Card details given by your Bank Admin:</div>
    <div id="viErr" class="err-box"></div>
    <div class="field"><label>Last 6 Digits of Debit Card</label><input id="viLast6" maxlength="6" type="tel" placeholder="123456"></div>
    <div class="field"><label>Valid Thru (MM/YY)</label><input id="viExp" maxlength="5" placeholder="08/29"></div>
    <button class="btn-primary" onclick="submitVerifyIssued('${issuedId}')">Verify &amp; Link Bank</button>
  `);
}
async function submitVerifyIssued(issuedId){
  const err=document.getElementById('viErr'); err.style.display='none';
  try{
    const l6=viLast6.value.trim(), exp=viExp.value.trim();
    const d = await api('/api/banks/link-issued',{method:'POST',body:JSON.stringify({issued_id:issuedId, card_last6:l6, card_expiry:exp})});
    closeSheet(); await refreshAll();
    showToast('Bank verified! Now set your 4-digit UPI PIN.');
    openSetPinFlow(d.bank.id, false, l6, exp);
  }catch(e){ err.textContent=e.message; err.style.display='block'; }
}
function openAddBankSheet(){
  const opts = Object.entries(ME.bank_presets||{}).map(([k,v])=>`<option value="${k}">${v.name}</option>`).join('');
  openSheet(`
    <div class="sheet-h"><b style="font-size:16px;">Add Bank Account</b><button class="back" onclick="closeSheet()">×</button></div>
    <div id="abErr" class="err-box"></div>
    <div class="field"><label>Select Bank</label><select id="abCode">${opts}</select></div>
    <div class="field"><label>Account Holder Name</label><input id="abHolder" value="${esc(ME.user.name)}"></div>
    <div class="field"><label>Bank Account Number</label><input id="abAcct" type="tel" placeholder="402819203344"></div>
    <div class="field"><label>IFSC Code</label><input id="abIfsc" placeholder="SBIN0001234"></div>
    <div class="field"><label>Debit Card Last 6 Digits</label><input id="abLast6" maxlength="6" type="tel" placeholder="123456"></div>
    <div class="field"><label>Card Expiry (MM/YY)</label><input id="abExp" maxlength="5" placeholder="08/29"></div>
    <div class="field"><label>Starting Balance (₹)</label><input id="abBal" type="number" value="50000"></div>
    <button class="btn-primary" onclick="submitAddBank()">Add Bank &amp; Set UPI PIN</button>
  `);
}
async function submitAddBank(){
  const err=document.getElementById('abErr'); err.style.display='none';
  try{
    const l6=abLast6.value.trim(), exp=abExp.value.trim();
    const d = await api('/api/banks/add',{method:'POST',body:JSON.stringify({
      bank_code:abCode.value, holder_name:abHolder.value, account_number:abAcct.value, ifsc:abIfsc.value,
      card_last6:l6, card_expiry:exp, initial_balance:Number(abBal.value||0)
    })});
    closeSheet(); await refreshAll();
    openSetPinFlow(d.bank.id, false, l6, exp);
  }catch(e){ err.textContent=e.message; err.style.display='block'; }
}
async function setPrimary(id){ await api('/api/banks/primary',{method:'POST',body:JSON.stringify({bank_id:id})}); refreshAll(); }
async function removeBank(id){ await api('/api/banks/'+id,{method:'DELETE'}); refreshAll(); }
function openBalancePicker(){ if(!ME.banks.length){ openTab('scr-banks'); return; } const b=ME.banks.find(x=>x.is_primary)||ME.banks[0]; openCheckBalancePin(b.id); }
function openCheckBalancePin(bankId){
  const b=ME.banks.find(x=>x.id===bankId); if(!b) return;
  if(!b.has_pin){ openSetPinFlow(bankId, false); return; }
  startPin({mode:'balance', bankId, returnScreen:'scr-banks', title:'Check Balance', bankMeta:`${b.bank_name} ••${b.acct_last4}`, left:b.upi_id, right:'Balance', prompt:'ENTER 4-DIGIT UPI PIN'});
}
function openSetPinFlow(bankId, hasPin, cardLast6, cardExpiry){
  const b=ME.banks.find(x=>x.id===bankId); if(!b) return;
  if(hasPin){
    startPin({mode:'change-old', bankId, returnScreen:'scr-banks', title:'Change UPI PIN', bankMeta:`${b.bank_name} ••${b.acct_last4}`, left:b.upi_id, right:'Step 1/3', prompt:'ENTER CURRENT 4-DIGIT PIN'});
  } else if(cardLast6 && cardExpiry){
    startPin({mode:'set-new', bankId, cardLast6, cardExpiry, returnScreen:'scr-banks', title:'Set UPI PIN', bankMeta:`${b.bank_name} ••${b.acct_last4}`, left:b.upi_id, right:'Step 1/2', prompt:'CREATE 4-DIGIT UPI PIN'});
  } else {
    openSheet(`
      <div class="sheet-h"><b style="font-size:16px;">Verify Debit Card</b><button class="back" onclick="closeSheet()">×</button></div>
      <div id="spErr" class="err-box"></div>
      <div class="field"><label>Last 6 Digits of Debit Card</label><input id="spLast6" maxlength="6" type="tel" placeholder="123456"></div>
      <div class="field"><label>Expiry (MM/YY)</label><input id="spExp" maxlength="5" placeholder="08/29"></div>
      <button class="btn-primary" onclick="closeSheet();startPin({mode:'set-new',bankId:'${bankId}',cardLast6:spLast6.value.trim(),cardExpiry:spExp.value.trim(),returnScreen:'scr-banks',title:'Set UPI PIN',bankMeta:'${esc(b.bank_name)} ••${b.acct_last4}',left:'${esc(b.upi_id)}',right:'Step 1/2',prompt:'CREATE 4-DIGIT UPI PIN'})">Continue to Set PIN</button>
    `);
  }
}
function openSendScreen(m){
  if(!ME.banks.length){ openTab('scr-banks'); showToast('Add a bank account first'); return; }
  sendErr.style.display='none'; sendLbl.textContent = m==='upi'?'Enter UPI ID':'Mobile Number or UPI ID';
  sendInput.value=''; showScreen('scr-send');
}
async function lookupAndContinue(){
  sendErr.style.display='none';
  const q=sendInput.value.trim(); if(!q){ sendErr.textContent='Enter mobile or UPI ID'; sendErr.style.display='block'; return; }
  const res=await api('/api/lookup?q='+encodeURIComponent(q));
  if(res.found) startPayTo(res.name, res.upi_id, '#5f259f');
  else startPayTo(q, q.includes('@')?q:(q+'@upi'), '#2563eb');
}
function startPayTo(name, upi, color){
  if(!ME.banks.length){ openTab('scr-banks'); return; }
  curPay={name, upi, color:color||'#5f259f'};
  pTopName.textContent='Paying '+name; pTopUpi.textContent=upi; pAva.textContent=name[0].toUpperCase(); pAva.style.background=curPay.color;
  pName.textContent=name; pUpi.textContent=upi; pAmt.value=100; pNote.value='';
  payFromBank.innerHTML = ME.banks.map(b=>`<option value="${b.id}" ${b.is_primary?'selected':''}>${esc(b.bank_name)} ••${b.acct_last4}</option>`).join('');
  updatePayBtn(); showScreen('scr-pay');
}
function setAmt(v){ pAmt.value=v; updatePayBtn(); }
function updatePayBtn(){ payNowBtn.textContent = 'Pay ₹' + Number(pAmt.value||0).toLocaleString('en-IN'); }
function startPayPin(){
  const bankId=payFromBank.value, b=ME.banks.find(x=>x.id===bankId), amt=Number(pAmt.value||0);
  if(amt<=0){ showToast('Enter valid amount'); return; }
  if(!b.has_pin){ openSetPinFlow(b.id, false); return; }
  curPay.bankId=bankId; curPay.amount=amt; curPay.note=pNote.value.trim();
  startPin({mode:'pay', bankId, returnScreen:'scr-pay', title:'To: '+curPay.name, bankMeta:`${b.bank_name} ••${b.acct_last4}`, left:'Sending:', right:'₹'+amt.toLocaleString('en-IN'), prompt:'ENTER 4-DIGIT UPI PIN'});
}
function startPin(ctx){
  pinCtx=ctx; pinBuf=''; pinBankMeta.textContent=ctx.bankMeta; pinTitleLabel.textContent=ctx.title;
  pinMetaLeft.textContent=ctx.left||''; pinMetaRight.textContent=ctx.right||''; pinPrompt.textContent=ctx.prompt;
  pinErr.textContent=''; updateDots(); showScreen('scr-pin');
}
function cancelPin(){ showScreen(pinCtx && pinCtx.returnScreen ? pinCtx.returnScreen : 'scr-home'); }
function pressKey(k){ if(k==='back') pinBuf=pinBuf.slice(0,-1); else if(pinBuf.length<4) pinBuf+=k; pinErr.textContent=''; updateDots(); }
function updateDots(){ for(let i=0;i<4;i++) document.getElementById('d'+i).classList.toggle('filled', i<pinBuf.length); }
function playUpiChime(){
  try{ const c=new (window.AudioContext||window.webkitAudioContext)(), n=c.currentTime;
    [[523.25,0],[659.25,0.11],[783.99,0.22]].forEach(([f,t])=>{const o=c.createOscillator(),g=c.createGain();o.frequency.value=f;g.gain.setValueAtTime(0.001,n+t);g.gain.exponentialRampToValueAtTime(0.18,n+t+0.02);g.gain.exponentialRampToValueAtTime(0.001,n+t+0.28);o.connect(g);g.connect(c.destination);o.start(n+t);o.stop(n+t+0.3);});
  }catch(e){}
}
async function submitPin(){
  if(pinBuf.length<4){ pinErr.textContent='Enter 4 digits'; return; }
  const entered=pinBuf;
  try{
    if(pinCtx.mode==='change-old'){ startPin({...pinCtx, mode:'set-new', oldPin:entered, right:'Step 2/3', prompt:'ENTER NEW 4-DIGIT PIN'}); return; }
    if(pinCtx.mode==='set-new'){ startPin({...pinCtx, mode:'confirm-new', newPin:entered, right:pinCtx.oldPin?'Step 3/3':'Step 2/2', prompt:'CONFIRM 4-DIGIT PIN'}); return; }
    if(pinCtx.mode==='confirm-new'){
      await api('/api/banks/set-pin',{method:'POST',body:JSON.stringify({bank_id:pinCtx.bankId, old_pin:pinCtx.oldPin||null, card_last6:pinCtx.cardLast6||null, card_expiry:pinCtx.cardExpiry||null, new_pin:pinCtx.newPin, confirm_pin:entered})});
      showToast('UPI PIN set successfully!'); openTab('scr-banks'); return;
    }
    if(pinCtx.mode==='balance'){
      const b=await api('/api/banks/balance',{method:'POST',body:JSON.stringify({bank_id:pinCtx.bankId, pin:entered})});
      openTab('scr-banks');
      openSheet(`<div class="sheet-h"><b style="font-size:16px;">Bank Balance</b><button class="back" onclick="closeSheet()">×</button></div><div style="text-align:center;padding:18px 0;"><div style="font-size:13px;color:#6b7280;">${esc(b.bank_name)} ••${b.acct_last4}</div><div style="font-size:36px;font-weight:900;margin:8px 0;">₹${b.balance.toLocaleString('en-IN')}.00</div></div><button class="btn-primary" onclick="closeSheet()">Done</button>`);
      return;
    }
    if(pinCtx.mode==='pay'){
      const r=await api('/api/pay',{method:'POST',body:JSON.stringify({from_bank_id:curPay.bankId, to_identifier:curPay.upi, to_name:curPay.name, amount:curPay.amount, note:curPay.note, pin:entered})});
      lastTx=r.tx; showReceipt(r.tx, true); refreshAll();
    }
  }catch(e){ pinErr.textContent=e.message; pinBuf=''; updateDots(); }
}
function showTxById(id){ const t=(ME.transactions||[]).find(x=>x.tx_id===id); if(t){ lastTx=t; showReceipt(t,false); } }
function showReceipt(tx, sound){
  const cr=tx.direction==='credit';
  rcptHeading.textContent=cr?'Received Successfully':'Paid Successfully';
  rcptAmt.textContent=(cr?'+':'')+'₹'+tx.amount.toLocaleString('en-IN');
  rcptPeer.textContent=tx.peer_name; rcptPeerUpi.textContent=tx.peer_upi;
  rcptRef.textContent=tx.tx_id; rcptTime.textContent=tx.date_time;
  rcptFrom.textContent=tx.sender_upi; rcptTo.textContent=tx.receiver_upi; rcptNote.textContent=tx.note||'-';
  showScreen('scr-receipt'); if(sound) playUpiChime();
}
function shareReceipt(){
  if(!lastTx) return;
  const txt=`KavachPay Receipt\nAmount: ₹${lastTx.amount}\nFrom: ${lastTx.sender_upi}\nTo: ${lastTx.receiver_upi}\nRef: ${lastTx.tx_id}`;
  if(navigator.share) navigator.share({title:'Receipt', text:txt}).catch(()=>{});
  else if(navigator.clipboard){ navigator.clipboard.writeText(txt); showToast('Receipt copied'); }
}
function openMyQr(){
  const p=ME.banks.find(b=>b.is_primary)||ME.banks[0]; if(!p){ openTab('scr-banks'); return; }
  openSheet(`<div class="sheet-h"><b style="font-size:16px;">My UPI ID</b><button class="back" onclick="closeSheet()">×</button></div><div style="text-align:center;padding:14px 0;"><div style="font-size:16px;font-weight:800;">${esc(ME.user.name)}</div><div style="font-size:14px;color:#5f259f;font-weight:700;margin:8px 0 14px;">${esc(p.upi_id)}</div><button class="btn-sec" onclick="navigator.clipboard&&navigator.clipboard.writeText('${esc(p.upi_id)}');showToast('Copied')">Copy UPI ID</button></div>`);
}
function openProfileMenu(){
  openSheet(`<div class="sheet-h"><b style="font-size:16px;">My Account</b><button class="back" onclick="closeSheet()">×</button></div><div style="padding:12px;background:#f8fafc;border-radius:12px;margin-bottom:12px;"><b>${esc(ME.user.name)}</b><br><span style="font-size:12.5px;color:#6b7280;">Mobile: ${esc(ME.user.mobile)}</span></div><button class="btn-sec" style="margin-bottom:10px;" onclick="closeSheet();openTab('scr-banks')">Manage Banks &amp; UPI PINs</button><button class="btn-primary" style="background:#dc2626;" onclick="logout()">Logout</button>`);
}
function openSheet(h){ sheetBody.innerHTML=h; sheetModal.classList.add('open'); }
function closeSheet(){ sheetModal.classList.remove('open'); }
function showToast(m){ toast.textContent=m; toast.style.display='block'; clearTimeout(window._t); window._t=setTimeout(()=>toast.style.display='none',2400); }
function esc(s){ return String(s||'').replace(/[&<>"']/g,m=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[m])); }

let deferredPrompt = null;
if ('serviceWorker' in navigator) {
  navigator.serviceWorker.register('/sw.js').catch(()=>{});
}
window.addEventListener('beforeinstallprompt', (e) => {
  e.preventDefault();
  deferredPrompt = e;
  const b = document.getElementById('installBanner');
  if (b) b.style.display = 'flex';
});
async function installKavachApp() {
  if (deferredPrompt) {
    deferredPrompt.prompt();
    await deferredPrompt.userChoice;
    deferredPrompt = null;
    const b = document.getElementById('installBanner');
    if (b) b.style.display = 'none';
  } else {
    showToast('Chrome 3 dots (⋮) -> Add to Home screen / Install app');
  }
}

if(TOKEN){ refreshAll().then(()=>openTab('scr-home')); }
</script>
</body>
</html>"""


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8002"))
    uvicorn.run(app, host="0.0.0.0", port=port)