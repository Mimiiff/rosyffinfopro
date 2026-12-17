import os
import json
import time
import binascii
import logging
import threading
import itertools
from datetime import datetime

try:
    from zoneinfo import ZoneInfo
    TIMEZONE_AVAILABLE = True
except ImportError:
    TIMEZONE_AVAILABLE = False

import requests
from flask import Flask, jsonify, request
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

from Crypto.Cipher import AES
from Crypto.Util.Padding import pad

from data_pb2 import AccountPersonalShowInfo
import uid_generator_pb2


# ============================================================
# Flask Setup
# ============================================================

app = Flask(__name__)
app.json.sort_keys = False


# ============================================================
# Logging Setup
# ============================================================

logging.basicConfig(
    level=logging.INFO,
    format="[%(asctime)s] %(levelname)s - %(message)s"
)
logger = logging.getLogger(__name__)


# ============================================================
# Configuration
# ============================================================

RELEASE_VERSION = os.getenv("RELEASE_VERSION", "OB56")
USER_AGENT = "Dalvik/2.1.0 (Linux; U; Android 9; ASUS_Z01QD Build/PI)"

DEFAULT_KEY = "4>!?DMF*4U+:T$.4"
DEFAULT_IV = "tru1*eN!tIC.b}j~"

IND_JWT_URL = os.getenv("JWT_URL", "https://kawsarxjwt.lovable.app/api/public/token")
JWT_CACHE_SECONDS = int(os.getenv("JWT_CACHE_SECONDS", "600"))

ACCOUNTS_FILE = os.getenv("ACCOUNTS_FILE", "accounts.json")

RAW_API_KEYS = os.getenv("API_KEYS", "chikuupie,default-secret-key")
VALID_API_KEYS = {k.strip() for k in RAW_API_KEYS.split(",") if k.strip()}
REQUIRE_API_KEY = os.getenv("REQUIRE_API_KEY", "true").lower() == "true"

OTHER_SERVER_REGIONS = ["BD", "ID", "PK", "VN", "ME", "TH", "BR", "US", "SAC", "NA"]


# ============================================================
# Multi-Server Accounts (Unique IDs 1 to 13)
# 1-8  -> IND
# 9-13 -> OTHARS_SVR
# ============================================================

DEFAULT_REGION_ACCOUNTS = {
    "IND": [
        {"id": 1, "name": "IND_BOT_1", "uid": os.getenv("IND_UID_1", "8573685529"), "password": os.getenv("IND_PASS_1", "FOUK_BY_NR_Cr94q1mO")},
        {"id": 2, "name": "IND_BOT_2", "uid": os.getenv("IND_UID_2", "8541764548"), "password": os.getenv("IND_PASS_2", "pikuu_SCX_48zkB3PPVDhG")},
        {"id": 3, "name": "IND_BOT_3", "uid": os.getenv("IND_UID_3", "8541764685"), "password": os.getenv("IND_PASS_3", "pikuu_SCX_2QNVssHogDu1")},
        {"id": 4, "name": "IND_BOT_4", "uid": os.getenv("IND_UID_4", "8541764935"), "password": os.getenv("IND_PASS_4", "pikuu_SCX_0BCSdJYHaUC2")},
        {"id": 5, "name": "IND_BOT_5", "uid": os.getenv("IND_UID_5", "8541778539"), "password": os.getenv("IND_PASS_5", "pikuu_SCX_m30siAgJa9zx")},
        {"id": 6, "name": "IND_BOT_6", "uid": os.getenv("IND_UID_6", "8541778542"), "password": os.getenv("IND_PASS_6", "pikuu_SCX_7u3rrrluAMLj")},
        {"id": 7, "name": "IND_BOT_7", "uid": os.getenv("IND_UID_7", "8541765465"), "password": os.getenv("IND_PASS_7", "pikuu_SCX_yl8C3mItRahW")},
        {"id": 8, "name": "IND_BOT_8", "uid": os.getenv("IND_UID_8", "8541791935"), "password": os.getenv("IND_PASS_8", "pikuu_SCX_EX5agJKqlf8G")},
    ],
    "OTHARS_SVR": [
        {"id": 9, "name": "OTHARS_BOT_1", "uid": os.getenv("OTHARS_UID_1", "7873585362"), "password": os.getenv("OTHARS_PASS_1", "XEROX_MODS_hmZovffkRNx8")},
        {"id": 10, "name": "OTHARS_BOT_2", "uid": os.getenv("OTHARS_UID_2", "7873590047"), "password": os.getenv("OTHARS_PASS_2", "XEROX_MODS_f6IDOlrrT6is")},
        {"id": 11, "name": "OTHARS_BOT_3", "uid": os.getenv("OTHARS_UID_3", "7873590071"), "password": os.getenv("OTHARS_PASS_3", "XEROX_MODS_ylPrinlBmvCt")},
        {"id": 12, "name": "OTHARS_BOT_4", "uid": os.getenv("OTHARS_UID_4", "7873603877"), "password": os.getenv("OTHARS_PASS_4", "XEROX_MODS_YOTSbzFhJbSC")},
        {"id": 13, "name": "OTHARS_BOT_5", "uid": os.getenv("OTHARS_UID_5", "7873608364"), "password": os.getenv("OTHARS_PASS_5", "XEROX_MODS_JkVZj6pph3oY")},
    ],
}

REGION_ACCOUNTS = {
    pool: [dict(acc) for acc in accs]
    for pool, accs in DEFAULT_REGION_ACCOUNTS.items()
}

region_cycles = {}
cycle_locks = {}

jwt_tokens = {}
jwt_expiry = {}
account_tokens = {}
account_status = {}

jwt_lock = threading.Lock()
status_lock = threading.Lock()
accounts_lock = threading.Lock()


# ============================================================
# Time & Response Helpers
# ============================================================

def get_formatted_time():
    if TIMEZONE_AVAILABLE:
        try:
            return datetime.now(ZoneInfo("Asia/Kolkata")).strftime("%I:%M %p, %A, %B %d, %Y")
        except Exception:
            pass
    return datetime.now().strftime("%I:%M %p, %A, %B %d, %Y")


def get_iso_time():
    if TIMEZONE_AVAILABLE:
        try:
            return datetime.now(ZoneInfo("Asia/Kolkata")).isoformat()
        except Exception:
            pass
    return datetime.now().isoformat()


def clean_response(payload, status_code=200):
    if isinstance(payload, dict) and "timestamp" not in payload:
        payload["timestamp"] = get_iso_time()
    return jsonify(payload), status_code


# ============================================================
# API Key Auth
# ============================================================

def verify_api_key():
    if not REQUIRE_API_KEY:
        return True, None
    key = (
        request.headers.get("X-API-Key")
        or request.headers.get("x-api-key")
        or request.args.get("api_key")
    )
    if not key or not key.strip():
        return False, "API key required (?api_key=... or X-API-Key header)"
    if key.strip() not in VALID_API_KEYS:
        return False, "Invalid API key"
    return True, None


# ============================================================
# Persistence & Status Init
# ============================================================

def save_accounts_to_file():
    try:
        with open(ACCOUNTS_FILE, "w", encoding="utf-8") as f:
            json.dump(REGION_ACCOUNTS, f, indent=2)
    except Exception as e:
        logger.error("Failed to save %s: %s", ACCOUNTS_FILE, e)


def load_accounts_from_file():
    global REGION_ACCOUNTS
    if os.path.exists(ACCOUNTS_FILE):
        try:
            with open(ACCOUNTS_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
                if isinstance(data, dict) and data:
                    REGION_ACCOUNTS = data
        except Exception as e:
            logger.error("Failed to load %s: %s", ACCOUNTS_FILE, e)


def _init_account_status():
    with status_lock:
        account_status.clear()
        for pool_name, accounts in REGION_ACCOUNTS.items():
            for acc in accounts:
                bot_id = int(acc["id"])
                account_status[bot_id] = {
                    "id": bot_id,
                    "pool": pool_name,
                    "name": acc.get("name", f"{pool_name}_BOT_{bot_id}"),
                    "uid": str(acc.get("uid", "")),
                    "active": None,
                    "status": "unknown",
                    "latency_ms": None,
                    "error": None,
                }


def refresh_region_cycles(pool_key=None):
    pools = [pool_key] if pool_key else list(REGION_ACCOUNTS.keys())
    for p in pools:
        if p in REGION_ACCOUNTS and REGION_ACCOUNTS[p]:
            region_cycles[p] = itertools.cycle(REGION_ACCOUNTS[p])
            cycle_locks.setdefault(p, threading.Lock())
    _init_account_status()


load_accounts_from_file()
refresh_region_cycles()


# ============================================================
# HTTP Session
# ============================================================

def create_http_session():
    session = requests.Session()
    retry = Retry(
        total=2,
        backoff_factor=0.2,
        status_forcelist=[500, 502, 503, 504],
        allowed_methods=["GET", "POST"]
    )
    adapter = HTTPAdapter(max_retries=retry, pool_connections=50, pool_maxsize=50)
    session.mount("http://", adapter)
    session.mount("https://", adapter)
    return session


http_session = create_http_session()
# ============================================================
# Protobuf -> dict & Systematic Formatter
# ============================================================

def proto_to_dict(message):
    result = {}
    for field in getattr(message.DESCRIPTOR, "fields", []):
        value = getattr(message, field.name)
        val_type = type(value).__name__

        if "MapContainer" in val_type:
            map_result = {}
            for key, item in value.items():
                if hasattr(item, "DESCRIPTOR"):
                    map_result[key] = proto_to_dict(item)
                elif isinstance(item, bytes):
                    map_result[key] = binascii.hexlify(item).decode("utf-8")
                else:
                    map_result[key] = item
            result[field.name] = map_result

        elif "Repeated" in val_type:
            list_result = []
            for item in value:
                if hasattr(item, "DESCRIPTOR"):
                    list_result.append(proto_to_dict(item))
                elif isinstance(item, bytes):
                    list_result.append(binascii.hexlify(item).decode("utf-8"))
                else:
                    list_result.append(item)
            result[field.name] = list_result

        elif hasattr(value, "DESCRIPTOR"):
            result[field.name] = proto_to_dict(value)

        elif getattr(field, "type", None) == 14:
            try:
                result[field.name] = field.enum_type.values_by_number[value].name
            except Exception:
                result[field.name] = value

        elif isinstance(value, bytes):
            result[field.name] = binascii.hexlify(value).decode("utf-8") if value else ""

        else:
            result[field.name] = value

    return result


def format_player_info_systematic(data):
    if not isinstance(data, dict):
        return {}

    basic = data.get("basic_info") or {}
    clan = data.get("clan_basic_info") or {}
    captain = data.get("captain_basic_info") or {}
    pet = data.get("pet_info") or {}
    social = data.get("social_info") or {}
    credit = data.get("credit_score_info") or {}

    known_keys = {
        "basic_info",
        "clan_basic_info",
        "captain_basic_info",
        "pet_info",
        "social_info",
        "credit_score_info",
    }
    extra_sections = {k: v for k, v in data.items() if k not in known_keys}

    return {
        "player": {
            "account_id": basic.get("account_id"),
            "nickname": basic.get("nickname"),
            "region": basic.get("region"),
            "level": basic.get("level"),
            "exp": basic.get("exp"),
            "liked": basic.get("liked"),
            "rank": basic.get("rank"),
            "ranking_points": basic.get("ranking_points"),
            "max_rank": basic.get("max_rank"),
            "peak_rank_pos": basic.get("peak_rank_pos"),
            "cs_rank": basic.get("cs_rank"),
            "cs_ranking_points": basic.get("cs_ranking_points"),
            "cs_max_rank": basic.get("cs_max_rank"),
            "badge_cnt": basic.get("badge_cnt"),
            "has_elite_pass": basic.get("has_elite_pass"),
            "season_id": basic.get("season_id"),
            "prime_level": (basic.get("prime_info") or {}).get("prime_level"),
            "release_version": basic.get("release_version"),
            "last_login_at": basic.get("last_login_at"),
            "create_at": basic.get("create_at"),
        },
        "clan": {
            "clan_id": clan.get("clan_id"),
            "clan_name": clan.get("clan_name"),
            "captain_id": clan.get("captain_id"),
            "clan_level": clan.get("clan_level"),
            "members": f"{clan.get('current_members', 0)}/{clan.get('max_members', 0)}",
        },
        "captain": {
            "account_id": captain.get("account_id"),
            "nickname": captain.get("nickname"),
            "level": captain.get("level"),
            "rank": captain.get("rank"),
        },
        "pet": {
            "pet_id": pet.get("pet_id"),
            "pet_name": pet.get("pet_name"),
            "level": pet.get("level"),
            "exp": pet.get("exp"),
            "is_selected": pet.get("is_selected"),
            "skin_id": pet.get("skin_id"),
            "selected_skill_id": pet.get("selected_skill_id"),
        },
        "social": {
            "gender": social.get("gender"),
            "language": social.get("language"),
            "privacy": social.get("privacy"),
            "social_highlight": social.get("social_highlight"),
            "region_stats": social.get("region_stats", []),
        },
        "credit_score": {
            "score": credit.get("score"),
            "status": credit.get("status"),
            "start": credit.get("start"),
            "end": credit.get("end"),
            "reason": credit.get("reason"),
        },
        "extra": extra_sections,
    }


# ============================================================
# JWT Token Logic
# ============================================================

def extract_token(data):
    if not isinstance(data, dict):
        return None
    token = data.get("jwt_token") or data.get("token") or data.get("access_token")
    if token:
        return token
    nested = data.get("data")
    if isinstance(nested, dict):
        return nested.get("jwt_token") or nested.get("token") or nested.get("access_token")
    return None


def normalize_token(token):
    if not token:
        return None
    token = str(token).strip()
    return token[7:].strip() if token.startswith("Bearer ") else token


def _update_bot_status(bot_id, is_up, latency_ms=None, error_msg=None):
    bot_id = int(bot_id)
    with status_lock:
        if bot_id in account_status:
            account_status[bot_id]["active"] = bool(is_up)
            account_status[bot_id]["status"] = "up" if is_up else "down"
            account_status[bot_id]["latency_ms"] = latency_ms
            account_status[bot_id]["error"] = None if is_up else str(error_msg)


def fetch_token_for_account(account, force_refresh=False):
    bot_id = int(account["id"])
    uid = str(account.get("uid", "")).strip()
    password = str(account.get("password", "")).strip()
    now = time.time()

    if not uid or not password:
        err = "Missing UID or password"
        _update_bot_status(bot_id, False, error_msg=err)
        return None, err

    if not force_refresh:
        with jwt_lock:
            cached = account_tokens.get(bot_id)
            if cached and now < cached.get("expires_at", 0):
                return cached["token"], None

    start = time.time()
    try:
        resp = http_session.get(
            IND_JWT_URL,
            params={"uid": uid, "password": password},
            timeout=5
        )
        latency_ms = round((time.time() - start) * 1000, 1)
        resp.raise_for_status()

        token = normalize_token(extract_token(resp.json()))
        if not token:
            err = "Token not found in response"
            _update_bot_status(bot_id, False, latency_ms=latency_ms, error_msg=err)
            return None, err

        with jwt_lock:
            account_tokens[bot_id] = {
                "token": token,
                "expires_at": time.time() + JWT_CACHE_SECONDS,
            }

        _update_bot_status(bot_id, True, latency_ms=latency_ms)
        return token, None

    except Exception as e:
        latency_ms = round((time.time() - start) * 1000, 1)
        _update_bot_status(bot_id, False, latency_ms=latency_ms, error_msg=str(e))
        return None, str(e)


def get_region_jwt(region, force_refresh=False):
    region = (region or "IND").upper()
    pool_key = "IND" if region == "IND" else "OTHARS_SVR"
    accounts = REGION_ACCOUNTS.get(pool_key, [])
    cycle_pool = region_cycles[pool_key]
    c_lock = cycle_locks[pool_key]

    last_err = None
    for _ in range(max(1, len(accounts))):
        with c_lock:
            acc = next(cycle_pool)
        token, err = fetch_token_for_account(acc, force_refresh=force_refresh)
        if token:
            return token
        last_err = err
        logger.warning("[%s] Bot ID %s failed (%s), rotating...", region, acc.get("id"), err)

    raise Exception(f"All bots failed in {pool_key}: {last_err}")


def ensure_jwt_token_sync(region, force_refresh=False):
    region = (region or "IND").upper()
    now = time.time()

    if not force_refresh and region in jwt_tokens and now < jwt_expiry.get(region, 0):
        return jwt_tokens[region]

    with jwt_lock:
        now = time.time()
        if not force_refresh and region in jwt_tokens and now < jwt_expiry.get(region, 0):
            return jwt_tokens[region]

        token = get_region_jwt(region, force_refresh=force_refresh)
        jwt_tokens[region] = token
        jwt_expiry[region] = time.time() + JWT_CACHE_SECONDS
        return token


# ============================================================
# Game API & Auto-Region Helpers
# ============================================================

def get_api_endpoint(region):
    endpoints = {
        "IND": "https://client.ind.freefiremobile.com/GetPlayerPersonalShow",
        "BR": "https://client.us.freefiremobile.com/GetPlayerPersonalShow",
        "US": "https://client.us.freefiremobile.com/GetPlayerPersonalShow",
        "SAC": "https://client.us.freefiremobile.com/GetPlayerPersonalShow",
        "NA": "https://client.us.freefiremobile.com/GetPlayerPersonalShow",
        "BD": "https://clientbp.ggpolarbear.com/GetPlayerPersonalShow",
        "ID": "https://clientbp.ggpolarbear.com/GetPlayerPersonalShow",
        "PK": "https://clientbp.ggpolarbear.com/GetPlayerPersonalShow",
        "VN": "https://clientbp.ggpolarbear.com/GetPlayerPersonalShow",
        "ME": "https://clientbp.ggpolarbear.com/GetPlayerPersonalShow",
        "TH": "https://clientbp.ggpolarbear.com/GetPlayerPersonalShow",
    }
    return endpoints.get(region, endpoints["BD"])


def encrypt_aes(hex_data, key, iv):
    key_bytes = key.encode()[:16]
    iv_bytes = iv.encode()[:16]
    cipher = AES.new(key_bytes, AES.MODE_CBC, iv_bytes)
    padded_data = pad(bytes.fromhex(hex_data), AES.block_size)
    return binascii.hexlify(cipher.encrypt(padded_data)).decode()


def make_headers(token):
    return {
        "User-Agent": USER_AGENT,
        "Connection": "Keep-Alive",
        "Accept-Encoding": "gzip",
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/x-www-form-urlencoded",
        "Expect": "100-continue",
        "X-Unity-Version": "2018.4.11f1",
        "X-GA": "v1 1",
        "ReleaseVersion": RELEASE_VERSION,
    }


def apis(encrypted_hex, region):
    region = (region or "IND").upper()
    endpoint = get_api_endpoint(region)

    for attempt in range(2):
        token = ensure_jwt_token_sync(region, force_refresh=(attempt > 0))
        headers = make_headers(token)
        try:
            resp = http_session.post(
                endpoint,
                headers=headers,
                data=bytes.fromhex(encrypted_hex),
                timeout=6
            )
            if resp.status_code in [401, 429]:
                logger.warning("[%s] Status %s, rotating pool token...", region, resp.status_code)
                jwt_tokens.pop(region, None)
                jwt_expiry.pop(region, None)
                continue
            resp.raise_for_status()
            return resp.content.hex()
        except requests.exceptions.RequestException:
            if attempt == 1:
                raise
    raise Exception("API request failed after rotation attempts")


def _is_valid_player_data(parsed_dict):
    if not isinstance(parsed_dict, dict) or not parsed_dict:
        return False
    basic = parsed_dict.get("basic_info") or parsed_dict.get("basicInfo")
    if isinstance(basic, dict) and (basic.get("nickname") or basic.get("account_id") or basic.get("accountId")):
        return True
    return False


def apis_auto_region(encrypted_hex, requested_region=None):
    if requested_region:
        reg = requested_region.upper()
        raw_hex = apis(encrypted_hex, reg)
        return raw_hex, reg

    try:
        raw_hex = apis(encrypted_hex, "IND")
        if raw_hex:
            parsed = AccountPersonalShowInfo()
            parsed.ParseFromString(bytes.fromhex(raw_hex))
            if _is_valid_player_data(proto_to_dict(parsed)):
                return raw_hex, "IND"
    except Exception as e:
        logger.warning("[AUTO-INFO] IND failed: %s", e)

    last_err = None
    for other_reg in OTHER_SERVER_REGIONS:
        try:
            raw_hex = apis(encrypted_hex, other_reg)
            if not raw_hex:
                continue
            parsed = AccountPersonalShowInfo()
            parsed.ParseFromString(bytes.fromhex(raw_hex))
            if _is_valid_player_data(proto_to_dict(parsed)):
                return raw_hex, other_reg
        except Exception as e:
            last_err = e
            continue

    if last_err:
        raise last_err
    return None, None
# ============================================================
# Pool Health Builder
# ============================================================

def build_pool_report(pool_key, do_refresh=False):
    pool_key = pool_key.upper()
    accounts = REGION_ACCOUNTS.get(pool_key, [])

    if do_refresh:
        for acc in accounts:
            fetch_token_for_account(acc, force_refresh=True)

    with status_lock:
        bots = [
            dict(account_status[int(acc["id"])])
            for acc in accounts
            if int(acc["id"]) in account_status
        ]

    working = sum(1 for b in bots if b["status"] == "up")
    stopped = sum(1 for b in bots if b["status"] == "down")
    total = len(bots)

    if total == 0 or working == 0:
        pool_status = "down" if stopped > 0 else "unknown"
    elif working == total:
        pool_status = "healthy"
    else:
        pool_status = "degraded"

    return {
        "status": pool_status,
        "pool": pool_key,
        "working": working,
        "stopped": stopped,
        "total": total,
        "bots": bots,
    }


# ============================================================
# Routes
# ============================================================

@app.route("/", methods=["GET"])
def home():
    return clean_response({
        "status": "ok",
        "service": "Free Fire Info & Bot Manager API",
        "endpoints": [
            "/info",
            "/status",
            "/health/ind",
            "/health/others",
            "/tokens",
            "/accounts/update",
        ],
    })


@app.route("/info", methods=["GET"])
def get_player_info():
    ok, err = verify_api_key()
    if not ok:
        return clean_response({"status": "error", "error": err}, 401)

    start_time = time.time()
    try:
        uid = request.args.get("uid")
        region_param = request.args.get("region")
        region = region_param.upper() if region_param else None
        custom_key = request.args.get("key", DEFAULT_KEY)
        custom_iv = request.args.get("iv", DEFAULT_IV)
        raw_mode = request.args.get("raw", "false").lower() == "true"

        if not uid:
            return clean_response({"status": "error", "error": "UID parameter is required"}, 400)
        try:
            uid_int = int(uid)
        except ValueError:
            return clean_response({"status": "error", "error": "Invalid UID format"}, 400)

        msg = uid_generator_pb2.uid_generator()
        msg.saturn_ = uid_int
        msg.garena = 1
        hex_data = binascii.hexlify(msg.SerializeToString()).decode()

        encrypted_hex = encrypt_aes(hex_data, custom_key, custom_iv)
        api_response, matched_region = apis_auto_region(encrypted_hex, requested_region=region)

        if not api_response:
            return clean_response({
                "status": "error",
                "error": "Player not found on IND or other servers",
                "uid": uid_int
            }, 404)

        parsed = AccountPersonalShowInfo()
        parsed.ParseFromString(bytes.fromhex(api_response))
        raw_data = proto_to_dict(parsed)
        data = raw_data if raw_mode else format_player_info_systematic(raw_data)

        return clean_response({
            "status": "ok",
            "region": matched_region or "UNKNOWN",
            "uid": uid_int,
            "data": data,
            "meta": {
                "developer": "XEROX_MODS",
                "telegram": "SEXTYMODS",
                "time_taken": f"{time.time() - start_time:.2f}s",
                "formatted_time": get_formatted_time(),
            },
        }, 200)

    except Exception as e:
        logger.exception("[INFO ERROR] %s", e)
        return clean_response({"status": "error", "error": str(e)}, 500)


@app.route("/status", methods=["GET"])
def all_bots_status():
    ok, err = verify_api_key()
    if not ok:
        return clean_response({"status": "error", "error": err}, 401)

    do_refresh = request.args.get("refresh", "false").lower() == "true"

    all_bots = []
    for pool_key in ["IND", "OTHARS_SVR"]:
        report = build_pool_report(pool_key, do_refresh=do_refresh)
        all_bots.extend(report["bots"])

    all_bots.sort(key=lambda x: x["id"])
    working = sum(1 for b in all_bots if b["status"] == "up")
    stopped = sum(1 for b in all_bots if b["status"] == "down")

    return clean_response({
        "status": "ok",
        "summary": {
            "total": len(all_bots),
            "working": working,
            "stopped": stopped,
        },
        "bots": all_bots,
    }, 200)


@app.route("/health/ind", methods=["GET"])
def health_ind():
    ok, err = verify_api_key()
    if not ok:
        return clean_response({"status": "error", "error": err}, 401)

    do_refresh = request.args.get("refresh", "false").lower() == "true"
    report = build_pool_report("IND", do_refresh=do_refresh)
    code = 200 if report["status"] != "down" else 503
    return clean_response(report, code)


@app.route("/health/others", methods=["GET"])
def health_others():
    ok, err = verify_api_key()
    if not ok:
        return clean_response({"status": "error", "error": err}, 401)

    do_refresh = request.args.get("refresh", "false").lower() == "true"
    report = build_pool_report("OTHARS_SVR", do_refresh=do_refresh)
    code = 200 if report["status"] != "down" else 503
    return clean_response(report, code)


@app.route("/tokens", methods=["GET"])
def all_jwt_tokens():
    ok, err = verify_api_key()
    if not ok:
        return clean_response({"status": "error", "error": err}, 401)

    force_refresh = request.args.get("force", "false").lower() == "true"
    region_param = (request.args.get("region") or "").upper()

    if region_param == "IND":
        pools = ["IND"]
    elif region_param in ["OTHARS_SVR", "OTHER", "OTHERS"]:
        pools = ["OTHARS_SVR"]
    else:
        pools = ["IND", "OTHARS_SVR"]

    tokens_list = []
    fetched = 0
    failed = 0

    for pool_key in pools:
        for acc in REGION_ACCOUNTS.get(pool_key, []):
            bot_id = int(acc["id"])
            token, token_err = fetch_token_for_account(acc, force_refresh=force_refresh)

            with jwt_lock:
                expires_at = account_tokens.get(bot_id, {}).get("expires_at")

            if token:
                fetched += 1
                tokens_list.append({
                    "id": bot_id,
                    "pool": pool_key,
                    "name": acc.get("name"),
                    "uid": str(acc.get("uid")),
                    "active": True,
                    "expires_in_sec": max(0, int(expires_at - time.time())) if expires_at else None,
                    "jwt_token": token,
                    "error": None,
                })
            else:
                failed += 1
                tokens_list.append({
                    "id": bot_id,
                    "pool": pool_key,
                    "name": acc.get("name"),
                    "uid": str(acc.get("uid")),
                    "active": False,
                    "expires_in_sec": 0,
                    "jwt_token": None,
                    "error": token_err,
                })

    tokens_list.sort(key=lambda x: x["id"])

    return clean_response({
        "status": "ok",
        "fetched": fetched,
        "failed": failed,
        "tokens": tokens_list,
    }, 200)


@app.route("/accounts/update", methods=["POST"])
def update_account():
    ok, err = verify_api_key()
    if not ok:
        return clean_response({"status": "error", "error": err}, 401)

    body = request.get_json(silent=True) or {}
    slot_id = body.get("id")
    new_uid = body.get("uid")
    new_password = body.get("password")

    if slot_id is None:
        return clean_response({"status": "error", "error": "'id' (1 to 13) is required"}, 400)
    if not new_uid and not new_password:
        return clean_response({"status": "error", "error": "Provide 'uid' or 'password' (or both)"}, 400)

    try:
        slot_id = int(slot_id)
    except ValueError:
        return clean_response({"status": "error", "error": "'id' must be a number"}, 400)

    with accounts_lock:
        for pool_name, accounts in REGION_ACCOUNTS.items():
            for acc in accounts:
                if int(acc["id"]) == slot_id:
                    if new_uid:
                        acc["uid"] = str(new_uid).strip()
                    if new_password:
                        acc["password"] = str(new_password).strip()

                    with jwt_lock:
                        account_tokens.pop(slot_id, None)
                        jwt_tokens.pop(pool_name, None)
                        jwt_expiry.pop(pool_name, None)

                    save_accounts_to_file()
                    refresh_region_cycles(pool_name)

                    return clean_response({
                        "status": "updated",
                        "id": slot_id,
                        "pool": pool_name,
                        "name": acc.get("name"),
                        "uid": acc["uid"],
                    }, 200)

    return clean_response({"status": "error", "error": f"Account ID {slot_id} not found"}, 404)


@app.route("/favicon.ico")
def favicon():
    return "", 404


if __name__ == "__main__":
    app.run(
        host="0.0.0.0",
        port=int(os.getenv("PORT", "1080")),
        threaded=True
    )
    