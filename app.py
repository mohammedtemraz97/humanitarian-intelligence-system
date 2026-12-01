import base64
import hashlib
import hmac
import json
import os
import re
import time
from datetime import date, datetime, timedelta
import extra_streamlit_components as stx
import numpy as np
import pandas as pd
import requests
import streamlit as st
from cryptography.fernet import Fernet
from supabase import create_client, Client

# إعداد الصفحة الأساسي
st.set_page_config(
    page_title="نظام الذكاء الإغاثي الموحد (سحابي) | GLOBAL GAZA SOLIDARITY",
    layout="wide",
    page_icon="🇵🇸",
)

# دعم التنسيق العربي الكامل (RTL) وتحسين مظهر التبويبات والواجهة وتوافق iPhone
st.markdown(
    """
    <style>
        html, body, [class*="css"], .stApp {
            direction: rtl;
            text-align: right;
        }
        .stTabs [data-baseweb="tab-list"] {
            gap: 8px;
            flex-wrap: wrap;
        }
        .stTabs [data-baseweb="tab"] {
            padding: 8px 14px;
            font-weight: 600;
        }
        div[data-testid="stMetric"] {
            background-color: rgba(128, 128, 128, 0.08);
            border: 1px solid rgba(128, 128, 128, 0.2);
            padding: 12px 16px;
            border-radius: 10px;
            text-align: right;
        }
        .stAlert {
            direction: rtl;
            text-align: right;
        }
        input, textarea, select {
            direction: rtl;
            text-align: right;
        }
        input[type="password"] {
            direction: ltr;
            text-align: left;
        }
    </style>
    """,
    unsafe_allow_html=True,
)

ROLE_LABELS = {
    "General Manager": "مدير عام 👑",
    "General Supervisor": "مشرف عام 🛡️",
    "Data Entry": "باحث ميداني / مدخل بيانات ✍️",
}

GOVERNORATES_LIST = [
    "محافظة خانيونس",
    "المحافظة الوسطى (دير البلح / النصيرات / البريج / المغازي / الزوايدة)",
    "محافظة غزة",
    "محافظة شمال غزة",
    "محافظة رفح",
    "غير محدد",
]

SHELTERS_OPTIONS = [
    "خيمة",
    "عراء",
    "خيمة قماشية",
    "مبنى سليم",
    "شقة مستأجرة",
    "مستضاف لدى أقارب",
    "مركز إيواء",
]

GENDER_OPTIONS = [
    "ذكر",
    "أنثى",
]

MARITAL_STATUS_OPTIONS = [
    "متزوج",
    "أعزب",
    "مطلق",
    "أرمل",
]

APPEAL_TYPES_OPTIONS = [
    "خيمة",
    "شوادر",
    "علاج",
    "رسوم جامعية",
    "مساعدات نقدية",
    "أخرى",
]

AID_TYPES_LIST = [
    "سلة غذائية",
    "حقيبة صحية/نظافة",
    "مساعدة نقدية",
    "خيمة/مستلزمات إيواء",
    "أدوية ومستلزمات طبية",
    "طرود أطفال/حليب",
]

PBKDF2_ITERATIONS = 260_000
SESSION_COOKIE_NAME = "ggs_secure_session_v1"
SESSION_TTL_HOURS = 8


# 1. قراءة المفاتيح السرية والتحقق الصارم من وجودها
def get_secret_value(key_name: str):
    try:
        return st.secrets.get(key_name, None)
    except Exception:
        return None


SUPABASE_URL = get_secret_value("SUPABASE_URL")
SUPABASE_SERVICE_KEY = get_secret_value("SUPABASE_SERVICE_KEY") or get_secret_value("SUPABASE_KEY")
RAW_ENC_KEY = str(get_secret_value("PII_ENCRYPTION_KEY") or "").strip()

ADMIN_EMAIL = str(get_secret_value("ADMIN_EMAIL") or "").strip().lower()
ADMIN_PASSWORD = str(get_secret_value("ADMIN_PASSWORD") or "")
ADMIN_NAME = str(get_secret_value("ADMIN_NAME") or "المدير العام").strip()

ENTRY_EMAIL = str(get_secret_value("ENTRY_EMAIL") or "").strip().lower()
ENTRY_PASSWORD = str(get_secret_value("ENTRY_PASSWORD") or "")
ENTRY_NAME = str(get_secret_value("ENTRY_NAME") or "باحث ميداني").strip()

TELEGRAM_BOT_TOKEN = str(get_secret_value("TELEGRAM_BOT_TOKEN") or "").strip()
TELEGRAM_CHAT_ID = str(get_secret_value("TELEGRAM_CHAT_ID") or "").strip()

if not (SUPABASE_URL and SUPABASE_SERVICE_KEY and RAW_ENC_KEY):
    st.error(
        "⛔ **خطأ في تهيئة الأمان:** مفاتيح السحابة (`SUPABASE_URL`, `SUPABASE_SERVICE_KEY`) أو مفتاح التشفير (`PII_ENCRYPTION_KEY`) غير مكتملة في Streamlit Secrets."
    )
    st.stop()

_derived_key = hashlib.sha256(RAW_ENC_KEY.encode("utf-8")).digest()
FERNET_CIPHER = Fernet(base64.urlsafe_b64encode(_derived_key))
HMAC_SECRET = hashlib.sha512(RAW_ENC_KEY.encode("utf-8")).digest()

try:
    supabase: Client = create_client(str(SUPABASE_URL).strip(), str(SUPABASE_SERVICE_KEY).strip())
except Exception as e:
    st.error(f"❌ فشل الاتصال بقاعدة البيانات السحابية: {e}")
    st.stop()

cookie_manager = stx.CookieManager(key="ggs_auth_cookie_mgr")


# 2. دوال التشفير والتقنيع والتنبيهات
def clean_numeric_string(value) -> str:
    if value is None or (isinstance(value, float) and np.isnan(value)) or pd.isna(value):
        return ""
    text = str(value).strip()
    if text.endswith(".0"):
        text = text[:-2]
    return text


def hash_id_for_lookup(id_number: str) -> str:
    cleaned = re.sub(r"\D", "", clean_numeric_string(id_number))
    return hmac.new(HMAC_SECRET, cleaned.encode("utf-8"), hashlib.sha256).hexdigest()


def encrypt_pii(plain_text: str) -> str:
    text = clean_numeric_string(plain_text)
    if not text:
        return ""
    return FERNET_CIPHER.encrypt(text.encode("utf-8")).decode("utf-8")


def decrypt_pii(cipher_text: str) -> str:
    if not cipher_text:
        return ""
    try:
        return FERNET_CIPHER.decrypt(cipher_text.encode("utf-8")).decode("utf-8")
    except Exception:
        return "⚠️ تعذر فك التشفير"


def mask_full_name(value) -> str:
    text = clean_numeric_string(value)
    if not text:
        return "—"
    parts = text.split()
    if len(parts) == 1:
        return parts[0][0] + "***"
    return parts[0] + " " + " ".join((p[0] + "***") for p in parts[1:] if p)


def mask_phone_number(value) -> str:
    text = clean_numeric_string(value)
    if not text:
        return "—"
    if text.startswith("مراجعة"):
        return "رقم قيد المراجعة 🔒"
    if len(text) <= 4:
        return "****"
    return text[:3] + ("*" * (len(text) - 5)) + text[-2:]


def format_appeal_types_str(value) -> str:
    """تنسيق قائمة أو نص أنواع المناشدات إلى نص مفصول بفاصلة عربية أو فارغ."""
    if value is None:
        return ""
    if isinstance(value, (list, tuple, set)):
        items = [clean_numeric_string(x) for x in value if clean_numeric_string(x)]
        return "، ".join(items)
    if isinstance(value, float) and np.isnan(value):
        return ""
    text = clean_numeric_string(value)
    if not text or text in {"—", "غير محدد", "nan", "None"}:
        return ""
    parts = [p.strip() for p in re.split(r"[,،;/|]+", text) if p.strip()]
    return "، ".join(parts)


def parse_appeal_types_list(value) -> list[str]:
    """تحويل النص المخزن لأنواع المناشدات إلى قائمة خيارات صالحة لعنصر multiselect."""
    formatted = format_appeal_types_str(value)
    if not formatted:
        return []
    parts = [p.strip() for p in formatted.split("،") if p.strip()]
    return [p for p in parts if p in APPEAL_TYPES_OPTIONS]


def send_telegram_alert(title: str, details: str) -> bool:
    """إرسال تنبيه أمني/تشغيلي فوري للإدارة عبر تيليجرام (بدون إرسال أي بيانات شخصية PII)."""
    if not (TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID):
        return False
    try:
        msg = (
            f"🛡️ *GLOBAL GAZA SOLIDARITY*\n"
            f"*{title}*\n"
            f"━━━━━━━━━━━━━━\n"
            f"{details}\n"
            f"🕒 `{datetime.utcnow().strftime('%Y-%m-%d %H:%M UTC')}`"
        )
        url = f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/sendMessage"
        requests.post(
            url,
            json={"chat_id": TELEGRAM_CHAT_ID, "text": msg, "parse_mode": "Markdown"},
            timeout=4,
        )
        return True
    except Exception:
        return False


def log_security_audit(action: str, target_info: str = "", notify_tg: bool = False) -> None:
    actor_em = st.session_state.get("user_email", "unknown")
    actor_rl = st.session_state.get("user_role", "unknown")
    try:
        supabase.table("audit_logs").insert(
            {
                "actor_email": actor_em,
                "actor_role": actor_rl,
                "action": action,
                "target_info": target_info,
            }
        ).execute()
    except Exception:
        pass

    if notify_tg:
        send_telegram_alert(
            f"تنبيه نظام: {action}",
            f"👤 المنفذ: `{actor_em}` ({actor_rl})\n📝 التفاصيل: {target_info}",
        )


def create_session_token(email: str, role: str, name: str, ttl_hours: int = SESSION_TTL_HOURS) -> str:
    payload = {
        "email": email,
        "role": role,
        "name": name,
        "exp": time.time() + (ttl_hours * 3600),
    }
    return FERNET_CIPHER.encrypt(json.dumps(payload).encode("utf-8")).decode("utf-8")


def verify_session_token(token: str) -> dict | None:
    if not token or not isinstance(token, str):
        return None
    try:
        raw = FERNET_CIPHER.decrypt(token.encode("utf-8")).decode("utf-8")
        data = json.loads(raw)
        if time.time() > float(data.get("exp", 0)):
            return None
        if not data.get("email") or not data.get("role"):
            return None
        return data
    except Exception:
        return None


# 3. دوال تشفير والتحقق من كلمات المرور (PBKDF2-HMAC-SHA256)
def hash_password(plain_password: str) -> str:
    salt = os.urandom(16).hex()
    dk = hashlib.pbkdf2_hmac(
        "sha256",
        plain_password.encode("utf-8"),
        bytes.fromhex(salt),
        PBKDF2_ITERATIONS,
    )
    return f"pbkdf2_sha256${PBKDF2_ITERATIONS}${salt}${dk.hex()}"


def verify_password(stored_password: str, provided_password: str) -> bool:
    if not stored_password or provided_password is None:
        return False
    if stored_password.startswith("pbkdf2_sha256$"):
        try:
            _, iter_str, salt, hex_hash = stored_password.split("$", 3)
            dk = hashlib.pbkdf2_hmac(
                "sha256",
                provided_password.encode("utf-8"),
                bytes.fromhex(salt),
                int(iter_str),
            )
            return hmac.compare_digest(dk.hex(), hex_hash)
        except Exception:
            return False
    return False


# 4. دوال التحقق والتنظيف وحساب الهشاشة
def parse_bool(value) -> bool:
    if value is None or pd.isna(value):
        return False
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float, np.integer, np.floating)):
        return int(value) != 0
    text = str(value).strip().lower()
    return text in {"true", "1", "yes", "y", "نعم", "صح", "صحيح", "موجود"}


def safe_int(value, default: int = 0, min_val: int = 0) -> int:
    if value is None or pd.isna(value):
        return default
    try:
        text = clean_numeric_string(value)
        if text == "":
            return default
        return max(min_val, int(float(text)))
    except Exception:
        return default


def parse_birth_date_str(value) -> str | None:
    if value is None or pd.isna(value):
        return None
    if isinstance(value, datetime):
        return value.date().isoformat()
    if isinstance(value, date):
        return value.isoformat()
    text = clean_numeric_string(value)
    if not text:
        return None
    parsed = pd.to_datetime(text, errors="coerce")
    if pd.notna(parsed):
        return parsed.date().isoformat()
    return None


def validate_palestinian_id(identity_number: str) -> bool:
    cleaned_id = re.sub(r"\D", "", clean_numeric_string(identity_number))
    if len(cleaned_id) != 9 or cleaned_id == "000000000":
        return False
    total_sum = 0
    for idx, char in enumerate(cleaned_id):
        num = int(char)
        weight = 1 if (idx % 2 == 0) else 2
        product = num * weight
        if product > 9:
            product = (product % 10) + (product // 10)
        total_sum += product
    return total_sum % 10 == 0


def standardize_phone(phone_str) -> str:
    raw_text = clean_numeric_string(phone_str)
    if not raw_text:
        return ""
    cleaned = re.sub(r"\D", "", raw_text)
    if cleaned.startswith("00970") or cleaned.startswith("00972"):
        cleaned = "0" + cleaned[5:]
    elif cleaned.startswith("970") or cleaned.startswith("972"):
        cleaned = "0" + cleaned[3:]
    elif cleaned.startswith("59") or cleaned.startswith("56"):
        cleaned = "0" + cleaned
    if len(cleaned) == 10 and cleaned.startswith("05"):
        return cleaned
    return f"مراجعة ({raw_text})"


def calculate_vulnerability_score(row: dict) -> tuple:
    score = 0
    reasons = []

    if parse_bool(row.get("vulnerable_breadwinner", False)):
        score += 30
        reasons.append("معيل هش (أرملة/مطلقة/مسن/مصاب عاجز) [+30]")
    if parse_bool(row.get("critical_health_cases", False)):
        score += 25
        reasons.append("وجود حالات صحية حرجة/إعاقات [+25]")

    has_elderly = parse_bool(row.get("has_elderly", False))
    has_preg = parse_bool(row.get("has_pregnant_nursing", False))
    has_infants = parse_bool(row.get("has_infants_under_2", False))
    legacy_fragile = parse_bool(row.get("has_fragile_age_groups", False))

    if has_elderly:
        score += 10
        reasons.append("وجود كبار سن [+10]")
    if has_preg:
        score += 10
        reasons.append("وجود حامل أو مرضع [+10]")
    if has_infants:
        score += 10
        reasons.append("وجود أطفال أقل من سنتين [+10]")
    if not (has_elderly or has_preg or has_infants) and legacy_fragile:
        score += 20
        reasons.append("فئات عمرية هشة [+20]")

    shelter_val = clean_numeric_string(row.get("shelter_type", ""))
    if shelter_val in ["خيمة", "عراء", "خيمة قماشية"]:
        score += 15
        reasons.append("مأوى غير ملائم (خيمة/عراء) [+15]")

    if "days_since_last_aid" in row and row.get("days_since_last_aid") is not None:
        days_val = safe_int(row.get("days_since_last_aid", 0), default=0)
        if days_val > 30:
            score += 10
            reasons.append("لم يتلقَّ مساعدات منذ > 30 يوماً [+10]")

    if score >= 75:
        category = "A (حرج جداً)"
    elif score >= 50:
        category = "B (أولوية عالية)"
    elif score >= 25:
        category = "C (احتياج متوسط)"
    else:
        category = "D (مستقر نسبياً)"

    return int(score), category, ", ".join(reasons)


def build_encrypted_household_record(raw: dict, entered_by: str) -> dict:
    id_cleaned = re.sub(r"\D", "", clean_numeric_string(raw.get("id_number", "")))
    spouse_cleaned = re.sub(r"\D", "", clean_numeric_string(raw.get("spouse_id", "")))
    name_clean = clean_numeric_string(raw.get("name", ""))
    spouse_name_clean = clean_numeric_string(raw.get("spouse_name", ""))
    birth_dt_str = parse_birth_date_str(raw.get("birth_date"))
    gender_clean = clean_numeric_string(raw.get("gender", "")) or "غير محدد"
    marital_clean = clean_numeric_string(raw.get("marital_status", "")) or "متزوج"
    phone_std = standardize_phone(raw.get("phone", ""))
    alt_phone_std = standardize_phone(raw.get("alt_phone", ""))
    shelter_clean = clean_numeric_string(raw.get("shelter_type", "")) or "غير محدد"
    appeal_clean = format_appeal_types_str(raw.get("appeal_type", ""))
    gov_clean = clean_numeric_string(raw.get("governorate", "")) or "غير محدد"
    area_clean = clean_numeric_string(raw.get("area_camp", ""))
    family_sz = safe_int(raw.get("family_size", 1), default=1, min_val=1)

    v_bw = parse_bool(raw.get("vulnerable_breadwinner", False))
    c_health = parse_bool(raw.get("critical_health_cases", False))
    h_elderly = parse_bool(raw.get("has_elderly", False))
    h_preg = parse_bool(raw.get("has_pregnant_nursing", False))
    h_infants = parse_bool(raw.get("has_infants_under_2", False))
    f_age_combined = h_elderly or h_preg or h_infants

    score, cat, trig = calculate_vulnerability_score(
        {
            "vulnerable_breadwinner": v_bw,
            "critical_health_cases": c_health,
            "has_elderly": h_elderly,
            "has_pregnant_nursing": h_preg,
            "has_infants_under_2": h_infants,
            "shelter_type": shelter_clean,
        }
    )

    has_valid_spouse = bool(spouse_cleaned and validate_palestinian_id(spouse_cleaned) and spouse_cleaned != id_cleaned)

    return {
        "id_hash": hash_id_for_lookup(id_cleaned),
        "id_last4": id_cleaned[-4:],
        "encrypted_id": encrypt_pii(id_cleaned),
        "spouse_id_hash": hash_id_for_lookup(spouse_cleaned) if has_valid_spouse else None,
        "spouse_id_last4": spouse_cleaned[-4:] if has_valid_spouse else None,
        "encrypted_spouse_id": encrypt_pii(spouse_cleaned) if has_valid_spouse else "",
        "encrypted_name": encrypt_pii(name_clean),
        "masked_name": mask_full_name(name_clean),
        "encrypted_spouse_name": encrypt_pii(spouse_name_clean),
        "masked_spouse_name": mask_full_name(spouse_name_clean),
        "birth_date": birth_dt_str,
        "gender": gender_clean,
        "marital_status": marital_clean,
        "encrypted_phone": encrypt_pii(phone_std),
        "masked_phone": mask_phone_number(phone_std),
        "encrypted_alt_phone": encrypt_pii(alt_phone_std),
        "masked_alt_phone": mask_phone_number(alt_phone_std),
        "family_size": int(family_sz),
        "governorate": gov_clean,
        "area_camp": area_clean,
        "vulnerable_breadwinner": v_bw,
        "critical_health_cases": c_health,
        "has_elderly": h_elderly,
        "has_pregnant_nursing": h_preg,
        "has_infants_under_2": h_infants,
        "has_fragile_age_groups": f_age_combined,
        "shelter_type": shelter_clean,
        "appeal_type": appeal_clean,
        "vulnerability_score": int(score),
        "category": cat,
        "triggers": trig,
        "entered_by": entered_by,
        "is_quarantined": False,
        "updated_at": datetime.utcnow().isoformat(),
    }


# 5. إدارة المستخدمين عبر Supabase (app_users) + Secrets
def fetch_cloud_users() -> tuple[dict, str | None]:
    cloud_users = {}
    try:
        res = supabase.table("app_users").select("email, name, password, role").execute()
        for u in res.data or []:
            email_val = str(u.get("email", "")).strip().lower()
            if not email_val:
                continue
            cloud_users[email_val] = {
                "password_hash": str(u.get("password", "")),
                "role": str(u.get("role", "Data Entry")),
                "name": str(u.get("name", email_val)),
                "from_secrets": False,
                "from_cloud": True,
            }
        return cloud_users, None
    except Exception as err:
        return cloud_users, str(err)


def get_directory_users() -> tuple[dict, str | None]:
    users, cloud_err = fetch_cloud_users()
    if ADMIN_EMAIL and ADMIN_PASSWORD:
        users[ADMIN_EMAIL] = {
            "role": "General Manager",
            "name": ADMIN_NAME,
            "from_secrets": True,
            "from_cloud": False,
        }
    if ENTRY_EMAIL and ENTRY_PASSWORD and ENTRY_EMAIL != ADMIN_EMAIL:
        users[ENTRY_EMAIL] = {
            "role": "Data Entry",
            "name": ENTRY_NAME,
            "from_secrets": True,
            "from_cloud": False,
        }
    return users, cloud_err


def authenticate_user(email: str, plain_password: str) -> tuple[bool, dict | None]:
    email_clean = email.strip().lower()
    if not email_clean or not plain_password:
        return False, None

    if ADMIN_EMAIL and ADMIN_PASSWORD and email_clean == ADMIN_EMAIL:
        if hmac.compare_digest(ADMIN_PASSWORD, plain_password.strip()):
            return True, {"role": "General Manager", "name": ADMIN_NAME, "email": email_clean}
        return False, None

    if ENTRY_EMAIL and ENTRY_PASSWORD and email_clean == ENTRY_EMAIL:
        if hmac.compare_digest(ENTRY_PASSWORD, plain_password.strip()):
            return True, {"role": "Data Entry", "name": ENTRY_NAME, "email": email_clean}
        return False, None

    cloud_users, _ = fetch_cloud_users()
    user_rec = cloud_users.get(email_clean)
    if not user_rec:
        return False, None

    if verify_password(user_rec.get("password_hash", ""), plain_password.strip()):
        return True, {
            "role": user_rec["role"],
            "name": user_rec["name"],
            "email": email_clean,
        }

    return False, None


def save_new_user(email: str, name: str, plain_password: str, role: str, created_by: str) -> tuple[bool, str]:
    if st.session_state.get("user_role") not in {"General Manager", "General Supervisor"}:
        return False, "⛔ غير مصرح لك بإدارة الحسابات."
    if st.session_state.get("user_role") == "General Supervisor" and role != "Data Entry":
        return False, "⛔ المشرف العام مخوّل بإضافة باحثين ميدانيين فقط."

    email_clean = email.strip().lower()
    hashed_pw = hash_password(plain_password.strip())
    try:
        payload = {
            "email": email_clean,
            "name": name.strip(),
            "password": hashed_pw,
            "role": role,
            "created_by": created_by,
        }
        supabase.table("app_users").upsert(payload, on_conflict="email").execute()
        log_security_audit("CREATE_USER", f"إنشاء حساب {email_clean} بصلاحية {role}", notify_tg=True)
        return True, f"✅ تم حفظ حساب ({name.strip()}) بكلمة مرور مشفرة في قاعدة البيانات السحابية بشكل دائم!"
    except Exception as err:
        return False, f"❌ فشل الحفظ في جدول `app_users`: {err}"


def reset_user_password_admin(email: str, new_plain_password: str) -> tuple[bool, str]:
    caller_role = st.session_state.get("user_role")
    if caller_role not in {"General Manager", "General Supervisor"}:
        return False, "⛔ غير مصرح لك بتغيير كلمات المرور."

    email_clean = email.strip().lower()
    if email_clean in {ADMIN_EMAIL, ENTRY_EMAIL}:
        return False, "❌ هذا الحساب محمي عبر إعدادات Secrets ولا يمكن تغيير كلمة مروره من هنا."

    if len(new_plain_password.strip()) < 8:
        return False, "❌ كلمة المرور الجديدة قصيرة جداً! يجب أن تكون 8 خانات على الأقل."

    try:
        if caller_role == "General Supervisor":
            check_res = supabase.table("app_users").select("role").eq("email", email_clean).execute()
            if not check_res.data or check_res.data[0].get("role") != "Data Entry":
                return False, "⛔ المشرف العام مخوّل بتغيير كلمات مرور الباحثين الميدانيين فقط."

        hashed_pw = hash_password(new_plain_password.strip())
        supabase.table("app_users").update({"password": hashed_pw}).eq("email", email_clean).execute()
        log_security_audit("RESET_USER_PASSWORD", f"تعيين كلمة مرور جديدة للحساب {email_clean}", notify_tg=True)
        return True, f"✅ تم تحديث كلمة المرور للحساب `{email_clean}` بنجاح. يمكنك الآن إرسالها لصاحب الحساب."
    except Exception as err:
        return False, f"❌ تعذر تحديث كلمة المرور: {err}"


def delete_user_account(email: str) -> tuple[bool, str]:
    if st.session_state.get("user_role") not in {"General Manager", "General Supervisor"}:
        return False, "⛔ غير مصرح لك بحذف الحسابات."

    email_clean = email.strip().lower()
    if email_clean in {ADMIN_EMAIL, ENTRY_EMAIL}:
        return False, "❌ لا يمكن حذف حساب محمي عبر إعدادات Secrets."
    try:
        supabase.table("app_users").delete().eq("email", email_clean).execute()
        log_security_audit("DELETE_USER", f"حذف الحساب {email_clean}", notify_tg=True)
        return True, f"🗑️ تم حذف الحساب `{email_clean}` نهائياً من قاعدة البيانات السحابية."
    except Exception as err:
        return False, f"❌ تعذر حذف الحساب: {err}"


def get_manager_identities(all_users: dict) -> set[str]:
    gm_emails = {em.lower() for em, info in all_users.items() if info.get("role") == "General Manager"}
    if ADMIN_EMAIL:
        gm_emails.add(ADMIN_EMAIL.lower())
    return gm_emails


def mask_manager_references(df: pd.DataFrame, col_name: str, gm_emails: set[str]) -> pd.DataFrame:
    if df.empty or col_name not in df.columns or not gm_emails:
        return df
    masked_df = df.copy()

    def _mask_val(val):
        text = str(val or "")
        lowered = text.lower()
        for gm_em in gm_emails:
            if gm_em and gm_em in lowered:
                return "إدارة النظام 🔒"
        return val

    masked_df[col_name] = masked_df[col_name].apply(_mask_val)
    return masked_df


def build_team_activity_summary(all_users: dict, households_df: pd.DataFrame, deliveries_df: pd.DataFrame) -> pd.DataFrame:
    audit_rows = []
    try:
        res = (
            supabase.table("audit_logs")
            .select("actor_email, actor_role, action, created_at")
            .order("created_at", desc=True)
            .limit(2000)
            .execute()
        )
        audit_rows = res.data or []
    except Exception:
        pass

    audit_df = (
        pd.DataFrame(audit_rows)
        if audit_rows
        else pd.DataFrame(columns=["actor_email", "actor_role", "action", "created_at"])
    )

    summary_list = []
    for email, info in all_users.items():
        role = info.get("role", "Data Entry")
        if role == "General Manager":
            continue

        added_families = 0
        added_individuals = 0
        if not households_df.empty and "entered_by" in households_df.columns:
            user_hh = households_df[households_df["entered_by"].astype(str).str.contains(email, case=False, na=False)]
            added_families = len(user_hh)
            if "family_size" in user_hh.columns:
                added_individuals = int(user_hh["family_size"].sum())

        deliveries_count = 0
        parcels_delivered = 0
        if not deliveries_df.empty and "delivered_by" in deliveries_df.columns:
            user_del = deliveries_df[deliveries_df["delivered_by"].astype(str).str.contains(email, case=False, na=False)]
            deliveries_count = len(user_del)
            if "quantity" in user_del.columns:
                parcels_delivered = int(user_del["quantity"].sum())

        last_login = "—"
        enriched_count = 0
        created_researchers = 0
        if not audit_df.empty:
            u_logs = audit_df[audit_df["actor_email"].astype(str).str.lower() == email.lower()]
            if not u_logs.empty:
                logins = u_logs[u_logs["action"] == "LOGIN_SUCCESS"]
                if not logins.empty:
                    last_login = str(logins.iloc[0]["created_at"])[:16].replace("T", " ")
                enriched_count = len(u_logs[u_logs["action"] == "RESEARCHER_ENRICH_MISSING"])
                created_researchers = len(u_logs[u_logs["action"] == "CREATE_USER"])

        summary_list.append(
            {
                "العضو": info.get("name", email),
                "البريد الإلكتروني": email,
                "الدور الوظيفي": ROLE_LABELS.get(role, role),
                "أسر مُضافة": added_families,
                "إجمالي الأفراد": added_individuals,
                "سجلات استُكملت نواقصها": enriched_count,
                "عمليات تسليم مساعدات": deliveries_count,
                "طرود مُسلمة": parcels_delivered,
                "باحثون أنشأهم": created_researchers if role == "General Supervisor" else 0,
                "آخر تسجيل دخول": last_login,
            }
        )

    return pd.DataFrame(summary_list)


# 6. طبقة التعامل السحابي الصارم والمشفر مع البيانات
def get_existing_id_hashes(candidate_hashes: list[str]) -> set[str]:
    clean_candidates = [h for h in set(candidate_hashes) if h]
    if not clean_candidates:
        return set()
    existing = set()
    is_researcher_session = st.session_state.get("user_role") == "Data Entry"

    for start in range(0, len(clean_candidates), 200):
        chunk = clean_candidates[start : start + 200]
        if is_researcher_session:
            res = supabase.rpc("researcher_check_existing_hashes", {"candidate_hashes": chunk}).execute()
            for item in res.data or []:
                if isinstance(item, dict):
                    existing.update(item.values())
                elif item:
                    existing.add(item)
        else:
            res1 = supabase.table("households").select("id_hash").in_("id_hash", chunk).execute()
            for row in res1.data or []:
                if row.get("id_hash"):
                    existing.add(row["id_hash"])
            try:
                res2 = supabase.table("households").select("spouse_id_hash").in_("spouse_id_hash", chunk).execute()
                for row in res2.data or []:
                    if row.get("spouse_id_hash"):
                        existing.add(row["spouse_id_hash"])
            except Exception:
                pass
    return existing


def inspect_missing_fields_for_researcher(id_number: str) -> dict:
    id_h = hash_id_for_lookup(id_number)
    try:
        res = supabase.rpc("researcher_inspect_missing_fields", {"target_hash": id_h}).execute()
        if isinstance(res.data, dict):
            return res.data
    except Exception:
        pass
    return {"exists": False, "missing_fields": []}


def save_households_records_strict(records: list[dict], allow_update: bool = True) -> tuple[bool, str]:
    if not records:
        return False, "لا توجد سجلات صالحة للحفظ."

    is_researcher_session = st.session_state.get("user_role") == "Data Entry"

    try:
        if is_researcher_session or not allow_update:
            all_candidate_hashes = []
            for r in records:
                all_candidate_hashes.append(r["id_hash"])
                if r.get("spouse_id_hash"):
                    all_candidate_hashes.append(r["spouse_id_hash"])

            existing_hashes = get_existing_id_hashes(all_candidate_hashes)
            records = [
                r
                for r in records
                if (r["id_hash"] not in existing_hashes)
                and (not r.get("spouse_id_hash") or r["spouse_id_hash"] not in existing_hashes)
            ]
            if not records:
                return False, "⛔ جميع الهويات المدخلة (أو هويات الأزواج المرتبطة) مسجلة مسبقاً."

            if is_researcher_session:
                res = supabase.rpc("researcher_insert_households", {"records": records}).execute()
                inserted_count = res.data if isinstance(res.data, int) else len(records)
                if inserted_count >= 5:
                    log_security_audit("BULK_RESEARCHER_INSERT", f"إدخال جماعي لـ {inserted_count} أسرة", notify_tg=True)
                return True, f"✅ تم تشفير وحفظ {inserted_count} سجل جديد بنجاح عبر بوابة الإدخال المقيدة."
            else:
                supabase.table("households").insert(records).execute()
        else:
            supabase.table("households").upsert(records, on_conflict="id_hash").execute()

        if len(records) >= 5:
            log_security_audit("BULK_ADMIN_UPSERT", f"معالجة جماعية لـ {len(records)} أسرة", notify_tg=True)

        return True, f"✅ تم تشفير وحفظ {len(records)} سجل بنجاح وأمان في قاعدة البيانات السحابية."
    except Exception as err:
        return (
            False,
            f"❌ فشل الحفظ السحابي! لم يتم حفظ البيانات؛ يرجى عدم إغلاق الصفحة والمحاولة مجدداً. التفاصيل: {err}",
        )


def enrich_existing_household_for_researcher(record: dict) -> tuple[bool, str]:
    try:
        res = supabase.rpc("researcher_enrich_missing_fields", {"record": record}).execute()
        if res.data:
            log_security_audit(
                "RESEARCHER_ENRICH_MISSING",
                f"استكمال نواقص السجل المنتهي بـ {record.get('id_last4', '****')}",
            )
            return True, "✅ تم استكمال الحقول الناقصة للسجل المسجل مسبقاً بنجاح، مع الحفاظ الكامل على البيانات السابقة."
        return False, "⚠️ لم يتم العثور على السجل أو لم تكن هناك حقول ناقصة قابلة للتحديث."
    except Exception as err:
        return False, f"❌ تعذر استكمال البيانات الناقصة: {err}"


def quarantine_household_record(id_number: str, reason: str, actor_tag: str) -> tuple[bool, str]:
    if st.session_state.get("user_role") != "General Manager":
        return False, "⛔ هذه الصلاحية محصورة بالمدير العام فقط."
    id_h = hash_id_for_lookup(id_number)
    try:
        res = supabase.table("households").select("id_hash, id_last4").eq("id_hash", id_h).execute()
        if not res.data:
            res = supabase.table("households").select("id_hash, id_last4").eq("spouse_id_hash", id_h).execute()
        if not res.data:
            return False, "❌ لم يتم العثور على سجل مطابق لرقم الهوية المدخل."
        target_hash = res.data[0]["id_hash"]
        last4 = res.data[0]["id_last4"]
        supabase.table("households").update(
            {
                "is_quarantined": True,
                "quarantine_reason": reason.strip() or "استبعاد إداري",
                "quarantined_by": actor_tag,
                "quarantined_at": datetime.utcnow().isoformat(),
            }
        ).eq("id_hash", target_hash).execute()
        log_security_audit("QUARANTINE_HOUSEHOLD", f"نقل السجل المنتهي بـ {last4} للحجر. السبب: {reason}", notify_tg=True)
        return True, f"🧊 تم نقل السجل المنتهي بـ `{last4}` إلى الأرشيف/الحجر الآمن واستبعاده من كشوفات الصرف."
    except Exception as err:
        return False, f"❌ تعذر نقل السجل للحجر: {err}"


def restore_quarantined_household(id_hash: str) -> tuple[bool, str]:
    if st.session_state.get("user_role") != "General Manager":
        return False, "⛔ هذه الصلاحية محصورة بالمدير العام فقط."
    try:
        supabase.table("households").update(
            {
                "is_quarantined": False,
                "quarantine_reason": "",
                "quarantined_by": "",
                "quarantined_at": None,
                "updated_at": datetime.utcnow().isoformat(),
            }
        ).eq("id_hash", id_hash).execute()
        log_security_audit("RESTORE_HOUSEHOLD", f"استرجاع سجل من الحجر ({id_hash[:10]}...)", notify_tg=True)
        return True, "✅ تم استرجاع السجل إلى القائمة النشطة بنجاح."
    except Exception as err:
        return False, f"❌ تعذر استرجاع السجل: {err}"


def fetch_households_secure(reveal_pii: bool = False, include_quarantined: bool = False) -> pd.DataFrame:
    user_role = st.session_state.get("user_role")
    if user_role not in {"General Manager", "General Supervisor"}:
        return pd.DataFrame()

    is_manager = user_role == "General Manager"
    can_decrypt = is_manager and reveal_pii

    if can_decrypt:
        select_cols = "*"
        log_security_audit("DECRYPT_HOUSEHOLDS_VIEW", "كشف البيانات الشخصية الكاملة في لوحة المؤشرات/التوزيع", notify_tg=True)
    else:
        select_cols = (
            "id_hash, id_last4, spouse_id_hash, spouse_id_last4, masked_name, masked_spouse_name, "
            "birth_date, gender, marital_status, masked_phone, masked_alt_phone, "
            "family_size, governorate, area_camp, vulnerable_breadwinner, critical_health_cases, "
            "has_elderly, has_pregnant_nursing, has_infants_under_2, has_fragile_age_groups, "
            "shelter_type, appeal_type, last_aid_date, vulnerability_score, category, triggers, "
            "entered_by, is_quarantined, quarantine_reason, quarantined_by, quarantined_at"
        )

    all_rows = []
    batch_size = 1000
    start = 0

    try:
        while True:
            res = (
                supabase.table("households")
                .select(select_cols)
                .range(start, start + batch_size - 1)
                .execute()
            )
            batch = res.data or []
            all_rows.extend(batch)
            if len(batch) < batch_size:
                break
            start += batch_size
    except Exception as err:
        st.error(f"❌ خطأ أثناء جلب البيانات من السحابة: {err}")
        return pd.DataFrame()

    if not all_rows:
        return pd.DataFrame()

    df = pd.DataFrame(all_rows)
    if "is_quarantined" not in df.columns:
        df["is_quarantined"] = False
    df["is_quarantined"] = df["is_quarantined"].fillna(False).astype(bool)

    if not include_quarantined:
        df = df[~df["is_quarantined"]].copy()

    if df.empty:
        return pd.DataFrame()

    today_ts = pd.Timestamp.today().normalize()
    df["days_since_last_aid"] = (
        (today_ts - pd.to_datetime(df["last_aid_date"], errors="coerce"))
        .dt.days.fillna(999)
        .clip(lower=0)
        .astype(int)
    )

    for col_name, default_val in [
        ("family_size", 1),
        ("governorate", "غير محدد"),
        ("area_camp", ""),
        ("gender", "غير محدد"),
        ("marital_status", "متزوج"),
        ("appeal_type", ""),
        ("birth_date", "—"),
    ]:
        if col_name not in df.columns:
            df[col_name] = default_val
        df[col_name] = df[col_name].fillna(default_val)

    df["appeal_type"] = df["appeal_type"].apply(lambda x: format_appeal_types_str(x) or "—")
    df["family_size"] = df["family_size"].astype(int)

    if can_decrypt:
        df["id_number"] = df["encrypted_id"].apply(decrypt_pii)
        df["spouse_id_number"] = df.get("encrypted_spouse_id", pd.Series([""] * len(df))).apply(
            lambda x: decrypt_pii(x) if x else "—"
        )
        df["name"] = df["encrypted_name"].apply(decrypt_pii)
        df["spouse_name"] = df.get("encrypted_spouse_name", pd.Series([""] * len(df))).apply(
            lambda x: decrypt_pii(x) if x else "—"
        )
        df["standardized_phone"] = df["encrypted_phone"].apply(decrypt_pii)
        df["alt_phone"] = df.get("encrypted_alt_phone", pd.Series([""] * len(df))).apply(
            lambda x: decrypt_pii(x) if x else "—"
        )
    else:
        df["id_number"] = "*****" + df["id_last4"].astype(str)
        df["spouse_id_number"] = df.get("spouse_id_last4", pd.Series([None] * len(df))).apply(
            lambda x: f"*****{x}" if pd.notna(x) and str(x).strip() else "—"
        )
        df["name"] = df["masked_name"]
        df["spouse_name"] = df.get("masked_spouse_name", pd.Series(["—"] * len(df))).fillna("—")
        df["standardized_phone"] = df["masked_phone"]
        df["alt_phone"] = df.get("masked_alt_phone", pd.Series(["—"] * len(df))).fillna("—")

    return df


def find_household_by_id_secure(id_number: str, reveal_pii: bool = False) -> dict | None:
    user_role = st.session_state.get("user_role")
    if user_role not in {"General Manager", "General Supervisor"}:
        return None

    id_h = hash_id_for_lookup(id_number)
    is_manager = user_role == "General Manager"
    can_decrypt = is_manager and reveal_pii

    select_cols = (
        "*"
        if can_decrypt
        else (
            "id_hash, id_last4, spouse_id_last4, masked_name, masked_spouse_name, "
            "birth_date, gender, marital_status, masked_phone, masked_alt_phone, "
            "family_size, governorate, area_camp, vulnerable_breadwinner, critical_health_cases, "
            "has_elderly, has_pregnant_nursing, has_infants_under_2, has_fragile_age_groups, "
            "shelter_type, appeal_type, last_aid_date, vulnerability_score, category, triggers, "
            "is_quarantined, quarantine_reason"
        )
    )

    try:
        res = supabase.table("households").select(select_cols).eq("id_hash", id_h).execute()
        if not res.data:
            res = supabase.table("households").select(select_cols).eq("spouse_id_hash", id_h).execute()
        if not res.data:
            return None

        row = res.data[0]
        today_ts = pd.Timestamp.today().normalize()
        last_dt = pd.to_datetime(row.get("last_aid_date"), errors="coerce")
        row["days_since_last_aid"] = int(max(0, (today_ts - last_dt).days)) if pd.notna(last_dt) else 999

        if can_decrypt:
            row["display_id"] = decrypt_pii(row.get("encrypted_id", ""))
            row["display_spouse_id"] = decrypt_pii(row.get("encrypted_spouse_id", ""))
            row["display_name"] = decrypt_pii(row.get("encrypted_name", ""))
            row["display_spouse_name"] = decrypt_pii(row.get("encrypted_spouse_name", ""))
            row["display_phone"] = decrypt_pii(row.get("encrypted_phone", ""))
            row["display_alt_phone"] = decrypt_pii(row.get("encrypted_alt_phone", ""))
        else:
            row["display_id"] = "*****" + str(row.get("id_last4", ""))
            row["display_spouse_id"] = "*****" + str(row.get("spouse_id_last4", "")) if row.get("spouse_id_last4") else ""
            row["display_name"] = row.get("masked_name", "—")
            row["display_spouse_name"] = row.get("masked_spouse_name", "—")
            row["display_phone"] = row.get("masked_phone", "—")
            row["display_alt_phone"] = row.get("masked_alt_phone", "—")
        return row
    except Exception as err:
        st.error(f"❌ خطأ في البحث السحابي: {err}")
        return None


def fetch_aid_deliveries_secure(reveal_pii: bool = False) -> pd.DataFrame:
    user_role = st.session_state.get("user_role")
    if user_role not in {"General Manager", "General Supervisor"}:
        return pd.DataFrame()

    is_manager = user_role == "General Manager"
    can_decrypt = is_manager and reveal_pii

    if can_decrypt:
        select_cols = "*"
        log_security_audit("DECRYPT_AID_LOGS_VIEW", "كشف الملاحظات الميدانية وسجل التسليم", notify_tg=True)
    else:
        select_cols = "delivery_id, id_last4, masked_name, aid_type, quantity, delivery_date, delivered_by, created_at"

    all_rows = []
    batch_size = 1000
    start = 0

    try:
        while True:
            res = (
                supabase.table("aid_deliveries")
                .select(select_cols)
                .order("created_at", desc=True)
                .range(start, start + batch_size - 1)
                .execute()
            )
            batch = res.data or []
            all_rows.extend(batch)
            if len(batch) < batch_size:
                break
            start += batch_size
    except Exception as err:
        st.error(f"❌ خطأ في جلب سجل المساعدات: {err}")
        return pd.DataFrame()

    if not all_rows:
        return pd.DataFrame()

    df = pd.DataFrame(all_rows)
    df["id_number"] = "*****" + df["id_last4"].astype(str)
    df["household_name"] = df["masked_name"]
    if can_decrypt and "encrypted_notes" in df.columns:
        df["notes"] = df["encrypted_notes"].apply(decrypt_pii)
    else:
        df["notes"] = "ملاحظات مشفرة 🔒"

    display_order = [
        "delivery_id",
        "id_number",
        "household_name",
        "aid_type",
        "quantity",
        "delivery_date",
        "notes",
        "delivered_by",
        "created_at",
    ]
    return df[[c for c in display_order if c in df.columns]]


def log_aid_delivery_secure(
    id_number: str,
    aid_type: str,
    quantity: int,
    delivery_dt: date,
    notes: str,
    delivered_by: str,
) -> tuple[bool, str]:
    if st.session_state.get("user_role") not in {"General Manager", "General Supervisor"}:
        return False, "⛔ غير مصرح لك بتسجيل تسليم المساعدات."

    id_h = hash_id_for_lookup(id_number)
    try:
        res = supabase.table("households").select("*").eq("id_hash", id_h).execute()
        if not res.data:
            res = supabase.table("households").select("*").eq("spouse_id_hash", id_h).execute()
        if not res.data:
            return False, "❌ المستفيد غير موجود في قاعدة البيانات."
        hh = res.data[0]
        if hh.get("is_quarantined"):
            return False, "⛔ هذا السجل محجور/مؤرشف إدارياً ولا يمكن صرف مساعدات له."

        primary_id_hash = hh["id_hash"]

        delivery_record = {
            "delivery_id": f"AID-{datetime.utcnow().strftime('%Y%m%d%H%M%S')}-{hh['id_last4']}",
            "id_hash": primary_id_hash,
            "id_last4": hh["id_last4"],
            "masked_name": hh["masked_name"],
            "aid_type": aid_type,
            "quantity": int(quantity),
            "delivery_date": delivery_dt.isoformat(),
            "encrypted_notes": encrypt_pii(notes),
            "delivered_by": delivered_by,
        }

        supabase.table("aid_deliveries").insert(delivery_record).execute()

        new_score, new_cat, new_trig = calculate_vulnerability_score(
            {
                "vulnerable_breadwinner": hh.get("vulnerable_breadwinner", False),
                "critical_health_cases": hh.get("critical_health_cases", False),
                "has_elderly": hh.get("has_elderly", False),
                "has_pregnant_nursing": hh.get("has_pregnant_nursing", False),
                "has_infants_under_2": hh.get("has_infants_under_2", False),
                "has_fragile_age_groups": hh.get("has_fragile_age_groups", False),
                "shelter_type": hh.get("shelter_type", "غير محدد"),
                "days_since_last_aid": 0,
            }
        )

        supabase.table("households").update(
            {
                "last_aid_date": delivery_dt.isoformat(),
                "vulnerability_score": int(new_score),
                "category": new_cat,
                "triggers": new_trig,
                "updated_at": datetime.utcnow().isoformat(),
            }
        ).eq("id_hash", primary_id_hash).execute()

        return True, f"✅ تم توثيق التسليم سحابياً وتحديث تصنيف الأسرة إلى: {new_cat}."
    except Exception as err:
        return False, f"❌ تعذر إتمام عملية التسليم: {err}"


def approve_batch_allocation_deliveries(
    selected_rows_df: pd.DataFrame,
    aid_type: str,
    quantity_per_family: int,
    delivery_dt: date,
    batch_notes: str,
    delivered_by: str,
) -> tuple[bool, str]:
    if st.session_state.get("user_role") not in {"General Manager", "General Supervisor"}:
        return False, "⛔ غير مصرح لك باعتماد كشوفات الصرف الجماعية."
    if selected_rows_df.empty:
        return False, "لا توجد أسر في الكشف للاعتماد."

    try:
        delivery_records = []
        now_ts = datetime.utcnow().strftime("%Y%m%d%H%M%S")
        enc_note = encrypt_pii(batch_notes)

        for idx, r in selected_rows_df.iterrows():
            delivery_records.append(
                {
                    "delivery_id": f"BATCH-{now_ts}-{idx}-{r['id_last4']}",
                    "id_hash": r["id_hash"],
                    "id_last4": r["id_last4"],
                    "masked_name": r["masked_name"],
                    "aid_type": aid_type,
                    "quantity": int(quantity_per_family),
                    "delivery_date": delivery_dt.isoformat(),
                    "encrypted_notes": enc_note,
                    "delivered_by": delivered_by,
                }
            )

        for start in range(0, len(delivery_records), 200):
            supabase.table("aid_deliveries").insert(delivery_records[start : start + 200]).execute()

        for _, r in selected_rows_df.iterrows():
            new_score, new_cat, new_trig = calculate_vulnerability_score(
                {
                    "vulnerable_breadwinner": r.get("vulnerable_breadwinner", False),
                    "critical_health_cases": r.get("critical_health_cases", False),
                    "has_elderly": r.get("has_elderly", False),
                    "has_pregnant_nursing": r.get("has_pregnant_nursing", False),
                    "has_infants_under_2": r.get("has_infants_under_2", False),
                    "has_fragile_age_groups": r.get("has_fragile_age_groups", False),
                    "shelter_type": r.get("shelter_type", "غير محدد"),
                    "days_since_last_aid": 0,
                }
            )
            supabase.table("households").update(
                {
                    "last_aid_date": delivery_dt.isoformat(),
                    "vulnerability_score": int(new_score),
                    "category": new_cat,
                    "triggers": new_trig,
                    "updated_at": datetime.utcnow().isoformat(),
                }
            ).eq("id_hash", r["id_hash"]).execute()

        log_security_audit(
            "BATCH_AID_ALLOCATION",
            f"اعتماد صرف جماعي ({aid_type}) لـ {len(delivery_records)} أسرة",
            notify_tg=True,
        )
        return True, f"✅ تم اعتماد وتوثيق صرف ({aid_type}) لعدد {len(delivery_records)} أسرة بنجاح وتحديث سجل الاستحقاق!"
    except Exception as err:
        return False, f"❌ حدث خطأ أثناء اعتماد الصرف الجماعي: {err}"


# تهيئة وتفريغ حقول نموذج الإدخال الفردي
FORM_DEFAULTS = {
    "hh_form_id": "",
    "hh_form_name": "",
    "hh_form_birth_date": date(1990, 1, 1),
    "hh_form_gender": GENDER_OPTIONS[0],
    "hh_form_marital_status": MARITAL_STATUS_OPTIONS[0],
    "hh_form_spouse_id": "",
    "hh_form_spouse_name": "",
    "hh_form_family_size": 1,
    "hh_form_gov": GOVERNORATES_LIST[0],
    "hh_form_area": "",
    "hh_form_phone": "",
    "hh_form_alt_phone": "",
    "hh_form_shelter": SHELTERS_OPTIONS[0],
    "hh_form_appeal_type": [],
    "hh_form_v_bw": False,
    "hh_form_c_health": False,
    "hh_form_elderly": False,
    "hh_form_pregnant_nursing": False,
    "hh_form_infants_under_2": False,
    "researcher_locked_fields": {},
}

if st.session_state.get("hh_form_reset_pending", False):
    for k, v in FORM_DEFAULTS.items():
        st.session_state[k] = v.copy() if isinstance(v, (dict, list)) else v
    st.session_state["hh_form_reset_pending"] = False
else:
    for k, v in FORM_DEFAULTS.items():
        if k not in st.session_state:
            st.session_state[k] = v.copy() if isinstance(v, (dict, list)) else v

if "hh_form_feedback" not in st.session_state:
    st.session_state["hh_form_feedback"] = None

if "logged_in" not in st.session_state:
    st.session_state.logged_in = False
    st.session_state.user_role = None
    st.session_state.user_email = None
    st.session_state.user_display_name = None

if "failed_attempts" not in st.session_state:
    st.session_state.failed_attempts = 0
    st.session_state.lockout_until = 0.0

if "manual_logout" not in st.session_state:
    st.session_state.manual_logout = False

directory_users, cloud_users_err = get_directory_users()

if not st.session_state.logged_in and not st.session_state.manual_logout:
    saved_token = cookie_manager.get(SESSION_COOKIE_NAME)
    session_payload = verify_session_token(saved_token)
    if session_payload is not None:
        restored_email = session_payload["email"].strip().lower()
        if restored_email in directory_users:
            st.session_state.logged_in = True
            st.session_state.user_email = restored_email
            st.session_state.user_role = directory_users[restored_email]["role"]
            st.session_state.user_display_name = directory_users[restored_email]["name"]
            st.rerun()

# ==================== واجهة تسجيل الدخول الآمنة ====================
if not st.session_state.logged_in:
    st.markdown(
        "<h2 style='text-align: center;'>🔑 تسجيل الدخول | نظام الذكاء الإغاثي الموحد (سحابي مشفّر)</h2>",
        unsafe_allow_html=True,
    )
    st.markdown(
        "<p style='text-align: center; color: gray;'>GLOBAL GAZA SOLIDARITY — بوابة الوصول المحمية للإدارة والمشرفين والباحثين</p>",
        unsafe_allow_html=True,
    )

    col1, col2, col3 = st.columns([1, 2, 1])
    with col2:
        if time.time() < st.session_state.lockout_until:
            remaining = int(st.session_state.lockout_until - time.time())
            st.error(f"🔒 تم قفل تسجيل الدخول مؤقتاً لكثرة المحاولات الخاطئة. يرجى الانتظار {remaining} ثانية.")
            st.stop()

        if not directory_users:
            st.warning(
                """⚠️ **النظام مقفل حالياً لأغراض الأمان.**
يرجى إضافة بريدك الشخصي وكلمة المرور في **Streamlit Secrets** لتفعيل تسجيل الدخول:

`ADMIN_EMAIL = "your_email@example.com"`

`ADMIN_PASSWORD = "كلمة_مرور_قوية"`"""
            )
        else:
            with st.form("login_form"):
                email_input = st.text_input("البريد الإلكتروني", placeholder="name@domain.com").strip().lower()
                password_input = st.text_input("كلمة المرور", type="password", placeholder="••••••••")
                login_submit = st.form_submit_button("دخول آمن للنظام")

                if login_submit:
                    ok_auth, user_info = authenticate_user(email_input, password_input)
                    if ok_auth and user_info is not None:
                        st.session_state.failed_attempts = 0
                        st.session_state.manual_logout = False
                        st.session_state.logged_in = True
                        st.session_state.user_role = user_info["role"]
                        st.session_state.user_email = user_info["email"]
                        st.session_state.user_display_name = user_info["name"]

                        token_str = create_session_token(
                            email=user_info["email"],
                            role=user_info["role"],
                            name=user_info["name"],
                            ttl_hours=SESSION_TTL_HOURS,
                        )
                        cookie_manager.set(
                            SESSION_COOKIE_NAME,
                            token_str,
                            expires_at=datetime.now() + timedelta(hours=SESSION_TTL_HOURS),
                        )

                        notify_login = user_info["role"] in {"General Manager", "General Supervisor"}
                        log_security_audit(
                            "LOGIN_SUCCESS",
                            f"تسجيل دخول {user_info['email']}",
                            notify_tg=notify_login,
                        )
                        st.success(f"أهلاً بك {st.session_state.user_display_name}!")
                        time.sleep(0.4)
                        st.rerun()
                    else:
                        st.session_state.failed_attempts += 1
                        if st.session_state.failed_attempts >= 5:
                            st.session_state.lockout_until = time.time() + 120
                            st.session_state.failed_attempts = 0
                            send_telegram_alert(
                                "🚨 تحذير أمني: محاولات دخول فاشلة متكررة",
                                f"تم قفل محاولات الدخول مؤقتاً لمدة دقيقتين بعد 5 محاولات فاشلة للبريد `{email_input}`.",
                            )
                        else:
                            time.sleep(1.5)
                        st.error("❌ بيانات الدخول غير صحيحة!")

# ==================== واجهة النظام بعد تسجيل الدخول ====================
else:
    user_role = st.session_state.user_role
    is_manager = user_role == "General Manager"
    is_supervisor = user_role == "General Supervisor"
    is_researcher = user_role == "Data Entry"
    current_user_tag = f"{st.session_state.user_display_name} ({st.session_state.user_email})"
    gm_identities = get_manager_identities(directory_users)

    col_title, col_user, col_logout = st.columns([5, 4, 2])
    with col_title:
        st.title("🇵🇸 نظام الذكاء الإغاثي الموحد السحابي")
        st.caption("GLOBAL GAZA SOLIDARITY — منصة توحيد البيانات الإغاثية المشفرة ومكافحة التكرار")
    with col_user:
        role_ar = ROLE_LABELS.get(user_role, "باحث ميداني ✍️")
        st.markdown(f"**👤 الحساب:** `{st.session_state.user_display_name}` ({st.session_state.user_email})")
        tg_badge = " | **📲 تنبيهات تيليجرام:** مفعّلة" if (TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID) else ""
        st.markdown(f"**🛡️ الصلاحية:** {role_ar} | **🔐 التشفير:** نشط (AES/HMAC) ✅{tg_badge}")
    with col_logout:
        st.write("")
        if st.button("تسجيل الخروج 🚪", key="logout_btn"):
            st.session_state.manual_logout = True
            st.session_state.logged_in = False
            st.session_state.user_role = None
            st.session_state.user_email = None
            st.session_state.user_display_name = None
            try:
                cookie_manager.delete(SESSION_COOKIE_NAME)
            except Exception:
                pass
            time.sleep(0.3)
            st.rerun()

    if is_manager:
        tab1, tab_alloc, tab_gov, tab2, tab3, tab4, tab5 = st.tabs(
            [
                "📊 لوحة المؤشرات",
                "🎯 التوزيع الذكي",
                "📈 تقارير المانحين",
                "📥 رفع جماعي (Bulk)",
                "✍️ إدخال فردي",
                "📦 تتبع التسليم",
                "⚙️ تحكم المدير",
            ]
        )
    elif is_supervisor:
        tab1, tab_alloc, tab_gov, tab2, tab3, tab4, tab5 = st.tabs(
            [
                "📊 لوحة المؤشرات",
                "🎯 التوزيع الذكي",
                "📈 تقارير المانحين",
                "📥 رفع جماعي (Bulk)",
                "✍️ إدخال فردي",
                "📦 تتبع التسليم",
                "👥 إدارة الأعضاء",
            ]
        )
    else:
        st.info(
            "🛡️ صلاحيات الباحث الميداني: يمكنك إضافة حالات أسر جديدة، أو استكمال الحقول الناقصة للسجلات القديمة فقط مع قفل البيانات المسجلة مسبقاً لمنع التغيير."
        )
        tab2, tab3 = st.tabs(
            [
                "📥 بوابة معالجة الملفات (Bulk)",
                "✍️ إدخال حالة فردية",
            ]
        )
        tab1, tab_alloc, tab_gov, tab4, tab5 = None, None, None, None, None

    # 1. لوحة المؤشرات (للمدير العام والمشرف العام)
    if tab1 is not None:
        with tab1:
            st.subheader("📊 مؤشرات الأداء الحية ومراقبة العمليات")

            reveal_pii_dash = False
            if is_manager:
                reveal_pii_dash = st.checkbox(
                    "🔓 فك تشفير وكشف البيانات الشخصية الكاملة (للمدير العام فقط - يُسجل في سجل التدقيق)",
                    value=False,
                    key="dash_reveal_pii",
                )

            db_df = fetch_households_secure(reveal_pii=reveal_pii_dash, include_quarantined=False)
            aid_df = fetch_aid_deliveries_secure(reveal_pii=reveal_pii_dash)

            if is_supervisor and not db_df.empty:
                db_df = mask_manager_references(db_df, "entered_by", gm_identities)
            if is_supervisor and not aid_df.empty:
                aid_df = mask_manager_references(aid_df, "delivered_by", gm_identities)

            if db_df.empty:
                st.info("قاعدة البيانات الموحدة النشطة فارغة حالياً. ابدأ بإدخال الحالات الفردية أو رفع كشف جماعي.")
            else:
                total_families = len(db_df)
                total_individuals = int(db_df["family_size"].sum())
                families_in_tents = len(db_df[db_df["shelter_type"].isin(["خيمة", "عراء", "خيمة قماشية"])])
                covered = len(db_df[db_df["days_since_last_aid"] <= 30])
                critical_a = len(db_df[db_df["category"].astype(str).str.startswith("A")])

                col1, col2, col3, col4, col5 = st.columns(5)
                col1.metric("إجمالي الأسر النشطة", f"{total_families}")
                col2.metric("إجمالي الأفراد المستفيدين", f"{total_individuals}")
                col3.metric("فئة الخطر الحرج (A)", f"{critical_a}")
                col4.metric("نسبة السكن بالخيام/العراء", f"{(families_in_tents / total_families) * 100:.1f}%")
                col5.metric("معدل التغطية (≤ 30 يوماً)", f"{(covered / total_families) * 100:.1f}%")

                st.markdown("---")
                st.markdown("### 🔍 تصفية السجل الموحد")

                f_col1, f_col2, f_col3, f_col4 = st.columns(4)
                with f_col1:
                    if is_manager and reveal_pii_dash:
                        search_query = st.text_input("بحث برقم الهوية أو الاسم", key="dash_search").strip()
                    else:
                        search_query = st.text_input(
                            "بحث برقم الهوية الكامل (9 خانات)",
                            max_chars=9,
                            key="dash_search_hash",
                        ).strip()
                with f_col2:
                    govs_list = ["الكل"] + sorted(db_df["governorate"].dropna().astype(str).unique().tolist())
                    selected_gov = st.selectbox("تصفية حسب المحافظة", govs_list, key="dash_gov")
                with f_col3:
                    categories_list = ["الكل"] + sorted(db_df["category"].dropna().astype(str).unique().tolist())
                    selected_cat = st.selectbox("تصفية حسب تصنيف الهشاشة", categories_list, key="dash_cat")
                with f_col4:
                    appeals_list = ["الكل", "بدون مناشدة (فارغ)"] + APPEAL_TYPES_OPTIONS
                    selected_appeal = st.selectbox("تصفية حسب نوع المناشدة", appeals_list, key="dash_appeal")

                filtered_df = db_df.copy()
                if search_query:
                    if is_manager and reveal_pii_dash:
                        filtered_df = filtered_df[
                            filtered_df["id_number"].astype(str).str.contains(search_query, na=False)
                            | filtered_df["spouse_id_number"].astype(str).str.contains(search_query, na=False)
                            | filtered_df["name"].astype(str).str.contains(search_query, case=False, na=False)
                            | filtered_df["spouse_name"].astype(str).str.contains(search_query, case=False, na=False)
                        ]
                    else:
                        cleaned_sq = re.sub(r"\D", "", search_query)
                        if len(cleaned_sq) == 9:
                            target_hash = hash_id_for_lookup(cleaned_sq)
                            filtered_df = filtered_df[
                                (filtered_df["id_hash"] == target_hash)
                                | (filtered_df["spouse_id_hash"] == target_hash)
                            ]
                        else:
                            st.warning("⚠️ للبحث عن حالة، أدخل رقم الهوية الكامل المكون من 9 خانات.")
                            filtered_df = filtered_df.iloc[0:0]

                if selected_gov != "الكل":
                    filtered_df = filtered_df[filtered_df["governorate"].astype(str) == selected_gov]
                if selected_cat != "الكل":
                    filtered_df = filtered_df[filtered_df["category"].astype(str) == selected_cat]
                if selected_appeal == "بدون مناشدة (فارغ)":
                    filtered_df = filtered_df[filtered_df["appeal_type"].astype(str).isin(["", "—"])]
                elif selected_appeal != "الكل":
                    filtered_df = filtered_df[
                        filtered_df["appeal_type"].astype(str).str.contains(re.escape(selected_appeal), na=False)
                    ]

                view_cols = [
                    "id_number",
                    "name",
                    "birth_date",
                    "gender",
                    "marital_status",
                    "spouse_id_number",
                    "spouse_name",
                    "family_size",
                    "governorate",
                    "area_camp",
                    "standardized_phone",
                    "alt_phone",
                    "shelter_type",
                    "appeal_type",
                    "vulnerability_score",
                    "category",
                    "triggers",
                    "entered_by",
                ]
                view_df = filtered_df[[c for c in view_cols if c in filtered_df.columns]].copy()

                st.dataframe(view_df, use_container_width=True)

                csv_export = view_df.to_csv(index=False).encode("utf-8-sig")
                st.download_button(
                    label="⬇️ تصدير السجل المعروض (CSV متوافق مع Excel)",
                    data=csv_export,
                    file_name=f"relief_households_{date.today().isoformat()}.csv",
                    mime="text/csv",
                )

                if not aid_df.empty:
                    st.markdown("---")
                    st.markdown(f"### 📦 ملخص تسليم المساعدات المسجلة ({len(aid_df)} عملية)")
                    st.dataframe(aid_df, use_container_width=True)

    # 1.ب محرك التوزيع الذكي وتوليد كشوفات الصرف
    if tab_alloc is not None:
        with tab_alloc:
            st.subheader("🎯 محرك التوزيع الذكي وتوليد كشوفات الصرف حسب الأولوية")
            st.markdown(
                "حدد كمية الطرود المتاحة والمعايير الجغرافية ليقوم النظام بفرز الأسر الأشد احتياجاً وتوليد كشف الصرف واعتماده جماعياً."
            )

            reveal_alloc_pii = False
            if is_manager:
                reveal_alloc_pii = st.checkbox(
                    "🔓 إظهار الأسماء وأرقام الهويات والجوالات الكاملة في كشف التوزيع (للمدير العام فقط)",
                    value=False,
                    key="alloc_reveal_pii",
                )

            alloc_base_df = fetch_households_secure(reveal_pii=reveal_alloc_pii, include_quarantined=False)

            if alloc_base_df.empty:
                st.info("لا توجد أسر نشطة في قاعدة البيانات لتوليد كشف توزيع.")
            else:
                with st.container(border=True):
                    ac1, ac2, ac3, ac4 = st.columns(4)
                    with ac1:
                        alloc_aid_type = st.selectbox("نوع المساعدة المتوفرة", AID_TYPES_LIST, key="alloc_aid_type")
                    with ac2:
                        alloc_quota = st.number_input("عدد الطرود / الحصص المتاحة", min_value=1, max_value=5000, value=50, key="alloc_quota")
                    with ac3:
                        gov_opts = ["جميع المحافظات"] + sorted(alloc_base_df["governorate"].dropna().astype(str).unique().tolist())
                        alloc_gov = st.selectbox("المحافظة المستهدفة", gov_opts, key="alloc_gov")
                    with ac4:
                        alloc_appeals_selected = st.multiselect(
                            "نوع المناشدة المطلوب (اتركه فارغاً للكل)",
                            APPEAL_TYPES_OPTIONS,
                            default=[],
                            placeholder="اختر نوعاً أو أكثر...",
                            key="alloc_appeal",
                        )

                    ac5, ac6, ac7 = st.columns([2, 2, 2])
                    with ac5:
                        area_filter_txt = st.text_input("تصفية باسم المخيم / المنطقة (اختياري)", key="alloc_area").strip()
                    with ac6:
                        cat_opts = ["جميع الفئات (حسب أعلى درجة)", "A (حرج جداً) فقط", "A و B فقط"]
                        alloc_cat_mode = st.selectbox("نطاق فئات الهشاشة", cat_opts, key="alloc_cat_mode")
                    with ac7:
                        min_family_sz = st.number_input("الحد الأدنى لعدد أفراد الأسرة", min_value=1, max_value=20, value=1, key="alloc_min_fam")

                cand_df = alloc_base_df[alloc_base_df["family_size"] >= int(min_family_sz)].copy()

                if alloc_gov != "جميع المحافظات":
                    cand_df = cand_df[cand_df["governorate"] == alloc_gov]
                if alloc_appeals_selected:
                    pattern = "|".join(re.escape(item) for item in alloc_appeals_selected)
                    cand_df = cand_df[cand_df["appeal_type"].astype(str).str.contains(pattern, na=False)]
                if area_filter_txt:
                    cand_df = cand_df[cand_df["area_camp"].astype(str).str.contains(area_filter_txt, case=False, na=False)]
                if alloc_cat_mode == "A (حرج جداً) فقط":
                    cand_df = cand_df[cand_df["category"].astype(str).str.startswith("A")]
                elif alloc_cat_mode == "A و B فقط":
                    cand_df = cand_df[
                        cand_df["category"].astype(str).str.startswith("A")
                        | cand_df["category"].astype(str).str.startswith("B")
                    ]

                cand_df = cand_df.sort_values(
                    by=["vulnerability_score", "days_since_last_aid", "family_size"],
                    ascending=[False, False, False],
                ).head(int(alloc_quota))

                if cand_df.empty:
                    st.warning("⚠️ لا توجد أسر مطابقة لمعايير التوزيع المحددة حالياً.")
                else:
                    m1, m2, m3 = st.columns(3)
                    m1.metric("عدد الأسر المرشحة للصرف", f"{len(cand_df)} أسرة")
                    m2.metric("إجمالي الأفراد المستفيدين", f"{int(cand_df['family_size'].sum())} فرد")
                    m3.metric("متوسط درجة الهشاشة بالكشف", f"{cand_df['vulnerability_score'].mean():.1f} / 100")

                    alloc_cols = [
                        "id_number",
                        "name",
                        "spouse_id_number",
                        "spouse_name",
                        "family_size",
                        "governorate",
                        "area_camp",
                        "standardized_phone",
                        "alt_phone",
                        "shelter_type",
                        "appeal_type",
                        "vulnerability_score",
                        "category",
                    ]
                    alloc_display_df = cand_df[[c for c in alloc_cols if c in cand_df.columns]].copy()
                    alloc_display_df.insert(0, "رقم_التسلسل", range(1, len(alloc_display_df) + 1))
                    alloc_display_df["توقيع_المستلم"] = ""

                    st.dataframe(alloc_display_df, use_container_width=True)

                    st.download_button(
                        label="🖨️ تحميل كشف التوزيع والطباعة (CSV متوافق مع Excel)",
                        data=alloc_display_df.to_csv(index=False).encode("utf-8-sig"),
                        file_name=f"allocation_sheet_{alloc_aid_type}_{date.today().isoformat()}.csv",
                        mime="text/csv",
                        key="download_alloc_sheet_btn",
                    )

                    st.markdown("---")
                    with st.expander("✅ اعتماد وتنفيذ الصرف الجماعي لهذا الكشف في قاعدة البيانات"):
                        st.warning(
                            f"تنبيه: سيقوم هذا الإجراء بتسجيل استلام **{alloc_aid_type}** لعدد **{len(cand_df)}** أسرة دفعة واحدة."
                        )
                        with st.form("approve_batch_alloc_form"):
                            b_col1, b_col2 = st.columns(2)
                            with b_col1:
                                batch_qty = st.number_input("عدد الطرود لكل أسرة", min_value=1, max_value=20, value=1)
                            with b_col2:
                                batch_dt = st.date_input("تاريخ التوزيع الفعلي", value=date.today())
                            batch_note = st.text_input(
                                "ملاحظة الحملة / اسم نقطة التوزيع (تُشفّر في السجل)",
                                placeholder="مثال: حملة إغاثة الشتاء - نقطة توزيع المواصي",
                            )
                            confirm_batch_btn = st.form_submit_button("🚀 تأكيد واعتماد الصرف الجماعي الآن", use_container_width=True)
                            if confirm_batch_btn:
                                ok_b, msg_b = approve_batch_allocation_deliveries(
                                    selected_rows_df=cand_df,
                                    aid_type=alloc_aid_type,
                                    quantity_per_family=int(batch_qty),
                                    delivery_dt=batch_dt,
                                    batch_notes=batch_note,
                                    delivered_by=current_user_tag,
                                )
                                if ok_b:
                                    st.success(msg_b)
                                else:
                                    st.error(msg_b)

    # 1.ج تقارير الحوكمة والمانحين
    if tab_gov is not None:
        with tab_gov:
            st.subheader("📈 تقارير الحوكمة والتحليلات الإحصائية للجهات المانحة")
            st.caption("جميع الإحصائيات والرسوم البيانية أدناه مجهولة الهوية تماماً (Zero-PII) وجاهزة للعرض على الشركاء والمانحين.")

            gov_df = fetch_households_secure(reveal_pii=False, include_quarantined=False)
            gov_aid_df = fetch_aid_deliveries_secure(reveal_pii=False)

            if gov_df.empty:
                st.info("لا توجد بيانات كافية لتوليد التقارير الإحصائية بعد.")
            else:
                total_f = len(gov_df)
                total_ind = int(gov_df["family_size"].sum())
                vul_bw_cnt = int(gov_df["vulnerable_breadwinner"].sum())
                health_cnt = int(gov_df["critical_health_cases"].sum())

                g1, g2, g3 = st.columns(3)
                g1.metric("الأسر المسجلة المعتمدة", f"{total_f:,}")
                g2.metric("إجمالي المستفيدين (أفراد)", f"{total_ind:,}")
                g3.metric("أسر ذات معيل هش / حالات مرضية", f"{vul_bw_cnt} / {health_cnt}")

                st.markdown("---")
                ch1, ch2 = st.columns(2)
                with ch1:
                    st.markdown("#### 🗺️ التوزيع الجغرافي للأسر والأفراد حسب المحافظة")
                    gov_summary = (
                        gov_df.groupby("governorate", as_index=False)
                        .agg(عدد_الأسر=("id_hash", "count"), إجمالي_الأفراد=("family_size", "sum"))
                        .sort_values(by="عدد_الأسر", ascending=False)
                    )
                    st.bar_chart(gov_summary.set_index("governorate")[["عدد_الأسر", "إجمالي_الأفراد"]])
                    st.dataframe(gov_summary, use_container_width=True, hide_index=True)

                with ch2:
                    st.markdown("#### 🚨 توزيع الأسر حسب فئات الهشاشة (A - D)")
                    cat_summary = (
                        gov_df.groupby("category", as_index=False)
                        .agg(عدد_الأسر=("id_hash", "count"), إجمالي_الأفراد=("family_size", "sum"))
                        .sort_values(by="category")
                    )
                    st.bar_chart(cat_summary.set_index("category")["عدد_الأسر"])
                    st.dataframe(cat_summary, use_container_width=True, hide_index=True)

                st.markdown("---")
                ch3, ch4 = st.columns(2)
                with ch3:
                    st.markdown("#### 📣 توزيع الاحتياجات حسب نوع المناشدة")
                    appeal_counts = []
                    for opt in APPEAL_TYPES_OPTIONS:
                        cnt = int(gov_df["appeal_type"].astype(str).str.contains(re.escape(opt), na=False).sum())
                        if cnt > 0:
                            appeal_counts.append({"نوع_المناشدة": opt, "عدد_الأسر": cnt})
                    no_appeal_cnt = int(gov_df["appeal_type"].astype(str).isin(["", "—"]).sum())
                    if no_appeal_cnt > 0:
                        appeal_counts.append({"نوع_المناشدة": "بدون مناشدة محددة", "عدد_الأسر": no_appeal_cnt})

                    if appeal_counts:
                        appeal_summary = pd.DataFrame(appeal_counts).sort_values(by="عدد_الأسر", ascending=False)
                        st.bar_chart(appeal_summary.set_index("نوع_المناشدة")["عدد_الأسر"])
                        st.dataframe(appeal_summary, use_container_width=True, hide_index=True)

                with ch4:
                    st.markdown("#### 📦 إحصائيات المساعدات المنفذة حسب النوع")
                    if gov_aid_df.empty:
                        st.info("لم يتم تسجيل عمليات تسليم مساعدات بعد.")
                    else:
                        aid_type_summary = (
                            gov_aid_df.groupby("aid_type", as_index=False)
                            .agg(عدد_العمليات=("delivery_id", "count"), إجمالي_الطرود=("quantity", "sum"))
                            .sort_values(by="إجمالي_الطرود", ascending=False)
                        )
                        st.dataframe(aid_type_summary, use_container_width=True, hide_index=True)

                st.download_button(
                    label="📊 تصدير ملخص التقرير الإحصائي للجهات المانحة (CSV)",
                    data=gov_summary.to_csv(index=False).encode("utf-8-sig"),
                    file_name=f"donor_governance_report_{date.today().isoformat()}.csv",
                    mime="text/csv",
                    key="export_donor_report_btn",
                )

    # 2. بوابة الرفع الجماعية (Bulk + Smart Column Mapper)
    with tab2:
        st.subheader("📥 رفع وتحليل الكشوفات الجماعية (مع مطابقة الأعمدة الذكية)")
        if is_researcher:
            st.caption("ملاحظة: بصفتك باحثاً ميدانياً، سيتم تشفير وحفظ الأسر الجديدة فقط واستبعاد أي هوية مسجلة مسبقاً.")

        sample_df = pd.DataFrame(
            [
                {
                    "id_number": "400000001",
                    "name": "أحمد محمد علي محمود",
                    "birth_date": "1988-05-14",
                    "gender": "ذكر",
                    "marital_status": "متزوج",
                    "spouse_id": "400000019",
                    "spouse_name": "فاطمة خالد سعيد حسن",
                    "family_size": 5,
                    "governorate": "محافظة خانيونس",
                    "area_camp": "المواصي - مخيم الأمل",
                    "phone": "0599123456",
                    "alt_phone": "0569123456",
                    "shelter_type": "خيمة",
                    "appeal_type": "خيمة، مساعدات نقدية",
                    "vulnerable_breadwinner": True,
                    "critical_health_cases": False,
                    "has_elderly": True,
                    "has_pregnant_nursing": False,
                    "has_infants_under_2": True,
                }
            ]
        )
        st.download_button(
            label="📄 تحميل نموذج ملف CSV قياسي للتعبئة",
            data=sample_df.to_csv(index=False).encode("utf-8-sig"),
            file_name="households_template.csv",
            mime="text/csv",
        )

        uploaded_file = st.file_uploader(
            "قم برفع أي ملف Excel أو CSV (بأسماء أعمدة عربية أو إنجليزية)",
            type=["csv", "xlsx"],
            key="bulk_uploader",
        )

        if uploaded_file is not None:
            try:
                if uploaded_file.name.lower().endswith(".csv"):
                    raw_df = pd.read_csv(uploaded_file, dtype=str)
                else:
                    raw_df = pd.read_excel(uploaded_file, dtype=str)

                st.write(f"تمت قراءة **{len(raw_df)}** سجل. معاينة الأسطر الأولى:")
                st.dataframe(raw_df.head(4), use_container_width=True)

                file_cols = list(raw_df.columns)
                none_opt = "— غير متوفر بالملف —"
                cols_with_none = [none_opt] + file_cols

                def guess_col(candidates: list[str], allow_none: bool = True) -> int:
                    for idx, c in enumerate(file_cols):
                        c_norm = str(c).strip().lower()
                        for cand in candidates:
                            if cand in c_norm:
                                return (idx + 1) if allow_none else idx
                    return 0

                with st.expander("🔗 مطابقة أعمدة الملف المرفوع مع حقول النظام (Smart Column Mapper)", expanded=True):
                    mc1, mc2, mc3 = st.columns(3)
                    with mc1:
                        map_id = st.selectbox(
                            "عمود رقم الهوية * (إلزامي)",
                            file_cols,
                            index=guess_col(["id_number", "هوية", "الهوية", "رقم الهوية", "id"], allow_none=False),
                            key="map_id_col",
                        )
                        map_name = st.selectbox(
                            "عمود اسم رب الأسرة * (إلزامي)",
                            file_cols,
                            index=guess_col(["name", "اسم", "الاسم", "رب الأسرة"], allow_none=False),
                            key="map_name_col",
                        )
                        map_birth = st.selectbox(
                            "عمود تاريخ الميلاد",
                            cols_with_none,
                            index=guess_col(["birth", "ميلاد", "تاريخ الميلاد"]),
                            key="map_birth_col",
                        )
                        map_gender = st.selectbox(
                            "عمود الجنس",
                            cols_with_none,
                            index=guess_col(["gender", "جنس", "الجنس", "النوع"]),
                            key="map_gender_col",
                        )
                        map_marital = st.selectbox(
                            "عمود الحالة الاجتماعية",
                            cols_with_none,
                            index=guess_col(["marital", "اجتماعية", "الحالة الاجتماعية"]),
                            key="map_marital_col",
                        )
                        map_spouse = st.selectbox(
                            "عمود هوية الزوج/الزوجة",
                            cols_with_none,
                            index=guess_col(["spouse_id", "هوية الزوج", "هوية الزوجة"]),
                            key="map_spouse_col",
                        )
                    with mc2:
                        map_spouse_name = st.selectbox(
                            "عمود اسم الزوجة الرباعي",
                            cols_with_none,
                            index=guess_col(["spouse_name", "اسم الزوجة", "الزوجة"]),
                            key="map_spouse_name_col",
                        )
                        map_fam = st.selectbox(
                            "عمود عدد أفراد الأسرة",
                            cols_with_none,
                            index=guess_col(["family_size", "أفراد", "الافراد", "نفرات", "عدد"]),
                            key="map_fam_col",
                        )
                        map_gov = st.selectbox(
                            "عمود المحافظة",
                            cols_with_none,
                            index=guess_col(["governorate", "محافظة", "المحافظة"]),
                            key="map_gov_col",
                        )
                        map_area = st.selectbox(
                            "عمود المنطقة / المخيم",
                            cols_with_none,
                            index=guess_col(["area", "camp", "منطقة", "مخيم", "حي", "عنوان"]),
                            key="map_area_col",
                        )
                        map_phone = st.selectbox(
                            "عمود رقم الجوال الأساسي",
                            cols_with_none,
                            index=guess_col(["phone", "جوال", "هاتف", "موبايل"]),
                            key="map_phone_col",
                        )
                        map_alt_phone = st.selectbox(
                            "عمود رقم الجوال البديل",
                            cols_with_none,
                            index=guess_col(["alt_phone", "بديل", "واتساب"]),
                            key="map_alt_phone_col",
                        )
                    with mc3:
                        map_shelter = st.selectbox(
                            "عمود نوع المأوى",
                            cols_with_none,
                            index=guess_col(["shelter", "مأوى", "سكن", "خيمة"]),
                            key="map_shelter_col",
                        )
                        map_appeal = st.selectbox(
                            "عمود نوع المناشدة (اختياري)",
                            cols_with_none,
                            index=guess_col(["appeal", "مناشدة", "نوع المناشدة", "احتياج"]),
                            key="map_appeal_col",
                        )
                        map_vbw = st.selectbox(
                            "عمود المعيل الهش",
                            cols_with_none,
                            index=guess_col(["vulnerable_breadwinner", "معيل", "أرملة", "مطلقة"]),
                            key="map_vbw_col",
                        )
                        map_health = st.selectbox(
                            "عمود الحالات الصحية/الإعاقة",
                            cols_with_none,
                            index=guess_col(["critical_health", "صحية", "مرض", "إعاقة"]),
                            key="map_health_col",
                        )
                        map_elderly = st.selectbox(
                            "عمود كبار السن",
                            cols_with_none,
                            index=guess_col(["elderly", "كبار", "مسنين", "مسن"]),
                            key="map_elderly_col",
                        )
                        map_preg = st.selectbox(
                            "عمود حامل أو مرضع",
                            cols_with_none,
                            index=guess_col(["pregnant", "nursing", "حامل", "مرضع"]),
                            key="map_preg_col",
                        )
                        map_infants = st.selectbox(
                            "عمود أطفال أقل من سنتين",
                            cols_with_none,
                            index=guess_col(["infant", "under_2", "رضع", "سنتين", "أطفال"]),
                            key="map_infants_col",
                        )

                if st.button("🚀 تشغيل محرك الفحص والتشفير والحفظ", key="run_bulk_btn", use_container_width=True):
                    accepted = []
                    rejected = []

                    def extract_mapped(row_dict: dict, col_choice: str, default_val=""):
                        if col_choice == none_opt or col_choice not in row_dict:
                            return default_val
                        return row_dict.get(col_choice, default_val)

                    for _, row in raw_df.iterrows():
                        r_dict = row.to_dict()
                        raw_id = clean_numeric_string(extract_mapped(r_dict, map_id))
                        raw_spouse = clean_numeric_string(extract_mapped(r_dict, map_spouse))
                        raw_name = clean_numeric_string(extract_mapped(r_dict, map_name))

                        if not validate_palestinian_id(raw_id):
                            rejected.append(
                                {
                                    "id_number": raw_id,
                                    "name": raw_name,
                                    "rejection_reason": "فشل التحقق الرياضي من الهوية (Luhn Algorithm)",
                                }
                            )
                            continue

                        if raw_spouse and not validate_palestinian_id(raw_spouse):
                            rejected.append(
                                {
                                    "id_number": raw_id,
                                    "name": raw_name,
                                    "rejection_reason": f"رقم هوية الزوج/الزوجة ({raw_spouse}) غير صالح رياضياً",
                                }
                            )
                            continue

                        if not raw_name:
                            rejected.append(
                                {
                                    "id_number": raw_id,
                                    "name": raw_name,
                                    "rejection_reason": "اسم رب الأسرة مفقود",
                                }
                            )
                            continue

                        mapped_payload = {
                            "id_number": raw_id,
                            "name": raw_name,
                            "birth_date": extract_mapped(r_dict, map_birth, None),
                            "gender": extract_mapped(r_dict, map_gender, "غير محدد"),
                            "marital_status": extract_mapped(r_dict, map_marital, "متزوج"),
                            "spouse_id": raw_spouse,
                            "spouse_name": extract_mapped(r_dict, map_spouse_name, ""),
                            "family_size": extract_mapped(r_dict, map_fam, 1),
                            "governorate": extract_mapped(r_dict, map_gov, "غير محدد"),
                            "area_camp": extract_mapped(r_dict, map_area, ""),
                            "phone": extract_mapped(r_dict, map_phone, ""),
                            "alt_phone": extract_mapped(r_dict, map_alt_phone, ""),
                            "shelter_type": extract_mapped(r_dict, map_shelter, "غير محدد"),
                            "appeal_type": extract_mapped(r_dict, map_appeal, ""),
                            "vulnerable_breadwinner": extract_mapped(r_dict, map_vbw, False),
                            "critical_health_cases": extract_mapped(r_dict, map_health, False),
                            "has_elderly": extract_mapped(r_dict, map_elderly, False),
                            "has_pregnant_nursing": extract_mapped(r_dict, map_preg, False),
                            "has_infants_under_2": extract_mapped(r_dict, map_infants, False),
                        }

                        enc_rec = build_encrypted_household_record(mapped_payload, entered_by=current_user_tag)
                        enc_rec["_plain_id"] = raw_id
                        enc_rec["_plain_name"] = raw_name
                        accepted.append(enc_rec)

                    if accepted:
                        dedup_df = pd.DataFrame(accepted).drop_duplicates(subset=["id_hash"], keep="last")
                        dedup_records = dedup_df.to_dict(orient="records")

                        if is_researcher:
                            check_hashes = []
                            for r in dedup_records:
                                check_hashes.append(r["id_hash"])
                                if r.get("spouse_id_hash"):
                                    check_hashes.append(r["spouse_id_hash"])
                            existing_hashes = get_existing_id_hashes(check_hashes)

                            new_only = []
                            for r in dedup_records:
                                if r["id_hash"] in existing_hashes or (
                                    r.get("spouse_id_hash") and r["spouse_id_hash"] in existing_hashes
                                ):
                                    rejected.append(
                                        {
                                            "id_number": r["_plain_id"],
                                            "name": r["_plain_name"],
                                            "rejection_reason": "الهوية أو هوية الزوج/الزوجة مسجلة مسبقاً بالنظام",
                                        }
                                    )
                                else:
                                    new_only.append(r)
                            dedup_records = new_only

                        for r in dedup_records:
                            r.pop("_plain_id", None)
                            r.pop("_plain_name", None)

                        if dedup_records:
                            ok, msg = save_households_records_strict(dedup_records, allow_update=not is_researcher)
                            if ok:
                                st.success(msg)
                            else:
                                st.error(msg)

                    if rejected:
                        st.warning(f"⚠️ تم استبعاد {len(rejected)} سجل.")
                        rejected_df = pd.DataFrame(rejected)
                        st.dataframe(rejected_df, use_container_width=True)
                        st.download_button(
                            label="⬇️ تحميل كشف السجلات المستبعدة",
                            data=rejected_df.to_csv(index=False).encode("utf-8-sig"),
                            file_name="rejected_records.csv",
                            mime="text/csv",
                            key="download_rejected_btn",
                        )
            except Exception as e:
                st.error(f"❌ مشكلة في معالجة الملف: {e}")

    # 3. إدخال حالة فردية سريعة + الاستكمال الذكي للبيانات الناقصة
    with tab3:
        if is_researcher:
            st.subheader("✍️ تسجيل حالة جديدة أو استكمال نواقص سجل قديم")
        else:
            st.subheader("✍️ إدخال أو تحديث بيانات مستفيد فردي")

        if st.session_state.get("hh_form_feedback"):
            fb = st.session_state["hh_form_feedback"]
            if fb.get("info"):
                st.info(fb["info"])
            if fb.get("success"):
                st.success(fb["success"])
            if fb.get("caption"):
                st.caption(fb["caption"])
            st.session_state["hh_form_feedback"] = None

        with st.container(border=True):
            st.markdown("**🔍 فحص سريع للهوية (للتحقق من وجودها أو جلبها لاستكمال النواقص):**")
            chk_col1, chk_col2 = st.columns([3, 1])
            with chk_col1:
                quick_id = st.text_input(
                    "أدخل رقم الهوية (9 خانات)",
                    max_chars=9,
                    key="quick_id_verify_input",
                    label_visibility="collapsed",
                    placeholder="أدخل 9 أرقام للفحص السريع...",
                )
            with chk_col2:
                quick_check_btn = st.button("فحص فوري 🔎", key="quick_id_verify_btn", use_container_width=True)

            cleaned_quick = re.sub(r"\D", "", quick_id.strip())
            if cleaned_quick and (len(cleaned_quick) == 9 or quick_check_btn):
                if not validate_palestinian_id(cleaned_quick):
                    st.error("❌ رقم الهوية غير صالح رياضياً (يرجى مراجعة الأرقام المدخلة).")
                else:
                    if is_researcher:
                        info_res = inspect_missing_fields_for_researcher(cleaned_quick)
                        if info_res.get("exists"):
                            rec_data = info_res.get("record") or {}
                            missing_list = info_res.get("missing_fields") or []

                            if rec_data.get("is_quarantined"):
                                st.error("🧊 هذا السجل محجور إدارياً ولا يمكن تعديله أو إضافة بيانات عليه.")
                            else:
                                st.info(
                                    f"""**📋 بيانات السجل المسجل مسبقاً (للعرض فقط — مقفلة ضد التعديل):**
- **رقم الهوية:** `*****{rec_data.get('id_last4', '')}` | **الاسم:** {rec_data.get('masked_name', '—')} | **الجنس:** {rec_data.get('gender', '—')} | **الحالة الاجتماعية:** {rec_data.get('marital_status', '—')}
- **تاريخ الميلاد:** `{rec_data.get('birth_date') or 'غير مسجل ⚠️'}` | **اسم الزوجة:** {rec_data.get('masked_spouse_name', '—')}
- **عدد الأفراد:** `{rec_data.get('family_size', 1)}` | **المحافظة:** {rec_data.get('governorate', '—')} | **المنطقة/المخيم:** {rec_data.get('area_camp') or 'غير مسجل ⚠️'}
- **الجوال الأساسي:** `{rec_data.get('masked_phone', '—')}` | **الجوال البديل:** `{rec_data.get('masked_alt_phone', '—')}`
- **المأوى:** {rec_data.get('shelter_type', '—')} | **نوع المناشدة:** {rec_data.get('appeal_type') or 'غير محدد'} | **التصنيف:** {rec_data.get('category', '—')}
                                    """
                                )

                                if missing_list:
                                    st.warning(
                                        f"⚠️ الحقول الناقصة القابلة للإضافة فقط: **{('، '.join(missing_list))}**.\n\n"
                                        "اضغط الزر أدناه لتحميل السجل إلى النموذج؛ ستكون جميع الحقول القديمة مقفلة للحماية والحقول الناقصة فقط متاحة للإدخال."
                                    )
                                    if st.button("📥 جلب السجل لاستكمال النواقص فقط (مع قفل البيانات القديمة)", key="load_researcher_enrich_btn"):
                                        st.session_state["hh_form_id"] = cleaned_quick
                                        st.session_state["hh_form_name"] = rec_data.get("masked_name") or "مسجل مسبقاً 🔒"
                                        bd_str = rec_data.get("birth_date")
                                        if bd_str:
                                            try:
                                                st.session_state["hh_form_birth_date"] = date.fromisoformat(bd_str)
                                            except Exception:
                                                st.session_state["hh_form_birth_date"] = date(1990, 1, 1)
                                        else:
                                            st.session_state["hh_form_birth_date"] = date(1990, 1, 1)

                                        gen_v = rec_data.get("gender")
                                        st.session_state["hh_form_gender"] = gen_v if gen_v in GENDER_OPTIONS else GENDER_OPTIONS[0]

                                        ms_v = rec_data.get("marital_status")
                                        st.session_state["hh_form_marital_status"] = (
                                            ms_v if ms_v in MARITAL_STATUS_OPTIONS else MARITAL_STATUS_OPTIONS[0]
                                        )

                                        st.session_state["hh_form_spouse_id"] = (
                                            f"*****{rec_data.get('spouse_id_last4')}" if rec_data.get("has_spouse") else ""
                                        )
                                        st.session_state["hh_form_spouse_name"] = (
                                            rec_data.get("masked_spouse_name") if rec_data.get("has_spouse_name") else ""
                                        )
                                        st.session_state["hh_form_family_size"] = int(rec_data.get("family_size") or 1)
                                        gov_v = rec_data.get("governorate")
                                        st.session_state["hh_form_gov"] = gov_v if gov_v in GOVERNORATES_LIST else GOVERNORATES_LIST[0]
                                        st.session_state["hh_form_area"] = rec_data.get("area_camp") or ""
                                        st.session_state["hh_form_phone"] = rec_data.get("masked_phone") if rec_data.get("has_phone") else ""
                                        st.session_state["hh_form_alt_phone"] = rec_data.get("masked_alt_phone") if rec_data.get("has_alt_phone") else ""
                                        sh_v = rec_data.get("shelter_type")
                                        st.session_state["hh_form_shelter"] = sh_v if sh_v in SHELTERS_OPTIONS else SHELTERS_OPTIONS[0]
                                        st.session_state["hh_form_appeal_type"] = parse_appeal_types_list(rec_data.get("appeal_type"))

                                        st.session_state["hh_form_v_bw"] = parse_bool(rec_data.get("vulnerable_breadwinner", False))
                                        st.session_state["hh_form_c_health"] = parse_bool(rec_data.get("critical_health_cases", False))
                                        st.session_state["hh_form_elderly"] = parse_bool(rec_data.get("has_elderly", False))
                                        st.session_state["hh_form_pregnant_nursing"] = parse_bool(rec_data.get("has_pregnant_nursing", False))
                                        st.session_state["hh_form_infants_under_2"] = parse_bool(rec_data.get("has_infants_under_2", False))

                                        st.session_state["researcher_locked_fields"] = {
                                            "active": True,
                                            "id": True,
                                            "name": True,
                                            "birth_date": bool(rec_data.get("has_birth_date")),
                                            "gender": bool(rec_data.get("has_gender")),
                                            "marital_status": bool(rec_data.get("has_marital_status")),
                                            "spouse_id": bool(rec_data.get("has_spouse")),
                                            "spouse_name": bool(rec_data.get("has_spouse_name")),
                                            "family_size": True,
                                            "gov": bool(rec_data.get("has_governorate")),
                                            "area": bool(rec_data.get("has_area_camp")),
                                            "phone": bool(rec_data.get("has_phone")),
                                            "alt_phone": bool(rec_data.get("has_alt_phone")),
                                            "shelter": bool(rec_data.get("has_shelter")),
                                            "appeal_type": bool(rec_data.get("has_appeal_type")),
                                            "v_bw": True,
                                            "c_health": True,
                                            "elderly": True,
                                            "pregnant_nursing": True,
                                            "infants_under_2": True,
                                        }
                                        st.rerun()
                                else:
                                    st.success("✅ هذه الهوية مسجلة مسبقاً وجميع بياناتها مكتملة بالكامل.")
                        else:
                            st.success("✅ رقم الهوية سليم وجديد تماماً — يمكنك متابعة التعبئة.")
                    else:
                        existing_hh = find_household_by_id_secure(cleaned_quick, reveal_pii=is_manager)
                        if existing_hh is not None:
                            if existing_hh.get("is_quarantined"):
                                st.error(
                                    f"🧊 هذه الهوية موجودة في سجل الحجر/الأرشيف! السبب: {existing_hh.get('quarantine_reason', 'غير محدد')}"
                                )
                            else:
                                st.warning(
                                    f"⚠️ هذه الهوية مسجلة مسبقاً باسم: **{existing_hh.get('display_name', '—')}** | "
                                    f"التصنيف: **{existing_hh.get('category', '—')}**."
                                )
                            if st.button("📥 تحميل البيانات المسجلة للتعديل واستكمال النواقص", key="load_existing_hh_btn"):
                                st.session_state["researcher_locked_fields"] = {}
                                st.session_state["hh_form_id"] = cleaned_quick
                                disp_nm = existing_hh.get("display_name", "")
                                st.session_state["hh_form_name"] = disp_nm if (disp_nm and "*" not in disp_nm) else ""

                                bd_val = existing_hh.get("birth_date")
                                if bd_val:
                                    try:
                                        st.session_state["hh_form_birth_date"] = date.fromisoformat(str(bd_val)[:10])
                                    except Exception:
                                        st.session_state["hh_form_birth_date"] = date(1990, 1, 1)

                                g_val = existing_hh.get("gender")
                                st.session_state["hh_form_gender"] = g_val if g_val in GENDER_OPTIONS else GENDER_OPTIONS[0]

                                m_val = existing_hh.get("marital_status")
                                st.session_state["hh_form_marital_status"] = (
                                    m_val if m_val in MARITAL_STATUS_OPTIONS else MARITAL_STATUS_OPTIONS[0]
                                )

                                sp_id = existing_hh.get("display_spouse_id", "")
                                st.session_state["hh_form_spouse_id"] = sp_id if (sp_id and not sp_id.startswith("*")) else ""
                                sp_nm = existing_hh.get("display_spouse_name", "")
                                st.session_state["hh_form_spouse_name"] = sp_nm if (sp_nm and "*" not in sp_nm and sp_nm != "—") else ""

                                st.session_state["hh_form_family_size"] = int(existing_hh.get("family_size") or 1)
                                gov_val = existing_hh.get("governorate")
                                st.session_state["hh_form_gov"] = gov_val if gov_val in GOVERNORATES_LIST else GOVERNORATES_LIST[0]
                                st.session_state["hh_form_area"] = existing_hh.get("area_camp") or ""
                                ph_val = existing_hh.get("display_phone", "")
                                st.session_state["hh_form_phone"] = ph_val if (ph_val and "*" not in ph_val and "🔒" not in ph_val) else ""
                                alt_ph_val = existing_hh.get("display_alt_phone", "")
                                st.session_state["hh_form_alt_phone"] = alt_ph_val if (alt_ph_val and "*" not in alt_ph_val and "—" not in alt_ph_val) else ""
                                sh_val = existing_hh.get("shelter_type")
                                st.session_state["hh_form_shelter"] = sh_val if sh_val in SHELTERS_OPTIONS else SHELTERS_OPTIONS[0]
                                st.session_state["hh_form_appeal_type"] = parse_appeal_types_list(existing_hh.get("appeal_type"))

                                st.session_state["hh_form_v_bw"] = parse_bool(existing_hh.get("vulnerable_breadwinner", False))
                                st.session_state["hh_form_c_health"] = parse_bool(existing_hh.get("critical_health_cases", False))
                                st.session_state["hh_form_elderly"] = parse_bool(existing_hh.get("has_elderly", False))
                                st.session_state["hh_form_pregnant_nursing"] = parse_bool(existing_hh.get("has_pregnant_nursing", False))
                                st.session_state["hh_form_infants_under_2"] = parse_bool(existing_hh.get("has_infants_under_2", False))
                                st.rerun()
                        else:
                            st.success("✅ رقم الهوية سليم وجديد تماماً — يمكنك متابعة التعبئة.")

        locks = st.session_state.get("researcher_locked_fields", {}) if is_researcher else {}
        is_enrich_mode = bool(locks.get("active", False))

        if is_enrich_mode:
            st.info("🔒 وضع استكمال البيانات الناقصة: الحقول الممتلئة مقفلة للحماية ولا يمكن تعديلها، يمكنك فقط تعبئة الحقول الفارغة المفتوحة.")

        with st.form("household_form"):
            col_a, col_b = st.columns(2)
            with col_a:
                id_num = st.text_input(
                    "رقم الهوية الفلسطينية لرب الأسرة (9 خانات) *",
                    max_chars=9,
                    key="hh_form_id",
                    disabled=bool(locks.get("id", False)),
                )
                name = st.text_input(
                    "اسم رب الأسرة الرباعي *",
                    key="hh_form_name",
                    disabled=bool(locks.get("name", False)),
                )
                birth_date_val = st.date_input(
                    "تاريخ الميلاد *",
                    min_value=date(1920, 1, 1),
                    max_value=date.today(),
                    key="hh_form_birth_date",
                    disabled=bool(locks.get("birth_date", False)),
                )
                gender_val = st.selectbox(
                    "الجنس *",
                    GENDER_OPTIONS,
                    key="hh_form_gender",
                    disabled=bool(locks.get("gender", False)),
                )
                marital_status_val = st.selectbox(
                    "الحالة الاجتماعية *",
                    MARITAL_STATUS_OPTIONS,
                    key="hh_form_marital_status",
                    disabled=bool(locks.get("marital_status", False)),
                )
                spouse_id_num = st.text_input(
                    "رقم هوية الزوج / الزوجة (اختياري - لمنع الازدواجية)",
                    max_chars=9,
                    placeholder="9 خانات إن وُجد",
                    key="hh_form_spouse_id",
                    disabled=bool(locks.get("spouse_id", False)),
                )
                spouse_name_val = st.text_input(
                    "اسم الزوجة الرباعي",
                    placeholder="الاسم الرباعي للزوجة إن وُجد",
                    key="hh_form_spouse_name",
                    disabled=bool(locks.get("spouse_name", False)),
                )
                family_size = st.number_input(
                    "عدد أفراد الأسرة الفعلي *",
                    min_value=1,
                    max_value=30,
                    key="hh_form_family_size",
                    disabled=bool(locks.get("family_size", False)),
                )

            with col_b:
                governorate = st.selectbox(
                    "المحافظة *",
                    GOVERNORATES_LIST,
                    key="hh_form_gov",
                    disabled=bool(locks.get("gov", False)),
                )
                area_camp = st.text_input(
                    "المنطقة / الحي / اسم المخيم",
                    placeholder="مثال: المواصي - مخيم النور",
                    key="hh_form_area",
                    disabled=bool(locks.get("area", False)),
                )
                phone = st.text_input(
                    "رقم الجوال الأساسي للتواصل (مثال: 0599123456)",
                    key="hh_form_phone",
                    disabled=bool(locks.get("phone", False)),
                )
                alt_phone = st.text_input(
                    "رقم جوال بديل / واتساب (اختياري)",
                    placeholder="0569123456",
                    key="hh_form_alt_phone",
                    disabled=bool(locks.get("alt_phone", False)),
                )
                shelter = st.selectbox(
                    "تصنيف المأوى",
                    SHELTERS_OPTIONS,
                    key="hh_form_shelter",
                    disabled=bool(locks.get("shelter", False)),
                )
                appeal_type_selected = st.multiselect(
                    "نوع المناشدة (يمكن اختيار أكثر من خيار أو تركه فارغاً)",
                    APPEAL_TYPES_OPTIONS,
                    placeholder="اختر نوع المناشدة أو اتركه فارغاً...",
                    key="hh_form_appeal_type",
                    disabled=bool(locks.get("appeal_type", False)),
                )
                v_bw = st.checkbox(
                    "هل المعيل هش؟ (أرملة / مطلقة / مسن / مصاب)",
                    key="hh_form_v_bw",
                    disabled=bool(locks.get("v_bw", False)),
                )
                c_health = st.checkbox(
                    "هل توجد حالات صحية حرجة أو إعاقات بالأسرة؟",
                    key="hh_form_c_health",
                    disabled=bool(locks.get("c_health", False)),
                )
                h_elderly = st.checkbox(
                    "وجود كبار سن في الأسرة",
                    key="hh_form_elderly",
                    disabled=bool(locks.get("elderly", False)),
                )
                h_preg = st.checkbox(
                    "وجود حامل أو مرضع في الأسرة",
                    key="hh_form_pregnant_nursing",
                    disabled=bool(locks.get("pregnant_nursing", False)),
                )
                h_infants = st.checkbox(
                    "وجود أطفال أقل من سنتين في الأسرة",
                    key="hh_form_infants_under_2",
                    disabled=bool(locks.get("infants_under_2", False)),
                )

            col_sub, col_clr = st.columns([4, 1])
            with col_sub:
                btn_label = "🔐 حفظ واستكمال البيانات الناقصة فقط" if is_enrich_mode else "🔐 تشفير وحفظ السجل وتصنيف الهشاشة"
                submit = st.form_submit_button(btn_label, use_container_width=True)
            with col_clr:
                clear_btn = st.form_submit_button("تفريغ الحقول 🧹", use_container_width=True)

            if clear_btn:
                st.session_state["hh_form_reset_pending"] = True
                st.rerun()

            if submit:
                cleaned_id = re.sub(r"\D", "", clean_numeric_string(id_num))
                cleaned_spouse = "" if locks.get("spouse_id") else re.sub(r"\D", "", clean_numeric_string(spouse_id_num))
                safe_spouse_name = "" if locks.get("spouse_name") else spouse_name_val.strip()
                safe_phone_val = "" if locks.get("phone") else phone.strip()
                safe_alt_phone_val = "" if locks.get("alt_phone") else alt_phone.strip()
                safe_appeal_val = [] if locks.get("appeal_type") else appeal_type_selected

                if not validate_palestinian_id(cleaned_id):
                    st.error("❌ رقم هوية رب الأسرة غير صالح! يجب إدخال 9 خانات دقيقة ومطابقة لخوارزمية Luhn.")
                elif cleaned_spouse and not validate_palestinian_id(cleaned_spouse):
                    st.error("❌ رقم هوية الزوج/الزوجة المدخل غير صالح! اتركه فارغاً إذا لم يتوفر، أو أدخل 9 خانات صحيحة.")
                elif cleaned_spouse and cleaned_spouse == cleaned_id:
                    st.error("❌ لا يمكن أن يكون رقم هوية الزوج/الزوجة مطابقاً لرقم هوية رب الأسرة.")
                elif not name.strip():
                    st.error("❌ يرجى كتابة الاسم الرباعي للمستفيد لحفظ السجل.")
                else:
                    hashes_to_check = [hash_id_for_lookup(cleaned_id)]
                    if cleaned_spouse:
                        hashes_to_check.append(hash_id_for_lookup(cleaned_spouse))

                    already_exists = bool(get_existing_id_hashes(hashes_to_check))

                    record = build_encrypted_household_record(
                        {
                            "id_number": cleaned_id,
                            "name": name.strip(),
                            "birth_date": birth_date_val,
                            "gender": gender_val,
                            "marital_status": marital_status_val,
                            "spouse_id": cleaned_spouse,
                            "spouse_name": safe_spouse_name,
                            "family_size": int(family_size),
                            "governorate": governorate,
                            "area_camp": area_camp.strip(),
                            "phone": safe_phone_val,
                            "alt_phone": safe_alt_phone_val,
                            "shelter_type": shelter,
                            "appeal_type": safe_appeal_val,
                            "vulnerable_breadwinner": v_bw,
                            "critical_health_cases": c_health,
                            "has_elderly": h_elderly,
                            "has_pregnant_nursing": h_preg,
                            "has_infants_under_2": h_infants,
                        },
                        entered_by=current_user_tag,
                    )

                    if is_researcher and already_exists:
                        ok, msg = enrich_existing_household_for_researcher(record)
                        if ok:
                            st.session_state["hh_form_feedback"] = {"success": msg}
                            st.session_state["hh_form_reset_pending"] = True
                            st.rerun()
                        else:
                            st.error(msg)
                    else:
                        ok, msg = save_households_records_strict([record], allow_update=not is_researcher)
                        if ok:
                            info_txt = (
                                f"🔄 تم تحديث السجل السابق للهوية المنتهية بـ `{record['id_last4']}` لمنع التكرار."
                                if (already_exists and not is_researcher)
                                else None
                            )
                            st.session_state["hh_form_feedback"] = {
                                "info": info_txt,
                                "success": f"{msg} | التصنيف التلقائي: **{record['category']}** (الدرجة: {record['vulnerability_score']})",
                                "caption": f"مبررات التصنيف: {record['triggers']}" if record["triggers"] else None,
                            }
                            st.session_state["hh_form_reset_pending"] = True
                            st.rerun()
                        else:
                            st.error(msg)

    # 4. تتبع تسليم المساعدات ومكافحة التكرار (للمدير العام والمشرف العام فقط)
    if tab4 is not None:
        with tab4:
            st.subheader("📦 تتبع تسليم المساعدات والتحقق من الاستحقاق")
            st.markdown("أدخل رقم الهوية الكامل (9 خانات لرب الأسرة أو الزوج/الزوجة) للتحقق من الاستحقاق ومنع الازدواجية قبل الصرف.")

            col_search, col_btn = st.columns([3, 1])
            with col_search:
                lookup_id = st.text_input("رقم الهوية (9 خانات كاملة)", max_chars=9, key="aid_lookup_id")
            with col_btn:
                st.write("")
                st.write("")
                search_pressed = st.button("🔎 فحص الأهلية", key="aid_lookup_btn")

            cleaned_lookup = re.sub(r"\D", "", lookup_id.strip())
            if search_pressed or cleaned_lookup:
                if cleaned_lookup and len(cleaned_lookup) != 9:
                    st.info("يرجى إدخال رقم الهوية كاملاً (9 خانات) للتحقق.")
                elif cleaned_lookup and not validate_palestinian_id(cleaned_lookup):
                    st.error("❌ رقم الهوية المدخل غير صالح وفق خوارزمية Luhn.")
                elif cleaned_lookup:
                    found_hh = find_household_by_id_secure(cleaned_lookup, reveal_pii=is_manager)
                    if found_hh is None:
                        st.warning("⚠️ هذا المستفيد غير مسجل في قاعدة البيانات بعد.")
                    elif found_hh.get("is_quarantined"):
                        st.error(
                            f"🧊 هذا السجل منقول إلى سجل الحجر/الأرشيف! السبب: **{found_hh.get('quarantine_reason', 'غير محدد')}**. لا يمكن صرف مساعدات له."
                        )
                    else:
                        days_last = found_hh.get("days_since_last_aid", 0)
                        appeal_disp = format_appeal_types_str(found_hh.get("appeal_type")) or "—"
                        st.markdown(
                            f"""
- **المستفيد:** {found_hh.get('display_name', '—')} | **الجنس:** {found_hh.get('gender', '—')} | **الحالة:** {found_hh.get('marital_status', '—')} | **عدد الأفراد:** `{found_hh.get('family_size', 1)}`
- **الموقع:** {found_hh.get('governorate', '—')} — {found_hh.get('area_camp', '—')}
- **التصنيف الإغاثي:** {found_hh.get('category', '—')} (درجة الهشاشة: {found_hh.get('vulnerability_score', 0)}) | **نوع المناشدة:** {appeal_disp}
- **المأوى:** {found_hh.get('shelter_type', '—')} | **الجوال الأساسي:** `{found_hh.get('display_phone', '—')}` | **البديل:** `{found_hh.get('display_alt_phone', '—')}`
                            """
                        )

                        if days_last <= 30:
                            st.error(
                                f"⛔ تنبيه تكرار محتمل: هذه الأسرة استلمت مساعدة قبل {days_last} يوماً فقط (أقل من 30 يوماً)."
                            )
                        else:
                            st.success("✅ الأسرة مؤهلة للصرف.")

                        with st.form("aid_delivery_form", clear_on_submit=True):
                            aid_type = st.selectbox("نوع المساعدة المسلمة", AID_TYPES_LIST)
                            col_q, col_d = st.columns(2)
                            with col_q:
                                quantity = st.number_input("الكمية / عدد الطرود", min_value=1, max_value=100, value=1)
                            with col_d:
                                delivery_dt = st.date_input("تاريخ التسليم", value=date.today())
                            notes = st.text_area(
                                "ملاحظات ميدانية سرية (تُشفّر وتُحفظ للإدارة فقط)",
                                placeholder="رقم الكوبون، اسم نقطة التوزيع، إلخ...",
                            )
                            confirm_aid = st.form_submit_button("✅ تأكيد تسجيل تسليم المساعدة")

                            if confirm_aid:
                                ok_log, aid_msg = log_aid_delivery_secure(
                                    id_number=cleaned_lookup,
                                    aid_type=aid_type,
                                    quantity=int(quantity),
                                    delivery_dt=delivery_dt,
                                    notes=notes,
                                    delivered_by=current_user_tag,
                                )
                                if ok_log:
                                    st.success(aid_msg)
                                else:
                                    st.error(aid_msg)

            st.markdown("---")
            st.markdown("### 🧾 سجل عمليات التسليم")
            reveal_aid_pii = False
            if is_manager:
                reveal_aid_pii = st.checkbox(
                    "🔓 فك تشفير الملاحظات الميدانية (للمدير العام فقط - يُسجل في سجل التدقيق)",
                    value=False,
                    key="aid_reveal_pii",
                )

            aid_logs_df = fetch_aid_deliveries_secure(reveal_pii=reveal_aid_pii)
            if aid_logs_df.empty:
                st.info("لا توجد عمليات تسليم مساعدات موثقة حتى الآن.")
            else:
                if is_supervisor:
                    aid_logs_df = mask_manager_references(aid_logs_df, "delivered_by", gm_identities)
                st.dataframe(aid_logs_df, use_container_width=True)

    # 5. إدارة الأعضاء / واجهة تحكم المدير + الحجر الآمن
    if tab5 is not None:
        with tab5:
            if is_manager:
                st.subheader("⚙️ واجهة تحكم المدير العام لإدارة الحسابات والحجر والتدقيق الأمني")
                allowed_roles_to_add = ["Data Entry", "General Supervisor", "General Manager"]
            else:
                st.subheader("👥 إدارة الأعضاء (صلاحية مشرف عام)")
                st.info("🛡️ بصفتك مشرفاً عاماً يمكنك إضافة وإدارة الأعضاء الميدانيين فقط، ولا يمكنك الوصول لبيانات المدير العام.")
                allowed_roles_to_add = ["Data Entry"]

            if cloud_users_err:
                st.error(f"⚠️ تعذر الوصول إلى جدول `app_users` في Supabase ({cloud_users_err}).")

            col_add, col_list = st.columns([4, 6])

            with col_add:
                st.markdown("### ➕ تسجيل عضو / مستخدم جديد")
                with st.form("add_user_form", clear_on_submit=True):
                    new_name = st.text_input("اسم الموظف / العضو")
                    new_email = st.text_input("البريد الإلكتروني المخصص للدخول", placeholder="user@domain.com").strip().lower()
                    new_pass = st.text_input("تعيين كلمة المرور (8 خانات على الأقل)", type="password")
                    new_role = st.selectbox(
                        "الصلاحية",
                        allowed_roles_to_add,
                        format_func=lambda r: ROLE_LABELS.get(r, r),
                    )

                    add_submit = st.form_submit_button("تأكيد وتسجيل الحساب", use_container_width=True)
                    if add_submit:
                        if not new_name.strip() or not new_email or not new_pass:
                            st.error("❌ الرجاء إدخال جميع الحقول.")
                        elif len(new_pass) < 8:
                            st.error("❌ كلمة المرور قصيرة جداً! يجب أن تكون 8 خانات على الأقل.")
                        elif new_email in directory_users:
                            target_role = directory_users[new_email].get("role")
                            if is_supervisor and target_role == "General Manager":
                                st.error("❌ تعذر تسجيل هذا البريد الإلكتروني. يرجى استخدام بريد آخر.")
                            else:
                                st.error("❌ هذا البريد الإلكتروني مسجل بالفعل!")
                        else:
                            ok_save, save_msg = save_new_user(
                                email=new_email,
                                name=new_name.strip(),
                                plain_password=new_pass,
                                role=new_role,
                                created_by=current_user_tag,
                            )
                            if ok_save:
                                st.success(save_msg)
                                st.rerun()
                            else:
                                st.error(save_msg)

            with col_list:
                st.markdown("### 📋 قائمة الأعضاء النشطين")
                users_data = []
                manageable_emails = []

                for email, info in directory_users.items():
                    row_role = info.get("role", "Data Entry")
                    if is_supervisor and row_role == "General Manager":
                        continue

                    pw_status = "محمية عبر Secrets 🔒" if info.get("from_secrets") else "مشفرة بالسحابة (PBKDF2) ☁️🔒"
                    users_data.append(
                        {
                            "اسم المستخدم": info["name"],
                            "البريد الإلكتروني": email,
                            "حالة كلمة المرور": pw_status,
                            "الدور والصلاحية": ROLE_LABELS.get(row_role, row_role),
                        }
                    )

                    if not info.get("from_secrets"):
                        if is_manager and email != st.session_state.user_email:
                            manageable_emails.append(email)
                        elif is_supervisor and row_role == "Data Entry":
                            manageable_emails.append(email)

                if users_data:
                    st.table(pd.DataFrame(users_data))
                else:
                    st.info("لا توجد حسابات أعضاء مسجلة حالياً.")

                if manageable_emails:
                    st.markdown("#### 🔄 تعيين / تغيير كلمة مرور عضو قائم")
                    with st.form("reset_pw_form", clear_on_submit=True):
                        rp_col1, rp_col2 = st.columns(2)
                        with rp_col1:
                            target_reset_email = st.selectbox(
                                "اختر حساب العضو",
                                manageable_emails,
                                key="reset_pw_select",
                            )
                        with rp_col2:
                            new_manual_pw = st.text_input(
                                "كلمة المرور الجديدة (8 خانات فأكثر)",
                                placeholder="اكتب كلمة المرور لإرسالها للعضو",
                                key="reset_pw_input",
                            )
                        reset_pw_submit = st.form_submit_button("💾 حفظ كلمة المرور الجديدة")
                        if reset_pw_submit:
                            ok_rp, msg_rp = reset_user_password_admin(target_reset_email, new_manual_pw.strip())
                            if ok_rp:
                                st.success(msg_rp)
                            else:
                                st.error(msg_rp)

                    st.markdown("#### 🗑️ إزالة عضو")
                    del_col1, del_col2 = st.columns([3, 1])
                    with del_col1:
                        target_del = st.selectbox("اختر البريد المراد إزالته", manageable_emails, key="del_user_select")
                    with del_col2:
                        st.write("")
                        st.write("")
                        if st.button("حذف الحساب", key="del_user_btn", use_container_width=True):
                            ok_del, msg_del = delete_user_account(target_del)
                            if ok_del:
                                st.success(msg_del)
                                st.rerun()
                            else:
                                st.error(msg_del)

            if is_manager:
                st.markdown("---")
                st.markdown("### 📈 موجز نشاط وإنتاجية المشرفين والباحثين")
                hh_summary_df = fetch_households_secure(reveal_pii=False, include_quarantined=True)
                del_summary_df = fetch_aid_deliveries_secure(reveal_pii=False)
                team_summary_df = build_team_activity_summary(directory_users, hh_summary_df, del_summary_df)

                if team_summary_df.empty:
                    st.info("لا يوجد مشرفون أو باحثون مسجلون لعرض نشاطهم حالياً.")
                else:
                    st.dataframe(team_summary_df, use_container_width=True)
                    st.download_button(
                        label="⬇️ تصدير تقرير أداء الفريق (CSV)",
                        data=team_summary_df.to_csv(index=False).encode("utf-8-sig"),
                        file_name=f"team_performance_{date.today().isoformat()}.csv",
                        mime="text/csv",
                        key="export_team_perf_btn",
                    )

                st.markdown("---")
                st.markdown("### 🧊 سجل الحجر والأرشفة الآمنة (Soft Delete / Quarantine)")
                st.caption("نقل السجلات المكررة أو غير المستوفية للشروط إلى الحجر لاستبعادها من التوزيع مع الاحتفاظ بأثرها وإمكانية استرجاعها.")

                with st.form("quarantine_form", clear_on_submit=True):
                    q_c1, q_c2 = st.columns([2, 3])
                    with q_c1:
                        q_id_input = st.text_input("رقم الهوية (9 خانات) المراد نقله للحجر", max_chars=9)
                    with q_c2:
                        q_reason_input = st.text_input(
                            "سبب النقل للحجر / الأرشيف *",
                            placeholder="مثال: تكرار عائلي أو انتقال الأسرة خارج نطاق التغطية",
                        )
                    q_submit = st.form_submit_button("🧊 نقل السجل إلى الحجر الآمن")
                    if q_submit:
                        clean_q_id = re.sub(r"\D", "", q_id_input.strip())
                        if not validate_palestinian_id(clean_q_id):
                            st.error("❌ رقم الهوية المدخل غير صالح.")
                        elif not q_reason_input.strip():
                            st.error("❌ يرجى كتابة سبب النقل للحجر لتوثيقه في سجل الرقابة.")
                        else:
                            ok_q, msg_q = quarantine_household_record(clean_q_id, q_reason_input.strip(), current_user_tag)
                            if ok_q:
                                st.success(msg_q)
                                st.rerun()
                            else:
                                st.error(msg_q)

                if not hh_summary_df.empty and "is_quarantined" in hh_summary_df.columns:
                    quarantined_df = hh_summary_df[hh_summary_df["is_quarantined"]].copy()
                    if not quarantined_df.empty:
                        st.markdown(f"**السجلات المحجورة حالياً ({len(quarantined_df)}):**")
                        q_view = quarantined_df[
                            ["id_number", "name", "governorate", "quarantine_reason", "quarantined_by", "quarantined_at"]
                        ].copy()
                        st.dataframe(q_view, use_container_width=True, hide_index=True)

                        restore_options = {
                            f"{row['id_number']} - {row['name']} ({row['quarantine_reason']})": row["id_hash"]
                            for _, row in quarantined_df.iterrows()
                        }
                        r_c1, r_c2 = st.columns([4, 1])
                        with r_c1:
                            selected_restore_label = st.selectbox(
                                "اختر سجلاً لاسترجاعه إلى القائمة النشطة",
                                list(restore_options.keys()),
                                key="restore_q_select",
                            )
                        with r_c2:
                            st.write("")
                            st.write("")
                            if st.button("♻️ استرجاع السجل", key="restore_q_btn", use_container_width=True):
                                ok_res, msg_res = restore_quarantined_household(restore_options[selected_restore_label])
                                if ok_res:
                                    st.success(msg_res)
                                    st.rerun()
                                else:
                                    st.error(msg_res)

                st.markdown("---")
                with st.expander("🛡️ سجل التدقيق الأمني (Audit Logs - آخر 50 عملية حساسة)"):
                    try:
                        audit_res = (
                            supabase.table("audit_logs")
                            .select("*")
                            .order("created_at", desc=True)
                            .limit(50)
                            .execute()
                        )
                        if audit_res.data:
                            st.dataframe(pd.DataFrame(audit_res.data), use_container_width=True)
                        else:
                            st.info("لا توجد أحداث مسجلة في سجل التدقيق بعد.")
                    except Exception as err:
                        st.warning(f"تعذر جلب سجل التدقيق: {err}")