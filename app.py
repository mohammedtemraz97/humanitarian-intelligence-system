import hmac
import re
from datetime import date, datetime
import numpy as np
import pandas as pd
import streamlit as st
from supabase import create_client, Client

# إعداد الصفحة الأساسي
st.set_page_config(
    page_title="نظام الذكاء الإغاثي الموحد (سحابي) | GLOBAL GAZA SOLIDARITY",
    layout="wide",
    page_icon="🇵🇸",
)

# دعم التنسيق العربي الكامل (RTL) وتحسين مظهر الواجهة
st.markdown(
    """
    <style>
        html, body, [class*="css"], .stApp {
            direction: rtl;
            text-align: right;
        }
        .stTabs [data-baseweb="tab-list"] {
            gap: 8px;
        }
        .stTabs [data-baseweb="tab"] {
            padding: 8px 16px;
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
    </style>
    """,
    unsafe_allow_html=True,
)

# الأعمدة المعتمدة لجدولي الأسر وتسليم المساعدات
HOUSEHOLD_COLUMNS = [
    "id_number",
    "name",
    "phone",
    "standardized_phone",
    "vulnerable_breadwinner",
    "critical_health_cases",
    "has_fragile_age_groups",
    "shelter_type",
    "days_since_last_aid",
    "vulnerability_score",
    "category",
    "triggers",
    "entered_by",
]

AID_LOG_COLUMNS = [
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


# 1. قراءة المفاتيح السرية بشكل آمن من Streamlit Secrets
def get_secret_value(key_name: str):
    try:
        return st.secrets.get(key_name, None)
    except Exception:
        return None


SUPABASE_URL = get_secret_value("SUPABASE_URL")
SUPABASE_KEY = get_secret_value("SUPABASE_KEY") or get_secret_value("SUPABASE_PUBLISHABLE_KEY")

ADMIN_EMAIL = str(get_secret_value("ADMIN_EMAIL") or "").strip().lower()
ADMIN_PASSWORD = str(get_secret_value("ADMIN_PASSWORD") or "")
ADMIN_NAME = str(get_secret_value("ADMIN_NAME") or "المدير العام").strip()

ENTRY_EMAIL = str(get_secret_value("ENTRY_EMAIL") or "").strip().lower()
ENTRY_PASSWORD = str(get_secret_value("ENTRY_PASSWORD") or "")
ENTRY_NAME = str(get_secret_value("ENTRY_NAME") or "باحث ميداني").strip()

supabase: Client | None = None
supabase_connected = False

if SUPABASE_URL and SUPABASE_KEY:
    try:
        supabase = create_client(str(SUPABASE_URL).strip(), str(SUPABASE_KEY).strip())
        supabase_connected = True
    except Exception as e:
        st.sidebar.error(f"❌ خطأ في الاتصال بقاعدة البيانات السحابية: {e}")


# دوال مساعدة لتنظيف القيم القادمة من ملفات Excel/CSV
def clean_numeric_string(value) -> str:
    if value is None or (isinstance(value, float) and np.isnan(value)) or pd.isna(value):
        return ""
    text = str(value).strip()
    if text.endswith(".0"):
        text = text[:-2]
    return text


def parse_bool(value) -> bool:
    if value is None or pd.isna(value):
        return False
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float, np.integer, np.floating)):
        return int(value) != 0
    text = str(value).strip().lower()
    return text in {"true", "1", "yes", "y", "نعم", "صح", "صحيح", "موجود"}


def safe_int(value, default: int = 0) -> int:
    if value is None or pd.isna(value):
        return default
    try:
        text = clean_numeric_string(value)
        if text == "":
            return default
        return max(0, int(float(text)))
    except Exception:
        return default


# 2. دالة التحقق من الهوية الفلسطينية (خوارزمية Luhn)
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


# 3. تنظيف وتوحيد أرقام الهواتف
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


# 4. حساب درجة الهشاشة والتصنيف الإغاثي
def calculate_vulnerability_score(row: dict) -> tuple:
    score = 0
    reasons = []

    if parse_bool(row.get("vulnerable_breadwinner", False)):
        score += 30
        reasons.append("معيل هش (أرملة/مطلقة/مسن/مصاب عاجز) [+30]")
    if parse_bool(row.get("critical_health_cases", False)):
        score += 25
        reasons.append("وجود حالات صحية حرجة/إعاقات [+25]")
    if parse_bool(row.get("has_fragile_age_groups", False)):
        score += 20
        reasons.append("وجود رضع أو مسنين بالأسرة [+20]")

    shelter_val = clean_numeric_string(row.get("shelter_type", ""))
    if shelter_val in ["خيمة", "عراء", "خيمة قماشية"]:
        score += 15
        reasons.append("مأوى غير ملائم (خيمة/عراء) [+15]")

    days_val = safe_int(row.get("days_since_last_aid", 0), default=0)
    if days_val > 30:
        score += 10
        reasons.append("لم يتلقَّ مساعدات منذ > 30 يوماً [+10]")

    if score >= 75:
        category = "A (حرج جداً)"
    elif score >= 50:
        category = "B (أولوية عالية)"
    elif score >= 25:
        category = "C (احتياج متوسط)"
    else:
        category = "D (مستقر نسبياً)"

    return int(score), category, ", ".join(reasons)


# تجهيز سجل نظيف متوافق مع JSON و Supabase
def build_clean_household_record(raw: dict, entered_by: str) -> dict:
    id_cleaned = re.sub(r"\D", "", clean_numeric_string(raw.get("id_number", "")))
    phone_raw = clean_numeric_string(raw.get("phone", ""))
    shelter_clean = clean_numeric_string(raw.get("shelter_type", "")) or "غير محدد"
    v_bw = parse_bool(raw.get("vulnerable_breadwinner", False))
    c_health = parse_bool(raw.get("critical_health_cases", False))
    f_age = parse_bool(raw.get("has_fragile_age_groups", False))
    days_aid = safe_int(raw.get("days_since_last_aid", 0), default=0)

    record = {
        "id_number": id_cleaned,
        "name": clean_numeric_string(raw.get("name", "")),
        "phone": phone_raw,
        "standardized_phone": standardize_phone(phone_raw),
        "vulnerable_breadwinner": v_bw,
        "critical_health_cases": c_health,
        "has_fragile_age_groups": f_age,
        "shelter_type": shelter_clean,
        "days_since_last_aid": days_aid,
        "entered_by": entered_by,
    }
    score, cat, trig = calculate_vulnerability_score(record)
    record["vulnerability_score"] = int(score)
    record["category"] = cat
    record["triggers"] = trig
    return record


# تهيئة المخزن المحلي المؤقت في الذاكرة
if "db" not in st.session_state:
    st.session_state.db = pd.DataFrame(columns=HOUSEHOLD_COLUMNS)

if "aid_logs" not in st.session_state:
    st.session_state.aid_logs = pd.DataFrame(columns=AID_LOG_COLUMNS)

# إدارة الحسابات الآمنة عبر Secrets (دون أي حسابات افتراضية مكشوفة)
if "user_credentials" not in st.session_state:
    st.session_state.user_credentials = {}

if ADMIN_EMAIL and ADMIN_PASSWORD:
    st.session_state.user_credentials[ADMIN_EMAIL] = {
        "password": ADMIN_PASSWORD,
        "role": "General Manager",
        "name": ADMIN_NAME,
        "from_secrets": True,
    }

if ENTRY_EMAIL and ENTRY_PASSWORD:
    st.session_state.user_credentials[ENTRY_EMAIL] = {
        "password": ENTRY_PASSWORD,
        "role": "Data Entry",
        "name": ENTRY_NAME,
        "from_secrets": True,
    }

if "logged_in" not in st.session_state:
    st.session_state.logged_in = False
    st.session_state.user_role = None
    st.session_state.user_email = None
    st.session_state.user_display_name = None


# طبقة إدارة البيانات المزدوجة (Supabase + التخزين المؤقت المحلي)
def fetch_households_df() -> pd.DataFrame:
    if supabase_connected and supabase is not None:
        try:
            res = supabase.table("households").select("*").execute()
            df = pd.DataFrame(res.data)
            if df.empty:
                return pd.DataFrame(columns=HOUSEHOLD_COLUMNS)
            for col in HOUSEHOLD_COLUMNS:
                if col not in df.columns:
                    df[col] = None
            return df
        except Exception as err:
            st.warning(f"⚠️ تعذر جلب البيانات من Supabase، تم التحويل للبيانات المحلية مؤقتاً: {err}")
    return st.session_state.db.copy()


def save_households_records(records: list[dict]) -> tuple[bool, str, str]:
    """يحفظ أو يحدث سجلات الأسر. يعيد (نجاح، وضع الحفظ، رسالة)."""
    if not records:
        return False, "none", "لا توجد سجلات صالحة للحفظ."

    clean_records = [{col: rec.get(col) for col in HOUSEHOLD_COLUMNS} for rec in records]

    st.session_state.db = (
        pd.concat([st.session_state.db, pd.DataFrame(clean_records)], ignore_index=True)
        .drop_duplicates(subset=["id_number"], keep="last")
        .reset_index(drop=True)
    )

    if supabase_connected and supabase is not None:
        try:
            supabase.table("households").upsert(clean_records, on_conflict="id_number").execute()
            return True, "cloud", f"✅ تم تأمين ودمج {len(clean_records)} سجل في قاعدة البيانات السحابية (Supabase)."
        except Exception as err:
            return (
                False,
                "local_fallback",
                f"⚠️ تعذر الحفظ في Supabase ({err})، تم الحفظ مؤقتاً في ذاكرة الجلسة المحلية.",
            )

    return True, "local", f"✅ تم حفظ {len(clean_records)} سجل محلياً في ذاكرة النظام المؤقتة."


def find_household_by_id(id_number: str) -> dict | None:
    cleaned_id = re.sub(r"\D", "", clean_numeric_string(id_number))
    if not cleaned_id:
        return None

    if supabase_connected and supabase is not None:
        try:
            res = supabase.table("households").select("*").eq("id_number", cleaned_id).execute()
            if res.data:
                return res.data[0]
        except Exception:
            pass

    local_df = st.session_state.db
    if not local_df.empty:
        matched = local_df[local_df["id_number"].astype(str) == cleaned_id]
        if not matched.empty:
            return matched.iloc[-1].to_dict()
    return None


def fetch_aid_deliveries_df() -> pd.DataFrame:
    if supabase_connected and supabase is not None:
        try:
            res = supabase.table("aid_deliveries").select("*").execute()
            df = pd.DataFrame(res.data)
            if df.empty:
                return st.session_state.aid_logs.copy()
            for col in AID_LOG_COLUMNS:
                if col not in df.columns:
                    df[col] = None
            return df
        except Exception:
            return st.session_state.aid_logs.copy()
    return st.session_state.aid_logs.copy()


def log_aid_delivery(
    household: dict,
    aid_type: str,
    quantity: int,
    delivery_dt: date,
    notes: str,
    delivered_by: str,
) -> tuple[bool, str]:
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    delivery_record = {
        "delivery_id": f"AID-{datetime.now().strftime('%Y%m%d%H%M%S')}-{household['id_number'][-4:]}",
        "id_number": str(household["id_number"]),
        "household_name": str(household.get("name", "")),
        "aid_type": aid_type,
        "quantity": int(quantity),
        "delivery_date": delivery_dt.isoformat(),
        "notes": notes.strip(),
        "delivered_by": delivered_by,
        "created_at": now_str,
    }

    updated_household = build_clean_household_record(
        {
            **household,
            "days_since_last_aid": 0,
        },
        entered_by=household.get("entered_by") or delivered_by,
    )
    _, _, hh_msg = save_households_records([updated_household])

    st.session_state.aid_logs = pd.concat(
        [st.session_state.aid_logs, pd.DataFrame([delivery_record])],
        ignore_index=True,
    )

    if supabase_connected and supabase is not None:
        try:
            supabase.table("aid_deliveries").insert(delivery_record).execute()
            return True, f"✅ تم تسجيل تسليم المساعدة سحابياً وتحديث حالة الأسرة ({updated_household['category']})."
        except Exception:
            return (
                True,
                f"✅ تم تحديث حالة الأسرة، وحُفظ سجل التسليم محلياً (تأكد من إنشاء جدول aid_deliveries في Supabase لحفظ السجلات التاريخية سحابياً). {hh_msg}",
            )

    return True, f"✅ تم تسجيل تسليم المساعدة محلياً وتحديث تصنيف الأسرة إلى: {updated_household['category']}."


# ==================== واجهة تسجيل الدخول الآمنة ====================
if not st.session_state.logged_in:
    st.markdown(
        "<h2 style='text-align: center;'>🔑 تسجيل الدخول | نظام الذكاء الإغاثي الموحد (سحابي)</h2>",
        unsafe_allow_html=True,
    )
    st.markdown(
        "<p style='text-align: center; color: gray;'>GLOBAL GAZA SOLIDARITY — بوابة الوصول المحمية للإدارة والباحثين الميدانيين</p>",
        unsafe_allow_html=True,
    )

    col1, col2, col3 = st.columns([1, 2, 1])
    with col2:
        if not st.session_state.user_credentials:
            st.warning(
                """⚠️ **النظام مقفل حالياً لأغراض الأمان.**
يرجى إضافة بريدك الشخصي وكلمة المرور في **Streamlit Secrets** لتفعيل تسجيل الدخول:

`ADMIN_EMAIL = "your_email@example.com"`

`ADMIN_PASSWORD = "كلمة_مرور_قوية"`"""
            )
        else:
            with st.form("login_form"):
                email_input = st.text_input(
                    "البريد الإلكتروني",
                    placeholder="name@domain.com",
                ).strip().lower()
                password_input = st.text_input(
                    "كلمة المرور",
                    type="password",
                    placeholder="••••••••",
                )
                login_submit = st.form_submit_button("دخول آمن للنظام")

                if login_submit:
                    if email_input in st.session_state.user_credentials:
                        stored_data = st.session_state.user_credentials[email_input]
                        if hmac.compare_digest(str(stored_data["password"]), str(password_input)):
                            st.session_state.logged_in = True
                            st.session_state.user_role = stored_data["role"]
                            st.session_state.user_email = email_input
                            st.session_state.user_display_name = stored_data.get("name", email_input)
                            st.success(f"أهلاً بك {st.session_state.user_display_name}!")
                            st.rerun()
                        else:
                            st.error("❌ بيانات الدخول غير صحيحة!")
                    else:
                        st.error("❌ بيانات الدخول غير صحيحة!")

# ==================== واجهة النظام بعد تسجيل الدخول ====================
else:
    current_user_tag = f"{st.session_state.user_display_name} ({st.session_state.user_email})"

    # الشريط العلوي التفاعلي
    col_title, col_user, col_logout = st.columns([5, 4, 2])
    with col_title:
        st.title("🇵🇸 نظام الذكاء الإغاثي الموحد السحابي")
        st.caption("GLOBAL GAZA SOLIDARITY — منصة توحيد البيانات الإغاثية ومكافحة التكرار")
    with col_user:
        role_ar = "مدير عام 👑" if st.session_state.user_role == "General Manager" else "باحث ميداني / مدخل بيانات ✍️"
        cloud_status = "متصل بـ Supabase ✅" if supabase_connected else "تخزين مؤقت محلي ⚠️"
        st.markdown(f"**👤 الحساب:** `{st.session_state.user_display_name}` ({st.session_state.user_email})")
        st.markdown(f"**🛡️ الصلاحية:** {role_ar} | **☁️ السحابة:** {cloud_status}")
    with col_logout:
        st.write("")
        if st.button("تسجيل الخروج 🚪", key="logout_btn"):
            st.session_state.logged_in = False
            st.session_state.user_role = None
            st.session_state.user_email = None
            st.session_state.user_display_name = None
            st.rerun()

    # دليل الربط السحابي في حال غياب مفاتيح Supabase
    if not supabase_connected:
        st.info(
            """📢 **تنبيه الإطلاق:** النظام يعمل حالياً بنمط التخزين المؤقت المحلي بدون أي توقف.
لربطه بقاعدة بيانات Supabase السحابية لإطلاق الموقع رسمياً، يرجى التوجه إلى **Streamlit Secrets** وإضافة المتغيرين التاليين:

`SUPABASE_URL = "رابط المشروع هنا"`

`SUPABASE_KEY = "مفتاح الآي بي آي هنا"`"""
        )

    # توزيع التبويبات حسب الصلاحيات
    if st.session_state.user_role == "General Manager":
        tab1, tab2, tab3, tab4, tab5 = st.tabs(
            [
                "📊 لوحة المؤشرات الحية",
                "📥 بوابة معالجة الملفات (Bulk)",
                "✍️ إدخال حالة فردية",
                "📦 تتبع تسليم المساعدات",
                "⚙️ واجهة تحكم المدير",
            ]
        )
    else:
        st.warning(
            "⚠️ صلاحياتك كباحث ميداني تتيح لك الإدخال الفردي والجماعي والتحقق/تسجيل تسليم المساعدات لمكافحة التكرار مع حماية خصوصية السجل العام."
        )
        tab2, tab3, tab4 = st.tabs(
            [
                "📥 بوابة معالجة الملفات (Bulk)",
                "✍️ إدخال حالة فردية",
                "📦 تتبع تسليم المساعدات",
            ]
        )
        tab1, tab5 = None, None

    # 1. لوحة المؤشرات للمدير العام
    if tab1 is not None:
        with tab1:
            st.subheader("📊 مؤشرات الأداء الحية ومراقبة العمليات")
            db_df = fetch_households_df()
            aid_df = fetch_aid_deliveries_df()

            if db_df.empty:
                st.info("قاعدة البيانات الموحدة فارغة حالياً. ابدأ بإدخال الحالات الفردية أو رفع كشف جماعي.")
            else:
                db_df["days_since_last_aid_num"] = (
                    pd.to_numeric(db_df["days_since_last_aid"], errors="coerce").fillna(0).astype(int)
                )
                db_df["vulnerability_score_num"] = (
                    pd.to_numeric(db_df["vulnerability_score"], errors="coerce").fillna(0).astype(int)
                )
                db_df["vulnerable_breadwinner_bool"] = db_df["vulnerable_breadwinner"].apply(parse_bool)

                total_families = len(db_df)
                families_in_tents = len(db_df[db_df["shelter_type"].isin(["خيمة", "عراء", "خيمة قماشية"])])
                vulnerable_bw = len(db_df[db_df["vulnerable_breadwinner_bool"]])
                covered = len(db_df[db_df["days_since_last_aid_num"] <= 30])
                critical_a = len(db_df[db_df["category"].astype(str).str.startswith("A")])

                col1, col2, col3, col4, col5 = st.columns(5)
                col1.metric("إجمالي الأسر الموحدة", f"{total_families}")
                col2.metric("فئة الخطر الحرج (A)", f"{critical_a}")
                col3.metric("نسبة السكن بالخيام/العراء", f"{(families_in_tents / total_families) * 100:.1f}%")
                col4.metric("نسبة المعيل الهش", f"{(vulnerable_bw / total_families) * 100:.1f}%")
                col5.metric("معدل التغطية (≤ 30 يوماً)", f"{(covered / total_families) * 100:.1f}%")

                st.markdown("---")
                st.markdown("### 🔍 تصفية وبحث في السجل الموحد")
                f_col1, f_col2, f_col3 = st.columns(3)
                with f_col1:
                    search_query = st.text_input("بحث برقم الهوية أو الاسم", key="dash_search").strip()
                with f_col2:
                    categories_list = ["الكل"] + sorted(db_df["category"].dropna().astype(str).unique().tolist())
                    selected_cat = st.selectbox("تصفية حسب تصنيف الهشاشة", categories_list, key="dash_cat")
                with f_col3:
                    shelters_list = ["الكل"] + sorted(db_df["shelter_type"].dropna().astype(str).unique().tolist())
                    selected_shelter = st.selectbox("تصفية حسب المأوى", shelters_list, key="dash_shelter")

                filtered_df = db_df.copy()
                if search_query:
                    filtered_df = filtered_df[
                        filtered_df["id_number"].astype(str).str.contains(search_query, na=False)
                        | filtered_df["name"].astype(str).str.contains(search_query, case=False, na=False)
                    ]
                if selected_cat != "الكل":
                    filtered_df = filtered_df[filtered_df["category"].astype(str) == selected_cat]
                if selected_shelter != "الكل":
                    filtered_df = filtered_df[filtered_df["shelter_type"].astype(str) == selected_shelter]

                display_cols = [c for c in HOUSEHOLD_COLUMNS if c in filtered_df.columns]
                st.dataframe(filtered_df[display_cols], width="stretch")

                csv_export = filtered_df[display_cols].to_csv(index=False).encode("utf-8-sig")
                st.download_button(
                    label="⬇️ تصدير السجل المصفى (CSV متوافق مع Excel)",
                    data=csv_export,
                    file_name=f"relief_households_{date.today().isoformat()}.csv",
                    mime="text/csv",
                )

                if not aid_df.empty:
                    st.markdown("---")
                    st.markdown(f"### 📦 ملخص تسليم المساعدات المسجلة ({len(aid_df)} عملية)")
                    st.dataframe(aid_df, width="stretch")

    # 2. بوابة الرفع الجماعية (Bulk)
    with tab2:
        st.subheader("📥 رفع وتحليل الكشوفات الجماعية")
        sample_df = pd.DataFrame(
            [
                {
                    "id_number": "400000001",
                    "name": "أحمد محمد علي محمود",
                    "phone": "0599123456",
                    "vulnerable_breadwinner": True,
                    "critical_health_cases": False,
                    "has_fragile_age_groups": True,
                    "shelter_type": "خيمة",
                    "days_since_last_aid": 45,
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
            "قم برفع ملف Excel أو CSV للكشف الميداني مجمعاً",
            type=["csv", "xlsx"],
            key="bulk_uploader",
        )

        if uploaded_file is not None:
            try:
                if uploaded_file.name.lower().endswith(".csv"):
                    df = pd.read_csv(uploaded_file, dtype={"id_number": str, "phone": str})
                else:
                    df = pd.read_excel(uploaded_file, dtype={"id_number": str, "phone": str})

                st.write(f"تمت قراءة **{len(df)}** سجل. معاينة الأسطر الأولى:")
                st.dataframe(df.head(5), width="stretch")

                required_cols = {"id_number", "name"}
                missing_cols = required_cols - set(df.columns)
                if missing_cols:
                    st.error(f"❌ الملف يفتقد للأعمدة الإلزامية التالية: {', '.join(missing_cols)}")
                else:
                    if st.button("🚀 تشغيل محرك الفحص والدمج", key="run_bulk_btn"):
                        accepted = []
                        rejected = []

                        for _, row in df.iterrows():
                            rec = row.to_dict()
                            raw_id = clean_numeric_string(rec.get("id_number", ""))
                            raw_name = clean_numeric_string(rec.get("name", ""))

                            if not validate_palestinian_id(raw_id):
                                rejected.append(
                                    {
                                        "id_number": raw_id,
                                        "name": raw_name,
                                        "rejection_reason": "فشل التحقق الرياضي من الهوية (Luhn Algorithm)",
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

                            clean_rec = build_clean_household_record(rec, entered_by=current_user_tag)
                            accepted.append(clean_rec)

                        if accepted:
                            dedup_df = pd.DataFrame(accepted).drop_duplicates(subset=["id_number"], keep="last")
                            dedup_records = dedup_df.to_dict(orient="records")
                            ok, _, msg = save_households_records(dedup_records)
                            if ok:
                                st.success(msg)
                            else:
                                st.warning(msg)

                        if rejected:
                            st.warning(f"⚠️ تم استبعاد {len(rejected)} سجل لخلل في دقة البيانات أو رقم الهوية.")
                            rejected_df = pd.DataFrame(rejected)
                            st.dataframe(rejected_df, width="stretch")
                            st.download_button(
                                label="⬇️ تحميل كشف السجلات المستبعدة",
                                data=rejected_df.to_csv(index=False).encode("utf-8-sig"),
                                file_name="rejected_records.csv",
                                mime="text/csv",
                                key="download_rejected_btn",
                            )
            except Exception as e:
                st.error(f"❌ مشكلة في معالجة الملف: {e}")

    # 3. إدخال حالة فردية سريعة
    with tab3:
        st.subheader("✍️ إدخال أو تحديث بيانات مستفيد فردي")
        with st.form("household_form"):
            col_a, col_b = st.columns(2)
            with col_a:
                id_num = st.text_input("رقم الهوية الفلسطينية (9 خانات)", max_chars=9)
                name = st.text_input("اسم رب الأسرة الرباعي")
                phone = st.text_input("رقم جوال للتواصل (مثال: 0599123456)")
                shelter = st.selectbox(
                    "تصنيف المأوى",
                    ["خيمة", "عراء", "خيمة قماشية", "مبنى سليم", "شقة مستأجرة", "مستضاف لدى أقارب", "مركز إيواء"],
                )
            with col_b:
                v_bw = st.checkbox("هل المعيل هش؟ (أرملة / مطلقة / مسن / مصاب)")
                c_health = st.checkbox("هل توجد حالات صحية حرجة أو إعاقات بالأسرة؟")
                f_age = st.checkbox("وجود رضع أو كبار سن في نفس المسكن")
                days_aid = st.number_input("الأيام المنقضية منذ آخر مساعدة", min_value=0, max_value=3650, value=0)

            submit = st.form_submit_button("💾 حفظ السجل وتصنيف الهشاشة")
            if submit:
                if not validate_palestinian_id(id_num):
                    st.error("❌ رقم الهوية غير صالح! يجب إدخال 9 خانات دقيقة ومطابقة لخوارزمية Luhn.")
                elif not name.strip():
                    st.error("❌ يرجى كتابة الاسم الرباعي للمستفيد لحفظ السجل.")
                else:
                    existing = find_household_by_id(id_num)
                    record = build_clean_household_record(
                        {
                            "id_number": id_num,
                            "name": name.strip(),
                            "phone": phone.strip(),
                            "vulnerable_breadwinner": v_bw,
                            "critical_health_cases": c_health,
                            "has_fragile_age_groups": f_age,
                            "shelter_type": shelter,
                            "days_since_last_aid": days_aid,
                        },
                        entered_by=current_user_tag,
                    )
                    ok, _, msg = save_households_records([record])
                    if existing:
                        st.info(f"🔄 تم العثور على سجل سابق للهوية `{record['id_number']}` وتم تحديثه لمنع التكرار.")
                    if ok:
                        st.success(f"{msg} | التصنيف التلقائي: **{record['category']}** (الدرجة: {record['vulnerability_score']})")
                    else:
                        st.warning(f"{msg} | التصنيف التلقائي: **{record['category']}**")
                    if record["triggers"]:
                        st.caption(f"مبررات التصنيف: {record['triggers']}")

    # 4. تتبع تسليم المساعدات ومكافحة التكرار
    with tab4:
        st.subheader("📦 تتبع تسليم المساعدات والتحقق من الاستحقاق")
        st.markdown("ابحث برقم الهوية للتحقق من آخر مساعدة مستلمة ومنع الازدواجية قبل الصرف، ثم وثّق عملية التسليم.")

        col_search, col_btn = st.columns([3, 1])
        with col_search:
            lookup_id = st.text_input("رقم هوية رب الأسرة للتحقق والصرف", max_chars=9, key="aid_lookup_id")
        with col_btn:
            st.write("")
            st.write("")
            search_pressed = st.button("🔎 فحص الأهلية", key="aid_lookup_btn")

        if search_pressed or lookup_id.strip():
            cleaned_lookup = re.sub(r"\D", "", lookup_id.strip())
            if cleaned_lookup and not validate_palestinian_id(cleaned_lookup):
                st.error("❌ رقم الهوية المدخل غير صالح وفق خوارزمية Luhn.")
            elif cleaned_lookup:
                found_hh = find_household_by_id(cleaned_lookup)
                if found_hh is None:
                    st.warning("⚠️ هذا المستفيد غير مسجل في قاعدة البيانات بعد. يرجى تسجيله أولاً في تبويب 'إدخال حالة فردية'.")
                else:
                    days_last = safe_int(found_hh.get("days_since_last_aid", 0))
                    st.markdown(
                        f"""
                        - **الاسم:** {found_hh.get('name', '—')}
                        - **التصنيف الإغاثي:** {found_hh.get('category', '—')} (درجة الهشاشة: {found_hh.get('vulnerability_score', 0)})
                        - **المأوى:** {found_hh.get('shelter_type', '—')} | **الجوال الموحد:** `{found_hh.get('standardized_phone', '—')}`
                        - **الأيام منذ آخر مساعدة:** `{days_last}` يوم
                        """
                    )

                    if days_last <= 30:
                        st.error(
                            f"⛔ تنبيه تكرار محتمل: هذه الأسرة استلمت مساعدة قبل {days_last} يوماً فقط (أقل من 30 يوماً)."
                        )
                    else:
                        st.success(f"✅ الأسرة مؤهلة للصرف (مرّ {days_last} يوماً منذ آخر مساعدة).")

                    with st.form("aid_delivery_form"):
                        aid_type = st.selectbox(
                            "نوع المساعدة المسلمة",
                            ["سلة غذائية", "حقيبة صحية/نظافة", "مساعدة نقدية", "خيمة/مستلزمات إيواء", "أدوية ومستلزمات طبية", "طرود أطفال/حليب"],
                        )
                        col_q, col_d = st.columns(2)
                        with col_q:
                            quantity = st.number_input("الكمية / عدد الطرود", min_value=1, max_value=100, value=1)
                        with col_d:
                            delivery_dt = st.date_input("تاريخ التسليم", value=date.today())
                        notes = st.text_area("ملاحظات ميدانية (اختياري)", placeholder="رقم الكوبون، اسم نقطة التوزيع، إلخ...")
                        confirm_aid = st.form_submit_button("✅ تأكيد تسجيل تسليم المساعدة")

                        if confirm_aid:
                            _, aid_msg = log_aid_delivery(
                                household=found_hh,
                                aid_type=aid_type,
                                quantity=int(quantity),
                                delivery_dt=delivery_dt,
                                notes=notes,
                                delivered_by=current_user_tag,
                            )
                            st.success(aid_msg)

        st.markdown("---")
        st.markdown("### 🧾 سجل عمليات التسليم الأخيرة")
        aid_logs_df = fetch_aid_deliveries_df()
        if aid_logs_df.empty:
            st.info("لا توجد عمليات تسليم مساعدات موثقة حتى الآن.")
        else:
            if st.session_state.user_role != "General Manager":
                aid_logs_view = aid_logs_df[aid_logs_df["delivered_by"] == current_user_tag]
            else:
                aid_logs_view = aid_logs_df

            if aid_logs_view.empty:
                st.info("لم تقم بتوثيق أي عمليات تسليم في هذه الجلسة بعد.")
            else:
                st.dataframe(aid_logs_view, width="stretch")

    # 5. واجهة تحكم المدير (إدارة المستخدمين وتهيئة السحابة)
    if tab5 is not None:
        with tab5:
            st.subheader("⚙️ واجهة تحكم المدير العام لإدارة حسابات الموظفين")
            col_add, col_list = st.columns([4, 6])

            with col_add:
                st.markdown("### ➕ تسجيل حساب مستخدم جديد")
                with st.form("add_user_form"):
                    new_name = st.text_input("اسم الموظف / الباحث الميداني")
                    new_email = st.text_input(
                        "البريد الإلكتروني المخصص للدخول",
                        placeholder="user@domain.com",
                    ).strip().lower()
                    new_pass = st.text_input("تعيين كلمة المرور", type="password")
                    new_role = st.selectbox(
                        "الصلاحية",
                        ["Data Entry", "General Manager"],
                        format_func=lambda r: "باحث ميداني / مدخل بيانات ✍️" if r == "Data Entry" else "مدير عام 👑",
                    )

                    add_submit = st.form_submit_button("تأكيد وتسجيل الحساب")
                    if add_submit:
                        if not new_name.strip() or not new_email or not new_pass:
                            st.error("❌ الرجاء إدخال جميع الحقول.")
                        elif new_email in st.session_state.user_credentials:
                            st.error("❌ هذا البريد الإلكتروني مسجل بالفعل!")
                        else:
                            st.session_state.user_credentials[new_email] = {
                                "password": new_pass,
                                "role": new_role,
                                "name": new_name.strip(),
                                "from_secrets": False,
                            }
                            st.success(f"✅ تم بنجاح تسجيل الحساب الجديد لـ {new_name.strip()}!")
                            st.rerun()

            with col_list:
                st.markdown("### 📋 قائمة الحسابات النشطة بالنظام")
                users_data = []
                for email, info in st.session_state.user_credentials.items():
                    users_data.append(
                        {
                            "اسم المستخدم": info["name"],
                            "البريد الإلكتروني": email,
                            "حالة كلمة المرور": "محمية عبر Secrets 🔒" if info.get("from_secrets") else "مُدارة بالجلسة 🔒",
                            "الدور والصلاحية": "مدير عام 👑" if info["role"] == "General Manager" else "باحث ميداني ✍️",
                        }
                    )
                st.table(pd.DataFrame(users_data))

            with st.expander("🗄️ أوامر SQL لإنشاء الجداول المطلوبة في Supabase (عند الحاجة)"):
                st.code(
                    """
create table if not exists public.households (
    id_number text primary key,
    name text not null,
    phone text,
    standardized_phone text,
    vulnerable_breadwinner boolean default false,
    critical_health_cases boolean default false,
    has_fragile_age_groups boolean default false,
    shelter_type text,
    days_since_last_aid integer default 0,
    vulnerability_score integer default 0,
    category text,
    triggers text,
    entered_by text
);

create table if not exists public.aid_deliveries (
    delivery_id text primary key,
    id_number text references public.households(id_number) on delete cascade,
    household_name text,
    aid_type text not null,
    quantity integer default 1,
    delivery_date text not null,
    notes text,
    delivered_by text,
    created_at text
);
                    """.strip(),
                    language="sql",
                )