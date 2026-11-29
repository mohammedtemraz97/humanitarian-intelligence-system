import streamlit as st
import pandas as pd
import re
import numpy as np
from supabase import create_client, Client

st.set_page_config(page_title="نظام الذكاء الإغاثي الموحد (سحابي)", layout="wide", page_icon="🇵🇸")

# 1. محاولة الاتصال بـ Supabase سحابياً
SUPABASE_URL = st.secrets.get("SUPABASE_URL", None)
SUPABASE_KEY = st.secrets.get("SUPABASE_KEY", None)

supabase_connected = False
if SUPABASE_URL and SUPABASE_KEY:
    try:
        supabase: Client = create_client(SUPABASE_URL, SUPABASE_KEY)
        supabase_connected = True
    except Exception as e:
        st.sidebar.error(f"❌ خطأ في الاتصال بقاعدة البيانات: {e}")

# 2. دالة التحقق من الهوية (Luhn Algorithm)
def validate_palestinian_id(identity_number: str) -> bool:
    identity_number = re.sub(r'\D', '', str(identity_number))
    if len(identity_number) != 9:
        return False
    total_sum = 0
    for idx, char in enumerate(identity_number):
        num = int(char)
        weight = 1 if (idx % 2 == 0) else 2
        product = num * weight
        if product > 9:
            product = (product % 10) + (product // 10)
        total_sum += product
    return (total_sum % 10 == 0)

# 3. تنظيف وتوحيد أرقام الهواتف
def standardize_phone(phone_str: str) -> str:
    if not phone_str:
        return ""
    cleaned = re.sub(r'\D', '', str(phone_str))
    if cleaned.startswith("970") or cleaned.startswith("972"):
        cleaned = "0" + cleaned[3:]
    elif cleaned.startswith("59") or cleaned.startswith("56"):
        cleaned = "0" + cleaned
    if len(cleaned) == 10 and cleaned.startswith("05"):
        return cleaned
    return f"مراجعة ({phone_str})"

# 4. حساب الهشاشة والتصنيف الإغاثي
def calculate_vulnerability_score(row: dict) -> tuple:
    score = 0
    reasons = []
    if row.get("vulnerable_breadwinner", False):
        score += 30
        reasons.append("معيل هش (أرملة/مطلقة/مسن/مصاب عاجز) [+30]")
    if row.get("critical_health_cases", False):
        score += 25
        reasons.append("وجود حالات صحية حرجة/إعاقات [+25]")
    if row.get("has_fragile_age_groups", False):
        score += 20
        reasons.append("وجود رضع أو مسنين بالأسرة [+20]")
    if str(row.get("shelter_type", "")).strip() in ["خيمة", "عراء", "خيمة قماشية"]:
        score += 15
        reasons.append("مأوى غير ملائم (خيمة/عراء) [+15]")
    if int(row.get("days_since_last_aid", 0)) > 30:
        score += 10
        reasons.append("لم يتلقى مساعدات منذ > 30 يوماً [+10]")

    if score >= 75:
        category = "A (حرج جداً)"
    elif score >= 50:
        category = "B (أولوية عالية)"
    elif score >= 25:
        category = "C (احتياج متوسط)"
    else:
        category = "D (مستقر نسبياً)"
    return score, category, ", ".join(reasons)

# محاكاة محلية مؤقتة في حال عدم ربط Supabase بعد لتجنب انهيار التطبيق
if 'db' not in st.session_state:
    st.session_state.db = pd.DataFrame(columns=[
        'id_number', 'name', 'phone', 'standardized_phone',
        'vulnerable_breadwinner', 'critical_health_cases',
        'has_fragile_age_groups', 'shelter_type',
        'days_since_last_aid', 'vulnerability_score', 'category', 'triggers', 'entered_by'
    ])

# إدارة الحسابات الافتراضية
if 'user_credentials' not in st.session_state:
    st.session_state.user_credentials = {
        "admin@relief.ps": {"password": "admin2025", "role": "General Manager", "name": "المدير العام الرئيسي"},
        "entry@relief.ps": {"password": "entry2025", "role": "Data Entry", "name": "مساعد ميداني افتراضي"}
    }

if 'logged_in' not in st.session_state:
    st.session_state.logged_in = False
    st.session_state.user_role = None
    st.session_state.user_email = None
    st.session_state.user_display_name = None

# واجهة تسجيل الدخول المحدثة
if not st.session_state.logged_in:
    st.markdown("<h2 style='text-align: center;'>🔑 تسجيل الدخول | نظام الذكاء الإغاثي الموحد (سحابي)</h2>", unsafe_allow_html=True)
    st.markdown("<p style='text-align: center; color: gray;'>يرجى تسجيل الدخول للوصول لقاعدة البيانات المركزية</p>", unsafe_allow_html=True)

    col1, col2, col3 = st.columns([1, 2, 1])
    with col2:
        with st.form("login_form"):
            email_input = st.text_input("البريد الإلكتروني المخصص لك", placeholder="example@relief.ps").strip().lower()
            password_input = st.text_input("كلمة المرور", type="password", placeholder="••••••••")
            login_submit = st.form_submit_button("دخول آمن للنظام")

            if login_submit:
                if email_input in st.session_state.user_credentials:
                    stored_data = st.session_state.user_credentials[email_input]
                    if stored_data["password"] == password_input:
                        st.session_state.logged_in = True
                        st.session_state.user_role = stored_data["role"]
                        st.session_state.user_email = email_input
                        st.session_state.user_display_name = stored_data.get("name", email_input)
                        st.success(f"أهلاً بك {st.session_state.user_display_name}!")
                        st.rerun()
                    else:
                        st.error("كلمة المرور المدخلة غير صحيحة!")
                else:
                    st.error("الحساب غير مسجل حالياً. يرجى مراجعة المسؤول.")
else:
    # شريط علوي تفاعلي
    col_title, col_user, col_logout = st.columns([5, 3, 2])
    with col_title:
        st.title("🇵🇸 نظام الذكاء الإغاثي الموحد السحابي")
    with col_user:
        role_ar = "مدير عام 👑" if st.session_state.user_role == "General Manager" else "مدخل بيانات ✍️"
        st.markdown(f"**👤 الحساب:** `{st.session_state.user_display_name}` ({st.session_state.user_email})")
        st.markdown(f"**🛡️ الصلاحية:** {role_ar} | **☁️ حالة السحابة:** {'متصل ✅' if supabase_connected else 'تخزين مؤقت ⚠️'}")
    with col_logout:
        st.write("")
        if st.button("تسجيل الخروج 🚪"):
            st.session_state.logged_in = False
            st.session_state.user_role = None
            st.session_state.user_email = None
            st.session_state.user_display_name = None
            st.rerun()

    # دليل الربط السحابي في حال غيابه
    if not supabase_connected:
        st.info("📢 **تنبيه الإطلاق:** النظام يعمل حالياً بنمط التخزين المؤقت المحلي. لربطه بقاعدة بيانات Supabase السحابية لإطلاق الموقع رسمياً، يرجى التوجه لـ **Streamlit Secrets** وإضافة المتغيرين التاليين:

`SUPABASE_URL = "رابط المشروع هنا"`

`SUPABASE_KEY = "مفتاح الآي بي آي هنا"`")

    # تبويبات النظام حسب الصلاحيات
    if st.session_state.user_role == "General Manager":
        tab1, tab2, tab3, tab4 = st.tabs([
            "📊 لوحة المؤشرات الحية",
            "📥 بوابة معالجة الملفات (Bulk)",
            "✍️ إدخال حالة فردية",
            "⚙️ واجهة تحكم المدير"
        ])
    else: 
        st.warning("⚠️ صلاحياتك الحالية تتيح لك الإرسال والرفع الفردي والجماعي فقط لمكافحة التكرار.")
        tab2, tab3 = st.tabs(["📥 بوابة معالجة الملفات (Bulk)", "✍️ إدخال حالة فردية"])
        tab1, tab4 = None, None

    # 1. لوحة المؤشرات للمدير العام
    if tab1 is not None:
        with tab1:
            st.subheader("📊 مؤشرات الأداء الحية ومراقبة العمليات (سحابي)")
            
            # جلب البيانات من السحابة أو الذاكرة المؤقتة
            if supabase_connected:
                try:
                    res = supabase.table("households").select("*").execute()
                    db_df = pd.DataFrame(res.data)
                except Exception as e:
                    st.error(f"فشل جلب البيانات السحابية: {e}")
                    db_df = st.session_state.db
            else:
                db_df = st.session_state.db

            if db_df.empty:
                st.info("قاعدة البيانات الموحدة فارغة حالياً. بانتظار بدء العمليات.")
            else:
                col1, col2, col3, col4 = st.columns(4)
                total_families = len(db_df)
                families_in_tents = len(db_df[db_df['shelter_type'].isin(['خيمة', 'عراء', 'خيمة قماشية'])])
                vulnerable_bw = len(db_df[db_df['vulnerable_breadwinner'] == True])
                covered = len(db_df[db_df['days_since_last_aid'].astype(int) <= 30])

                col1.metric("إجمالي الأسر الموحدة", f"{total_families}")
                col2.metric("نسبة السكن بالخيام", f"{(families_in_tents/total_families)*100:.1f}%")
                col3.metric("نسبة الأسر ذات المعيل الهش", f"{(vulnerable_bw/total_families)*100:.1f}%")
                col4.metric("معدل التغطية (أقل من 30 يوماً)", f"{(covered/total_families)*100:.1f}%")

                st.markdown("--- سجل البيانات الشامل مع بيان مدخل كل معاملة")
                st.dataframe(db_df)

    # 2. بوابة الرفع الجماعية
    with tab2:
        st.subheader("📥 رفع وتحليل الكشوفات الجماعية")
        uploaded_file = st.file_uploader("قم برفع ملف Excel أو CSV للكشف الميداني مجمعاً", type=['csv', 'xlsx'])
        if uploaded_file is not None:
            try:
                if uploaded_file.name.endswith('.csv'):
                    df = pd.read_csv(uploaded_file)
                else:
                    df = pd.read_excel(uploaded_file)

                st.write("معاينة الأسطر الأولى:")
                st.dataframe(df.head(3))

                if st.button("تشغيل محرك الفحص والدمج السحابي"):
                    accepted = []
                    rejected = []
                    for _, row in df.iterrows():
                        rec = row.to_dict()
                        # تحويل القيم لضمان سلامتها
                        rec["id_number"] = str(rec.get("id_number", "")).strip()
                        if not validate_palestinian_id(rec["id_number"]):
                            rec["rejection_reason"] = "فشل التحقق الرياضي من الهوية (Luhn Algorithm)"
                            rejected.append(rec)
                            continue

                        rec["standardized_phone"] = standardize_phone(rec.get("phone", ""))
                        score, cat, trig = calculate_vulnerability_score(rec)
                        rec["vulnerability_score"] = score
                        rec["category"] = cat
                        rec["triggers"] = trig
                        rec["entered_by"] = f"{st.session_state.user_display_name} ({st.session_state.user_email})"
                        accepted.append(rec)

                    if accepted:
                        df_acc = pd.DataFrame(accepted)
                        # رفع وحفظ سحابياً في Supabase
                        if supabase_connected:
                            try:
                                for r in accepted:
                                    # تنفيذ الـ Upsert
                                    supabase.table("households").upsert(r).execute()
                                st.success(f"✅ تم بنجاح دمج وتأمين {len(accepted)} سجل في قاعدة البيانات السحابية (Supabase)!")
                            except Exception as db_err:
                                st.error(f"حدثت مشكلة برمجية أثناء الرفع للسحابة: {db_err}")
                        else:
                            st.session_state.db = pd.concat([st.session_state.db, df_acc]).drop_duplicates(subset=['id_number'], keep='last').reset_index(drop=True)
                            st.success(f"تم الحفظ محلياً في ذاكرة النظام بانتظار تفعيل السحابة.")

                    if rejected:
                        st.warning(f"⚠️ تم استبعاد {len(rejected)} سجل لخلل في دقة البيانات.")
                        st.dataframe(pd.DataFrame(rejected)[['id_number', 'name', 'rejection_reason']])
            except Exception as e:
                st.error(f"مشكلة في معالجة الملف: {e}")

    # 3. إدخال حالة فردية سريعة
    with tab3:
        st.subheader("✍️ إدخال أو تحديث بيانات مستفيد فردي سحابياً")
        with st.form("household_form"):
            id_num = st.text_input("رقم الهوية الفلسطينية المكون من 9 خانات")
            name = st.text_input("اسم رب الأسرة الرباعي")
            phone = st.text_input("رقم جوال للتواصل")
            v_bw = st.checkbox("هل المعيل هش؟ (أرملة / مطلقة / مسن / مصاب)")
            c_health = st.checkbox("هل توجد حالات صحية حرجة بالأسرة؟")
            f_age = st.checkbox("وجود رضع أو كبار سن في نفس المسكن")
            shelter = st.selectbox("تصنيف المأوى", ["خيمة", "عراء", "مبنى سليم", "شقة مستأجرة", "مستضاف لدى أقارب", "مركز إيواء"])
            days_aid = st.number_input("الأيام المنقضية منذ آخر مساعدة", min_value=0, value=0)

            submit = st.form_submit_button("حفظ السجل السحابي وتصنيف الهشاشة")
            if submit:
                if not validate_palestinian_id(id_num):
                    st.error("رقم الهوية غير صالح! يجب إدخال 9 خانات دقيقة ومطابقة لخوارزمية لوران لتوحيد السجلات.")
                elif not name:
                    st.error("يرجى كتابة الاسم الرباعي للمستفيد لحفظ السجل.")
                else:
                    record = {
                        'id_number': str(id_num).strip(),
                        'name': name,
                        'phone': phone,
                        'standardized_phone': standardize_phone(phone),
                        'vulnerable_breadwinner': v_bw,
                        'critical_health_cases': c_health,
                        'has_fragile_age_groups': f_age,
                        'shelter_type': shelter,
                        'days_since_last_aid': days_aid,
                        'entered_by': f"{st.session_state.user_display_name} ({st.session_state.user_email})"
                    }
                    score, cat, trig = calculate_vulnerability_score(record)
                    record['vulnerability_score'] = score
                    record['category'] = cat
                    record['triggers'] = trig

                    if supabase_connected:
                        try:
                            supabase.table("households").upsert(record).execute()
                            st.success(f"✅ تم حفظ المستفيد في قاعدة البيانات السحابية وتصنيفه تلقائياً: {cat}")
                        except Exception as db_err:
                            st.error(f"فشل في الحفظ السحابي: {db_err}")
                    else:
                        st.session_state.db = pd.concat([st.session_state.db, pd.DataFrame([record])]).drop_duplicates(subset=['id_number'], keep='last').reset_index(drop=True)
                        st.success(f"تم حفظ المستفيد محلياً بنجاح! الفئة المستحقة: {cat}")

    # 4. واجهة تحكم المدير (إدارة المستخدمين)
    if tab4 is not None:
        with tab4:
            st.subheader("⚙️ واجهة تحكم المدير العام لإدارة حسابات الموظفين")
            col_add, col_list = st.columns([4, 6])

            with col_add:
                st.markdown("### ➕ تسجيل حساب مستخدم جديد")
                with st.form("add_user_form"):
                    new_name = st.text_input("اسم الموظف / المندوب")
                    new_email = st.text_input("البريد الإلكتروني المخصص للدخول", placeholder="user@relief.ps").strip().lower()
                    new_pass = st.text_input("تعيين كلمة المرور", type="password")
                    new_role = st.selectbox("الصلاحية", ["Data Entry", "General Manager"])

                    add_submit = st.form_submit_button("تأكيد وتسجيل الحساب")
                    if add_submit:
                        if not new_name or not new_email or not new_pass:
                            st.error("الرجاء إدخال جميع الحقول.")
                        elif new_email in st.session_state.user_credentials:
                            st.error("هذا البريد الإلكتروني مسجل بالفعل!")
                        else:
                            st.session_state.user_credentials[new_email] = {
                                "password": new_pass,
                                "role": new_role,
                                "name": new_name
                            }
                            st.success(f"تم بنجاح تسجيل الحساب الجديد لـ {new_name}!")
                            st.rerun()

            with col_list:
                st.markdown("### 📋 قائمة الحسابات النشطة بالنظام")
                users_data = []
                for email, info in st.session_state.user_credentials.items():
                    users_data.append({
                        "اسم المستخدم": info["name"],
                        "البريد الإلكتروني": email,
                        "كلمة المرور": info["password"],
                        "الدور واللاحية": "مدير عام 👑" if info["role"] == "General Manager" else "مدخل بيانات ✍️"
                    })
                st.table(pd.DataFrame(users_data))
