import streamlit as st
import pandas as pd
import re
import numpy as np

st.set_page_config(page_title="نظام الذكاء الإغاثي الموحد", layout="wide", page_icon="📊")

# 1. دالة التحقق من الهوية (Luhn Algorithm)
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

# 2. تنظيف وتوحيد أرقام الهواتف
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

# 3. حساب الهشاشة والتصنيف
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

# تهيئة قاعدة البيانات في جلسة المستخدم
if 'db' not in st.session_state:
    st.session_state.db = pd.DataFrame(columns=[
        'id_number', 'name', 'phone', 'standardized_phone', 
        'vulnerable_breadwinner', 'critical_health_cases', 
        'has_fragile_age_groups', 'shelter_type', 
        'days_since_last_aid', 'vulnerability_score', 'category', 'triggers'
    ])

st.title("🇵🇸 نظام الذكاء الإغاثي الموحد - قطاع غزة")
st.markdown("### منصة إدارة المستفيدين الذكية وتقييم الهشاشة ومنع تكرار المساعدات")

tab1, tab2, tab3 = st.tabs(["📊 لوحة المؤشرات الحية", "📥 بوابة معالجة الملفات (Bulk)", "✍️ إدخال حالة فردية"])

with tab1:
    st.subheader("مؤشرات الأداء الرئيسية")
    db_df = st.session_state.db
    if db_df.empty:
        st.info("قاعدة البيانات فارغة حالياً. يرجى إدخال بيانات أو رفع ملفات في التبويبات الأخرى.")
    else:
        col1, col2, col3, col4 = st.columns(4)
        total_families = len(db_df)
        families_in_tents = len(db_df[db_df['shelter_type'].isin(['خيمة', 'عراء', 'خيمة قماشية'])])
        vulnerable_bw = len(db_df[db_df['vulnerable_breadwinner'] == True])
        covered = len(db_df[db_df['days_since_last_aid'].astype(int) <= 30])
        
        col1.metric("إجمالي الأسر الفريدة", f"{total_families}")
        col2.metric("نسبة التواجد بالخيام", f"{(families_in_tents/total_families)*100:.1f}%")
        col3.metric("نسبة معيل هش", f"{(vulnerable_bw/total_families)*100:.1f}%")
        col4.metric("معدل التغطية الصافي", f"{(covered/total_families)*100:.1f}%")
        
        st.markdown("--- Concepts & Detailed Register")
        st.dataframe(db_df[['id_number', 'name', 'standardized_phone', 'vulnerability_score', 'category', 'triggers']])

with tab2:
    st.subheader("رفع كشف مساعدات جماعي")
    uploaded_file = st.file_uploader("قم برفع ملف Excel أو CSV للكشف الميداني", type=['csv', 'xlsx'])
    if uploaded_file is not None:
        try:
            if uploaded_file.name.endswith('.csv'):
                df = pd.read_csv(uploaded_file)
            else:
                df = pd.read_excel(uploaded_file)
            
            # توحيد أسماء الأعمدة لتتناسب مع النظام
            required_cols = ['id_number', 'name', 'phone', 'vulnerable_breadwinner', 'critical_health_cases', 'has_fragile_age_groups', 'shelter_type', 'days_since_last_aid']
            st.write("معاينة الملف المرفوع:")
            st.dataframe(df.head(3))
            
            if st.button("بدء معالجة ودمج الكشف"):
                accepted = []
                rejected = []
                for _, row in df.iterrows():
                    rec = row.to_dict()
                    # فحص دقة البيانات
                    if not validate_palestinian_id(rec.get("id_number", "")):
                        rec["rejection_reason"] = "رقم هوية غير صالح (Luhn Error)"
                        rejected.append(rec)
                        continue
                    
                    rec["standardized_phone"] = standardize_phone(rec.get("phone", ""))
                    score, cat, trig = calculate_vulnerability_score(rec)
                    rec["vulnerability_score"] = score
                    rec["category"] = cat
                    rec["triggers"] = trig
                    accepted.append(rec)
                
                if accepted:
                    df_acc = pd.DataFrame(accepted)
                    st.session_state.db = pd.concat([st.session_state.db, df_acc]).drop_duplicates(subset=['id_number'], keep='last').reset_index(drop=True)
                    st.success(f"تم بنجاح دمج وتحديث {len(df_acc)} سجلات في قاعدة البيانات الموحدة!")
                if rejected:
                    st.warning(f"تم استبعاد {len(rejected)} سجلات لعدم مطابقة الشروط.")
                    st.dataframe(pd.DataFrame(rejected)[['id_number', 'name', 'rejection_reason']])
        except Exception as e:
            st.error(f"حدث خطأ أثناء المعالجة: {e}")

with tab3:
    st.subheader("إدخال وتحديث مستفيد بشكل فردي")
    with st.form("household_form"):
        id_num = st.text_input("رقم الهوية الفلسطينية (9 خانات)")
        name = st.text_input("اسم رب الأسرة رباعي")
        phone = st.text_input("رقم الجوال")
        v_bw = st.checkbox("هل المعيل هش؟ (أرملة / مطلقة / مسن / مصاب عاجز)")
        c_health = st.checkbox("وجود حالات صحية حرجة أو إعاقات في الأسرة")
        f_age = st.checkbox("وجود رضع (أقل من سنتين) أو كبار سن (أعلى من 65)")
        shelter = st.selectbox("نوع المأوى الحالي", ["خيمة", "عراء", "شقة مستأجرة", "مستضاف لدى أقارب", "مركز إيواء"])
        days_aid = st.number_input("عدد الأيام منذ آخر مساعدة مستلمة", min_value=0, value=0)
        
        submit = st.form_submit_button("حفظ وتحديث السجل")
        if submit:
            if not validate_palestinian_id(id_num):
                st.error("فشل الحفظ: رقم الهوية غير صحيح رياضياً! يرجى التحقق.")
            elif not name:
                st.error("فشل الحفظ: يرجى كتابة الاسم.")
            else:
                record = {
                    'id_number': id_num,
                    'name': name,
                    'phone': phone,
                    'standardized_phone': standardize_phone(phone),
                    'vulnerable_breadwinner': v_bw,
                    'critical_health_cases': c_health,
                    'has_fragile_age_groups': f_age,
                    'shelter_type': shelter,
                    'days_since_last_aid': days_aid
                }
                score, cat, trig = calculate_vulnerability_score(record)
                record['vulnerability_score'] = score
                record['category'] = cat
                record['triggers'] = trig
                
                # دمج في قاعدة البيانات
                st.session_state.db = pd.concat([st.session_state.db, pd.DataFrame([record])]).drop_duplicates(subset=['id_number'], keep='last').reset_index(drop=True)
                st.success(f"تم حفظ وتصنيف المستفيد بنجاح! الفئة المستحقة: {cat}")
