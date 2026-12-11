from flask import Flask, render_template, request, jsonify
import joblib
import pandas as pd
import re
from urllib.parse import urlparse
import sys
import sqlite3
import os

app = Flask(__name__)

# --- 1. KONFIGURASI PATH ABSOLUT (Penting untuk Hosting) ---
BASE_DIR = os.path.abspath(os.path.dirname(__file__))
DB_PATH = os.path.join(BASE_DIR, 'scan_history.db')
MODEL_PATH = os.path.join(BASE_DIR, 'model_deteksi_phishing.pkl')
COLUMNS_PATH = os.path.join(BASE_DIR, 'model_columns.pkl')

# Keamanan Secret Key
app.secret_key = os.environ.get('SECRET_KEY', 'shield_ai_secret_123')

# --- 2. DATABASE SETUP ---
def init_db():
    try:
        conn = sqlite3.connect(DB_PATH)
        c = conn.cursor()
        # Membuat tabel jika belum ada
        c.execute('''CREATE TABLE IF NOT EXISTS history 
                     (id INTEGER PRIMARY KEY AUTOINCREMENT, 
                      url TEXT, result TEXT, confidence TEXT, date TIMESTAMP DEFAULT CURRENT_TIMESTAMP)''')
        conn.commit()
        conn.close()
    except Exception as e:
        print(f"Error Database Init: {e}")

init_db()

# --- 3. MODEL LOADING ---
try:
    model = joblib.load(MODEL_PATH)
    model_columns = joblib.load(COLUMNS_PATH)
    print("Model & Columns berhasil dimuat.")
except Exception as e:
    print(f"Gagal memuat model: {e}")
    sys.exit(1)

# --- 4. FEATURE EXTRACTION ---
def extract_features(url):
    parsed_url = urlparse(url)
    hostname = parsed_url.netloc
    
    # Ekstraksi fitur yang sesuai dengan data training model
    features = {
        'length_url': len(url),
        'length_hostname': len(hostname),
        'nb_dots': url.count('.'),
        'nb_hyphens': url.count('-'),
        'nb_at': url.count('@'),
        'nb_slash': url.count('/'),
        'nb_www': 1 if 'www' in hostname.lower() else 0,
        'https_token': 1 if parsed_url.scheme == 'https' else 0,
        'ratio_digits_url': sum(c.isdigit() for c in url) / len(url) if len(url) > 0 else 0,
        'ratio_digits_host': sum(c.isdigit() for c in hostname) / len(hostname) if len(hostname) > 0 else 0,
        'ip': 1 if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", hostname) else 0,
        'prefix_suffix': 1 if '-' in hostname else 0,
        'nb_subdomains': hostname.count('.') - (1 if 'www' in hostname else 0),
    }
    
    # Menyamakan kolom dengan model_columns.pkl
    df = pd.DataFrame(0, index=[0], columns=model_columns)
    for col, val in features.items():
        if col in df.columns:
            df[col] = val
    return df

# --- 5. LOGIKA ANALISIS ---
def analyze_url(url):
    # Whitelist untuk domain populer (Pasti Aman)
    whitelist = ['google.com', 'facebook.com', 'instagram.com', 'wikipedia.org', 'youtube.com', 'microsoft.com']
    hostname = urlparse(url).netloc.lower()
    
    if any(domain in hostname for domain in whitelist):
        return "Aman", 1.0

    features = extract_features(url)
    prob = model.predict_proba(features)
    phishing_prob = prob[0][1]
    
    if phishing_prob > 0.5:
        return "Phishing", phishing_prob
    else:
        return "Aman", prob[0][0]

# --- 6. ROUTES ---

@app.route('/')
def home():
    return render_template('index.html')

@app.route('/predict', methods=['POST'])
def predict():
    data = request.json
    url = data.get('url')
    
    if not url:
        return jsonify({'error': 'URL tidak boleh kosong'}), 400
    
    # Normalisasi URL (tambahkan http jika tidak ada)
    if not url.startswith(('http://', 'https://')):
        url = 'http://' + url

    result, confidence = analyze_url(url)
    conf_str = f"{confidence*100:.1f}%"

    # Simpan ke Database
    try:
        conn = sqlite3.connect(DB_PATH)
        c = conn.cursor()
        c.execute("INSERT INTO history (url, result, confidence) VALUES (?, ?, ?)", 
                  (url, result, conf_str))
        conn.commit()
        conn.close()
    except Exception as e:
        print(f"Gagal simpan ke database: {e}")
    
    return jsonify({
        'status': result,
        'confidence': conf_str
    })

@app.route('/get_stats')
def get_stats():
    try:
        conn = sqlite3.connect(DB_PATH)
        # Ambil 5 riwayat terakhir
        df_history = pd.read_sql_query("SELECT url, result, confidence, date FROM history ORDER BY id DESC LIMIT 5", conn)
        
        # Hitung total scan dan phishing
        total_scan = pd.read_sql_query("SELECT COUNT(*) as total FROM history", conn).iloc[0]['total']
        total_phishing = pd.read_sql_query("SELECT COUNT(*) as total FROM history WHERE result='Phishing'", conn).iloc[0]['total']
        
        conn.close()
        
        return jsonify({
            'history': df_history.to_dict(orient='records'),
            'total_scan': int(total_scan),
            'total_phishing': int(total_phishing)
        })
    except Exception as e:
        print(f"Error Get Stats: {e}")
        return jsonify({'error': 'Gagal mengambil data statistik'}), 500

# --- 7. RUN APP ---
if __name__ == '__main__':
    # Di laptop (Lokal) gunakan debug=True
    # Saat di server, jalankan lewat Gunicorn (app:app)
    app.run(debug=True)