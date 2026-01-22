import time
import os
from sklearn.feature_extraction.text import CountVectorizer
from sklearn.naive_bayes import MultinomialNB
from sklearn.pipeline import make_pipeline

# Training Data (Benign vs Malicious)
good_queries = ["Math", "Physics", "Cyber Security", "John Doe", "Student ID"]
bad_queries = [
    "' OR '1'='1", "' OR 1=1 --", "UNION SELECT", 
    "DROP TABLE", "<script>", "admin' --"
]

X_train = good_queries + bad_queries
y_train = ["benign"] * len(good_queries) + ["malicious"] * len(bad_queries)

# Init Model
model = make_pipeline(CountVectorizer(), MultinomialNB())
model.fit(X_train, y_train)

print("[INFO] Model Loaded. Monitoring access.log...")

LOG_FILE = 'access.log'

def extract_payload(log_line):
    try:
        parts = log_line.split('|')
        if len(parts) >= 5:
            return parts[-1].strip()
    except: return None
    return None

# Real-time Log Monitor
try:
    if not os.path.exists(LOG_FILE): open(LOG_FILE, 'w').close()
    
    with open(LOG_FILE, 'r') as f:
        f.seek(0, 2) # Jump to end of file
        
        while True:
            line = f.readline()
            if not line:
                time.sleep(0.5)
                continue
            
            payload = extract_payload(line)
            if payload:
                prediction = model.predict([payload])[0]
                
                if prediction == 'malicious':
                    print(f"⚠️  [ALERT] SQL Injection Detected: {payload}")
                else:
                    print(f"✅ [SAFE] {payload}")

except KeyboardInterrupt:
    print("\n[INFO] Monitor Stopped.")