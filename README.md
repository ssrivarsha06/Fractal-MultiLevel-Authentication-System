# Fractal Multi-Level Authentication System 

A secure, research-oriented multi-layer authentication system built using **fractal geometry, behavioral anomaly detection, and IP-based risk intelligence**.

This project demonstrates an adaptive authentication framework integrating mathematical entropy, contextual risk evaluation, and privilege-based access control.

---

## 🔐 Authentication Architecture

The system implements five security levels:

### Level 1 – Credential Verification

Traditional username and password authentication.

### Level 2 – Fractal Knowledge Verification

User-specific fractal parameters (coordinate + depth) generate deterministic authentication signatures.

### Level 3 – Behavioral Analysis

User interaction timing is analyzed using anomaly detection to verify behavioral consistency.

### Level 4 – IP Risk Intelligence

Login context (IP / device simulation) adjusts authentication strictness dynamically.

### Level 5 – Adaptive Privilege Control

Access rights are granted based on computed trust score.

---

## 🧠 Core Concepts Used

* Fractal entropy modeling (Mandelbrot/Julia-style parameter logic)
* Behavioral biometrics
* Isolation Forest anomaly detection
* Risk-adaptive authentication
* Multi-level access control

---

## 🛠 Technology Stack

* Python 3.10+
* Flask
* SQLite
* NumPy
* Scikit-learn

---

## 📂 Project Structure

```
fractal_auth_v2/
│
├── app.py
├── auth_engine.py
├── database.py
├── engine/
│   ├── fractal_renderer.py
│   ├── behavioral_analyzer.py
│   └── ip_intelligence.py
│
├── templates/
├── data/
├── requirements.txt
└── README.md
```

---

## ⚠ Important: SQLite Data Folder

The application uses SQLite for persistent storage.

SQLite **cannot create a database file if the parent directory does not exist**.

The repository includes a `data/` folder to prevent this issue.

If you encounter:

```
sqlite3.OperationalError: unable to open database file
```

Ensure the folder exists:

```
mkdir data
```

---

## 🚀 How To Run

### 1. Clone the Repository

```
git clone https://github.com/YOUR_USERNAME/Fractal-MultiLevel-Authentication-System.git
cd Fractal-MultiLevel-Authentication-System
```

---

### 2. Create Virtual Environment

Windows:

```
python -m venv venv
venv\Scripts\activate
```

Mac/Linux:

```
python3 -m venv venv
source venv/bin/activate
```

---

### 3. Install Dependencies

```
pip install -r requirements.txt
```

---

### 4. Ensure Data Folder Exists

If missing:

```
mkdir data
```

---

### 5. Run Application

```
python app.py
```

Expected output:

```
Running on http://127.0.0.1:5000
```

Open browser:

```
http://127.0.0.1:5000
```

---

## 🧪 Demo Flow

1. Register user
2. Login with credentials
3. Complete fractal verification
4. Behavioral analysis executed
5. Risk evaluated
6. Access granted based on trust score

---

## 📊 Trust Score Logic

Trust score is computed from:

* Fractal verification accuracy
* Behavioral anomaly score
* IP risk level

Access privileges depend on final computed score.

---

## 🎓 Academic Relevance

This project demonstrates:

* Multi-layer authentication design
* Mathematical entropy application in security
* Behavioral biometric modeling
* Adaptive access control
* Secure backend architecture

Suitable for academic research, cybersecurity demonstrations, and authentication system studies.

---

## 📌 Future Improvements

* Automatic creation of data directory in database initialization
* Replace SQLite with PostgreSQL for scalability
* Deploy on cloud environment
* Add real IP intelligence integration

---

## 👩‍💻 Author

Srivarsha

---

