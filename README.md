# 🔐 Password Strength Checker (Python + Tkinter)

A cybersecurity-focused **Password Strength Analyzer** built using Python.  
It evaluates password strength using **entropy**, **pattern detection**, **dictionary checks**, and provides **real-time feedback** through a clean Tkinter GUI.

This project is perfect for beginners learning cybersecurity and Python fundamentals.

---

## 🚀 Features

### ✅ **Security Checks**
- **Entropy calculation** (measures password randomness)
- **Common password detection** (via dictionary list)
- **Sequential pattern detection** (`1234`, `abcd`, `qwerty`)
- **Repeated substring detection** (`abcabc`, `1212`)
- **Dictionary-word detection** (`password`, `admin`, `user`)
- **Character class analysis** (uppercase, lowercase, digits, symbols)

---

### 🎨 **Tkinter GUI**
- Live strength meter (progress bar)
- Suggestions displayed in real-time
- Debug mode (shows penalties & metadata)
- Show/hide password toggle
- Passphrase generator (4-word secure phrase)

---

## 📸 Screenshots (Add Here)
> You can add screenshots by dragging images into this GitHub file editor.

Examples:
- GUI Window  
- Analyze Result  
- Debug Popup  

---

## 🧠 How It Works

The program calculates:
1. **Raw entropy** based on character set and length  
2. Applies **penalties** for unsafe patterns:
   - Sequential characters  
   - Repeating character sequences  
   - Dictionary substrings  
   - Digits-only passwords  
   - Single-character repetition  

3. Produces:
   - Final entropy  
   - Strength rating (`Very Weak → Very Strong`)  
   - Detailed suggestions for improvement  

---

## 🗂 Folder Structure
Password-strength-checker/
├── pw_gui.py # Tkinter GUI version
├── pw_strength.py # Core logic (CLI version)
├── common_passwords.txt # Dictionary file of weak passwords
└── README.md # Documentation


## 🏃 How to Run

### **1. Install Python (3.8+)**
https://www.python.org/downloads/

Make sure to check:
- ✔ Add to PATH  
- ✔ Install Tcl/Tk (included automatically)

### **2. Install Requirements**
No external libraries needed — Tkinter is built-in.

### **3. Run the GUI**
```bash
python pw_gui.py

Feel free to explore the code. This project helped me understand basic password security and Python GUI concepts.

