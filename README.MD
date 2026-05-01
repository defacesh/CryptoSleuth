# 🔐 CryptoSleuth

**High-Performance CLI for Cryptography Analysis & Decoding**  
_Built for CTF players, malware analysts, and anyone who needs to crack, decode, or identify mysterious strings—fast._

![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![Code Style](https://img.shields.io/badge/code%20style-PEP%208-brightgreen)
![UI](https://img.shields.io/badge/UI-Rich-purple)

---

## 📖 Vision

CryptoSleuth removes the guesswork from encoded data and password hashes.  
It combines:

- **Entropy-based auto-detection**
- **Multi-format decoding**
- **High-speed dictionary attacks**

All inside a clean, Rich-powered terminal interface.

Whether you're solving a CTF challenge or analyzing malware—**you get answers fast.**

---

## 🚀 Features

### 🧠 Automatic Type Detection
- Detects Base64, Hex, Binary, ROT13, URL encoding, and hashes (MD5, SHA1, SHA256)
- Confidence levels: **High / Medium / Low**
- Clean, colorized output table

### 🔓 Multi-Format Decoder
- Base64 → plaintext  
- Hex → bytes  
- Binary → ASCII  
- URL → readable text  
- ROT13 → original string  

### ⚡ Dictionary Hash Cracker
- Supports MD5, SHA1, SHA256 (extensible)
- Wordlist-based attacks
- Live speed metrics (**H/s**) and progress bar

### 🎨 Rich Terminal UI
- Clean ASCII banner
- Styled success/error panels
- Smooth progress indicators via `rich`

### 🧵 Memory Efficient
- Streams wordlists line-by-line
- Handles multi-GB files without RAM issues

### 🛡️ Graceful Interrupt Handling
- `Ctrl+C` safely stops execution

---

## 🛠️ Installation

```bash
git clone https://github.com/defacesh/CryptoSleuth.git
cd CryptoSleuth
pip install -r requirements.txt
```

_Requires Python 3.10+_

---

## 📚 Usage

### Basic Command

```bash
python cryptosleuth.py (-i INPUT | -f FILE) [--auto] [--crack WORDLIST] [--hash-type TYPE]
```

### Options

| Flag               | Description                              |
|------------------|------------------------------------------|
| `-i`, `--input`   | Input string                             |
| `-f`, `--file`    | Read input from file                     |
| `--auto`          | Detect type and decode automatically     |
| `--crack`         | Enable dictionary attack                 |
| `--hash-type`     | Specify hash type (optional)             |

---

## 💡 Examples

### Analyse an unknown string

```bash
python cryptosleuth.py -i "SGVsbG8gd29ybGQ="
```

### Auto-detect and decode

```bash
python cryptosleuth.py -i "SGVsbG8gd29ybGQ=" --auto
```

**Output:**
```
Decoded with Base64:
Hello world
```

---

### Crack an MD5 hash

```bash
python cryptosleuth.py -i "5d41402abc4b2a76b9719d911017c592" \
  --crack rockyou.txt --hash-type md5
```

**Result:**
```
Password found: hello
```

---

### Auto-detect hash and crack

```bash
python cryptosleuth.py -i "5d41402abc4b2a76b9719d911017c592" --crack rockyou.txt
```

---

### Read from file

```bash
echo "U29tZSBzZWNyZXQ=" > encoded.txt
python cryptosleuth.py -f encoded.txt --auto
```

**Output:** `Some secret`

---

## 🧪 Supported Types

| Category     | Types                           |
|-------------|--------------------------------|
| Encodings   | Base64, Hex, Binary, URL, ROT13 |
| Hashes      | MD5, SHA1, SHA256               |

---

## 🏗️ Architecture

```
CryptoSleuth
├── AnalyzerEngine   → entropy + regex detection
├── DecoderEngine    → decoding logic
├── HashCracker      → dictionary attacks
└── CLI              → argparse + rich
```

- Fully type-hinted  
- Google-style docstrings  

---

## 📦 Dependencies

- [`rich`](https://github.com/Textualize/rich)

---

## 🤝 Contributing

1. Fork the repo  
2. Create a branch (`feature/your-feature`)  
3. Commit changes  
4. Push and open a PR  

---

## 📄 License

MIT © 2026 defacesh

---

**Happy hunting** 🕵️
