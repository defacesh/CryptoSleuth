````markdown
# 🔐 CryptoSleuth

**High‑performance CLI Cryptography Analysis & Decoding Station**  
_Built for CTF players, malware analysts, and anyone who needs to crack, decode, or identify mysterious strings in seconds._

![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![Code Style](https://img.shields.io/badge/code%20style-PEP%208-brightgreen)
![Rich](https://img.shields.io/badge/UI-Rich-purple)

---

## 📖 Vision

CryptoSleuth eliminates the guesswork when you encounter encoded data or password hashes. It combines **entropy‑based auto‑detection**, **multi‑format decoding**, and **high‑speed dictionary attacks** inside a beautiful, Rich‑powered terminal interface. Whether you're solving a CTF challenge or analyzing malware, CryptoSleuth gives you the answer – fast.

---

## 🚀 Features

- 🧠 **Automatic Type Detection**  
  Analyse any string and instantly see whether it’s Base64, Hex, Binary, ROT13, URL‑encoded, or a hash (MD5, SHA1, SHA256). Confidence levels (High/Medium/Low) are displayed in a coloured table.

- 🔓 **Multi‑Format Decoder**  
  Convert Base64 → plaintext, Hex → bytes, Binary → ASCII, URL‑encoded → readable, ROT13 → original text with a single flag.

- ⚡ **Dictionary Hash Cracker**  
  Crack MD5, SHA1, SHA256 (and more) hashes using a wordlist. Live progress bar shows attempts per second (H/s).

- 🎨 **Rich Terminal UI**  
  Professional ASCII banner, green success panels, red error panels, and smooth progress indicators thanks to the `rich` library.

- 🧵 **Memory Efficient**  
  Wordlists are read line‑by‑line via generators, keeping RAM usage minimal even with multi‑gigabyte files.

- 🛡️ **Graceful Interrupt Handling**  
  `Ctrl+C` cleanly terminates any operation.

---

## 🛠️ Installation

```bash
# Clone the repository
git clone [https://github.com/defacesh/CryptoSleuth.git](https://github.com/defacesh/CryptoSleuth.git)
cd CryptoSleuth

# Install dependencies
pip install -r requirements.txt
```
````

_Requires Python 3.10 or later._

---

## 📚 Usage

### Basic Syntax

```bash
python cryptosleuth.py (-i INPUT | -f FILE) [--auto] [--crack WORDLIST] [--hash-type TYPE]
```

| Flag               | Description                                                      |
| ------------------ | ---------------------------------------------------------------- |
| `-i`, `--input`    | Text to analyse / decode / crack                                 |
| `-f`, `--file`     | Read input from a file                                           |
| `--auto`           | Detect type → automatically decode                               |
| `--crack WORDLIST` | Enable dictionary attack using _WORDLIST_                        |
| `--hash-type TYPE` | Hash algorithm (e.g. `md5`, `sha256`). Auto‑detected if omitted. |

---

## 💡 Examples

### 1. Analyse an unknown string

```bash
python cryptosleuth.py -i "SGVsbG8gd29ybGQ="
```

**Output**

```text
  ______ _       _                 _____ _             _   _
 |  ____(_)     | |               / ____| |           | | | |
...
                     Analysis Results
┏━━━━━━━━━━┳━━━━━━━━━━━━┓
┃ Type     ┃ Confidence ┃
┡━━━━━━━━━━╇━━━━━━━━━━━━┩
│ Base64   │ High       │
└──────────┴────────────┘
```

### 2. Auto‑detect and decode

```bash
python cryptosleuth.py -i "SGVsbG8gd29ybGQ=" --auto
```

**Output** _(table as above, followed by)_

```text
╭─────────────────────────────────╮
│ Decoded with Base64:            │
│ Hello world                     │
╰─────────────────────────────────╯
```

### 3. Crack an MD5 hash

```bash
python cryptosleuth.py -i "5d41402abc4b2a76b9719d911017c592" \
  --crack rockyou.txt --hash-type md5
```

**Progress bar**

```text
⠋ Trying... 125000 words, 34012 H/s ━━━━━━━━━━━━ 125000 words
```

**Result**

```text
╭──────────────────────────────────────╮
│ Password found: hello                │
╰──────────────────────────────────────╯
```

### 4. Auto‑detect hash type and crack

```bash
python cryptosleuth.py -i "5d41402abc4b2a76b9719d911017c592" --crack rockyou.txt
```

_(The tool automatically identifies the string as an MD5 hash.)_

### 5. Read from a file

```bash
echo "U29tZSBzZWNyZXQ=" > encoded.txt
python cryptosleuth.py -f encoded.txt --auto
```

**Decoded:** `Some secret`

---

## 🧪 Supported Encodings & Hashes

| Category     | Types                           |
| ------------ | ------------------------------- |
| Encodings    | Base64, Hex, Binary, URL, ROT13 |
| Hash Formats | MD5, SHA1, SHA256               |

---

## 🏗️ Architecture

```text
CryptoSleuth
├── AnalyzerEngine   → entropy + regex detection
├── DecoderEngine    → decodes based on type
├── HashCracker      → dictionary attack with progress
└── CLI (argparse + rich)
```

All classes are fully type‑hinted and documented with Google‑style docstrings.

---

## 📦 Dependencies

- [`rich`](https://github.com/Textualize/rich) – beautiful terminal rendering

---

## 🤝 Contributing

Pull requests are welcome! For major changes, please open an issue first to discuss what you would like to change.

1. Fork the repository
2. Create your feature branch (`git checkout -b feature/AmazingFeature`)
3. Commit your changes (`git commit -m 'Add some AmazingFeature'`)
4. Push to the branch (`git push origin feature/AmazingFeature`)
5. Open a pull request

---

## 📄 License

MIT © 2026 [defacesh]

---

_Happy hunting!_ 🕵️

```

```
