# cryptosleuth.py
"""
CryptoSleuth: High‑performance CLI Cryptography Analysis & Decoding Station.
Designed for CTF players and malware analysts.
"""

import argparse
import base64
import codecs
import hashlib
import math
import re
import sys
import time
import urllib.parse
from typing import Any, Dict, List, Optional

from rich.console import Console
from rich.panel import Panel
from rich.progress import (
    BarColumn,
    Progress,
    SpinnerColumn,
    TextColumn,
)
from rich.table import Table

# ---------------------------------------------------------------------------
# ASCII Banner
# ---------------------------------------------------------------------------
BANNER = r"""
   _____                  _        _____ _            _   _     
  / ____|                | |      / ____| |          | | | |    
 | |     _ __ _   _ _ __ | |_ ___| (___ | | ___ _   _| |_| |__  
 | |    | '__| | | | '_ \| __/ _ \\___ \| |/ _ \ | | | __| '_ \ 
 | |____| |  | |_| | |_) | || (_) |___) | |  __/ |_| | |_| | | |
  \_____|_|   \__, | .__/ \__\___/_____/|_|\___|\__,_|\__|_| |_|
               __/ | |                                          
              |___/|_|                                          
"""


# ---------------------------------------------------------------------------
# Analyzer Engine
# ---------------------------------------------------------------------------
class AnalyzerEngine:
    """Detects the type of an encoded/hashed string using entropy and regex."""

    @staticmethod
    def calculate_entropy(data: str) -> float:
        """Compute Shannon entropy of the input string (byte‑wise)."""
        if not data:
            return 0.0
        try:
            byte_data = data.encode("latin-1")
        except UnicodeEncodeError:
            byte_data = data.encode("utf-8", errors="replace")
        counter: Dict[int, int] = {}
        for b in byte_data:
            counter[b] = counter.get(b, 0) + 1
        length = len(byte_data)
        entropy = 0.0
        for count in counter.values():
            prob = count / length
            entropy -= prob * math.log2(prob)
        return entropy

    @staticmethod
    def analyze(data: str) -> List[Dict[str, str]]:
        """Analyse the input and return a list of possible types with confidence."""
        if not data:
            return []

        data = data.strip()
        entropy = AnalyzerEngine.calculate_entropy(data)
        results: List[Dict[str, str]] = []

        if re.fullmatch(r"[01]+", data):
            results.append({"type": "Binary", "confidence": "High"})

        if re.fullmatch(r"[0-9a-fA-F]+", data):
            length = len(data)
            if length == 32:
                results.append({"type": "MD5", "confidence": "High"})
                results.append({"type": "Hex", "confidence": "Medium"})
            elif length == 40:
                results.append({"type": "SHA1", "confidence": "High"})
                results.append({"type": "Hex", "confidence": "Medium"})
            elif length == 64:
                results.append({"type": "SHA256", "confidence": "High"})
                results.append({"type": "Hex", "confidence": "Medium"})
            else:
                if length % 2 == 0:
                    results.append({"type": "Hex", "confidence": "High"})
                else:
                    results.append({"type": "Hex", "confidence": "Low"})

        if re.fullmatch(r"[A-Za-z0-9+/]*={0,2}", data) and len(data) % 4 == 0:
            conf = "High" if entropy > 4.5 else "Medium"
            results.append({"type": "Base64", "confidence": conf})

        if re.search(r"%[0-9a-fA-F]{2}", data):
            checks = re.sub(r"%[0-9a-fA-F]{2}", "", data)
            if re.fullmatch(r"[a-zA-Z0-9\-_.~]*", checks):
                results.append({"type": "URL-encoded", "confidence": "High"})
            else:
                results.append({"type": "URL-encoded", "confidence": "Medium"})

        if re.fullmatch(r"[A-Za-z ]+", data):
            conf = "Medium" if 3.5 < entropy < 5.0 else "Low"
            results.append({"type": "ROT13", "confidence": conf})

        order = {"High": 3, "Medium": 2, "Low": 1}
        results.sort(key=lambda x: order.get(x["confidence"], 0), reverse=True)
        return results


# ---------------------------------------------------------------------------
# Decoder Engine
# ---------------------------------------------------------------------------
class DecoderEngine:
    """Decodes data using a specified encoding scheme."""

    @staticmethod
    def decode(data: str, encoding: str) -> str:
        """Decode input according to the encoding type."""
        encoding_lower = encoding.lower()
        if encoding_lower == "base64":
            missing_padding = len(data) % 4
            if missing_padding:
                data += "=" * (4 - missing_padding)
            raw = base64.b64decode(data, validate=True)
            return raw.decode("utf-8", errors="strict")

        elif encoding_lower == "hex":
            raw = bytes.fromhex(data)
            return raw.decode("utf-8", errors="strict")

        elif encoding_lower == "binary":
            padded = data.zfill((len(data) + 7) // 8 * 8)
            raw = int(padded, 2).to_bytes(len(padded) // 8, byteorder="big")
            return raw.decode("utf-8", errors="strict")

        elif encoding_lower == "url-encoded":
            return urllib.parse.unquote(data)

        elif encoding_lower == "rot13":
            return codecs.decode(data, "rot_13")

        else:
            raise ValueError(f"Unsupported encoding: {encoding}")


# ---------------------------------------------------------------------------
# Hash Cracker
# ---------------------------------------------------------------------------
class HashCracker:
    """Performs dictionary attacks against a given hash."""

    @staticmethod
    def crack(
        hash_str: str, wordlist_path: str, hash_type: str
    ) -> Optional[str]:
        """Try to find the plaintext matching the hash."""
        try:
            hash_func = getattr(hashlib, hash_type, None)
        except AttributeError:
            raise ValueError(f"Unsupported hash type: {hash_type}")
        if hash_func is None:
            raise ValueError(f"Unsupported hash type: {hash_type}")

        target = hash_str.lower().strip()
        console = Console()
        total = 0
        start_time = time.time()

        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            TextColumn("{task.completed} words"),
            console=console,
            transient=False,
        ) as progress:
            task = progress.add_task("[cyan]Starting dictionary attack...", total=None)

            try:
                with open(wordlist_path, "r", encoding="utf-8", errors="ignore") as f:
                    for line in f:
                        word = line.strip()
                        if not word:
                            continue
                        total += 1
                        
                        h = hash_func(word.encode()).hexdigest()
                        if h == target:
                            progress.update(
                                task,
                                advance=1,
                                description=f"[green]Found after {total} attempts![/]",
                            )
                            return word

                        if total % 1000 == 0:
                            elapsed = time.time() - start_time
                            rate = total / elapsed if elapsed > 0 else 0
                            progress.update(
                                task,
                                advance=1000,
                                description=(
                                    f"[cyan]Trying... {total} words, "
                                    f"{rate:.0f} H/s[/]"
                                ),
                            )
                
                remainder = total % 1000
                if remainder:
                    progress.update(task, advance=remainder)
                    
            except FileNotFoundError:
                raise
        return None


# ---------------------------------------------------------------------------
# Main CLI
# ---------------------------------------------------------------------------
def main() -> None:
    """Entry point for CryptoSleuth."""
    parser = argparse.ArgumentParser(
        description="CryptoSleuth – Cryptography Analysis & Decoding Station"
    )
    input_group = parser.add_mutually_exclusive_group(required=True)
    input_group.add_argument("-i", "--input", help="Encrypted/encoded text or hash")
    input_group.add_argument("-f", "--file", help="File containing the data")
    parser.add_argument(
        "--auto",
        action="store_true",
        help="Automatically detect type and attempt decoding",
    )
    parser.add_argument("--crack", metavar="WORDLIST", help="Dictionary attack mode")
    parser.add_argument(
        "--hash-type",
        help="Hash type for cracking (md5, sha1, sha256). If omitted, auto-detected.",
    )

    args = parser.parse_args()
    console = Console()

    console.print(Panel.fit(BANNER, style="bold cyan"), justify="center")

    input_text: str = ""
    if args.input:
        input_text = args.input
    else:
        try:
            with open(args.file, "r", encoding="utf-8") as f:
                input_text = f.read().strip()
        except Exception as e:
            console.print(Panel(f"Error reading file: {e}", style="bold red"))
            sys.exit(1)

    if not input_text:
        console.print(Panel("No input data provided.", style="bold red"))
        sys.exit(1)

    if args.crack:
        wordlist = args.crack
        hash_type = args.hash_type
        if not hash_type:
            analyses = AnalyzerEngine.analyze(input_text)
            hash_type_candidates = {"MD5": "md5", "SHA1": "sha1", "SHA256": "sha256"}
            for res in analyses:
                if res["type"] in hash_type_candidates:
                    hash_type = hash_type_candidates[res["type"]]
                    break
            if not hash_type:
                console.print(
                    Panel(
                        "Cannot determine hash type automatically. "
                        "Use --hash-type to specify.",
                        style="bold red",
                    )
                )
                sys.exit(1)
        cracker = HashCracker()
        try:
            result = cracker.crack(input_text, wordlist, hash_type)
            if result:
                console.print(
                    Panel(
                        f"Password found: [bold green]{result}[/]", style="green"
                    )
                )
            else:
                console.print(
                    Panel(
                        "Password not found in the given wordlist.",
                        style="bold yellow",
                    )
                )
        except FileNotFoundError:
            console.print(
                Panel(
                    f"Wordlist file not found: {wordlist}", style="bold red"
                )
            )
        except KeyboardInterrupt:
            console.print("\n[yellow]Cracking interrupted by user.[/]")
        sys.exit(0)

    analyses = AnalyzerEngine.analyze(input_text)

    table = Table(title="Analysis Results", header_style="bold magenta")
    table.add_column("Type", style="cyan", no_wrap=True)
    table.add_column("Confidence", style="bold")
    for res in analyses:
        conf = res["confidence"]
        if conf == "High":
            conf_styled = f"[green]{conf}[/]"
        elif conf == "Medium":
            conf_styled = f"[yellow]{conf}[/]"
        else:
            conf_styled = f"[red]{conf}[/]"
        table.add_row(res["type"], conf_styled)
    console.print(table)

    if args.auto:
        decoded_something = False
        for res in analyses:
            enc = res["type"]
            if enc in ("MD5", "SHA1", "SHA256"):
                continue
            try:
                decoded = DecoderEngine.decode(input_text, enc)
                # Only display valid, non-empty results
                if decoded and decoded.strip():
                    console.print(
                        Panel(
                            f"Decoded with {enc}:\n[bold green]{decoded}[/]",
                            style="green",
                        )
                    )
                    decoded_something = True
            except Exception:
                # Silently pass to avoid polluting the terminal with decode errors
                pass
                
        if not decoded_something:
             console.print(
                 Panel(
                     "Could not extract meaningful plaintext from the input.", 
                     style="bold yellow"
                 )
             )


if __name__ == "__main__":
    main()