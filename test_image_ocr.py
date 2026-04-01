"""
test_image_ocr.py
-----------------
Tests the full image → OCR → security_callback pipeline:
  1. Creates a synthetic PIL image containing sensitive text (credit-card number)
  2. Runs pytesseract OCR on it
  3. Passes the result to security_callback and prints the decision

Run: python test_image_ocr.py
"""

import sys
import os

# ── Django env (needed by security_callback → PolicyEngine)
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "myproject.settings")
try:
    import django
    django.setup()
    print("✅ Django ready")
except Exception as e:
    print(f"⚠️  Django setup skipped: {e}")

# ── PIL / pytesseract
try:
    from PIL import Image, ImageDraw, ImageFont
    import pytesseract
    pytesseract.pytesseract.tesseract_cmd = r"C:\Program Files\Tesseract-OCR\tesseract.exe"
except ImportError as e:
    print(f"❌ Missing dependency: {e}")
    sys.exit(1)

import io
from security_callback import security_callback

# ──────────────────────────────────────────────────────────────
# Helpers
# ──────────────────────────────────────────────────────────────

IMAGE_MAX_BYTES  = 10 * 1024 * 1024   # 10 MB
IMAGE_MAX_PIXELS = 4000 * 4000        # 16 MP

def make_test_image(text: str, size=(600, 200)) -> Image.Image:
    """Creates a white image with black text — simulates a screenshot."""
    img  = Image.new("RGB", size, color=(255, 255, 255))
    draw = ImageDraw.Draw(img)
    try:
        # Use a system font if available, fall back to default
        font = ImageFont.truetype("arial.ttf", 24)
    except Exception:
        font = ImageFont.load_default()
    draw.text((20, 70), text, fill=(0, 0, 0), font=font)
    return img


def check_size_limits(image: Image.Image) -> tuple[bool, str]:
    """Returns (ok, reason). Mirrors the logic in clipboard_monitor.py."""
    w, h = image.size
    if w * h > IMAGE_MAX_PIXELS:
        return False, f"Too many pixels: {w}×{h} = {w*h:,} > {IMAGE_MAX_PIXELS:,}"

    with io.BytesIO() as buf:
        image.save(buf, format="PNG")
        byte_size = buf.tell()

    if byte_size > IMAGE_MAX_BYTES:
        return False, f"Too many bytes: {byte_size/1024/1024:.1f} MB > {IMAGE_MAX_BYTES/1024/1024:.0f} MB"

    return True, f"{w}×{h} px, ~{byte_size/1024:.0f} KB — within limits"


def run_ocr(image: Image.Image) -> str | None:
    try:
        text = pytesseract.image_to_string(image, timeout=10).strip()
        return text if text else None
    except RuntimeError as e:
        print(f"❌ OCR timed out: {e}")
        return None


# ──────────────────────────────────────────────────────────────
# Test cases
# ──────────────────────────────────────────────────────────────

TESTS = [
    {
        "name": "Credit card number in image",
        "text": "Card: 4111111111111111  CVV: 737",
        "source_app": "Screenshot",
    },
    {
        "name": "PAN card number in image",
        "text": "PAN: ABCPE1234F  (Income Tax Department)",
        "source_app": "Scanner App",
    },
    {
        "name": "Benign text — should be ALLOWED",
        "text": "Meeting at 3pm in conference room B",
        "source_app": "Outlook",
    },
    {
        "name": "Oversized image (>16 MP) — should be skipped",
        "text": "Secret: AKIAIOSFODNN7EXAMPLE",
        "source_app": "Browser",
        "size": (5000, 4000),   # 20 MP → exceeds limit
    },
]

SEPARATOR = "─" * 62

def run_tests():
    print(f"\n{'='*62}")
    print("  🖼️  IMAGE OCR → SECURITY CALLBACK — PIPELINE TEST")
    print(f"{'='*62}\n")

    for i, tc in enumerate(TESTS, 1):
        name   = tc["name"]
        text   = tc["text"]
        source = tc["source_app"]
        size   = tc.get("size", (600, 200))

        print(f"Test {i}: {name}")
        print(SEPARATOR)

        # 1. Create image
        image = make_test_image(text, size=size)
        print(f"  📐 Image size : {image.size[0]}×{image.size[1]} px")

        # 2. Size check
        ok, reason = check_size_limits(image)
        print(f"  📏 Size check : {'✅ PASS' if ok else '⛔ SKIP'} — {reason}")
        if not ok:
            print(f"  ➡️  Result    : Image skipped (too large) — no analysis\n")
            continue

        # 3. OCR
        ocr_text = run_ocr(image)
        if not ocr_text:
            print(f"  🔤 OCR       : No text extracted — nothing to analyse\n")
            continue
        print(f"  🔤 OCR text  : {repr(ocr_text[:80])}")

        # 4. security_callback
        result = security_callback(ocr_text, source, "Unknown")
        action   = result["action_status"]
        severity = result["severity_score"]
        summary  = result["summary"]

        icon = "🚫" if action == "BLOCKED" else "✅"
        print(f"  {icon} Action     : {action}")
        print(f"  📊 Severity  : {severity*100:.0f}%")
        print(f"  📝 Summary   : {summary}")
        print()

    print(f"{'='*62}")
    print("  ✅ Pipeline test complete")
    print(f"{'='*62}\n")

if __name__ == "__main__":
    run_tests()
