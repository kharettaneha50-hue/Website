"""
Image Forgery Detector - Backend (Flask)

Endpoints:
    GET  /            -> serves the frontend
    POST /api/analyze -> accepts an image, returns hashes, EXIF metadata, ELA and copy-move results
"""
import base64
import hashlib
import io
import os

from flask import Flask, jsonify, request, send_from_directory
import numpy as np
from PIL import Image, ImageChops, ImageDraw, ImageEnhance
from PIL.ExifTags import TAGS

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
FRONTEND_DIR = os.path.join(BASE_DIR, "..", "frontend")

ALLOWED_EXTENSIONS = {"jpg", "jpeg", "png", "bmp", "webp"}
MAX_UPLOAD_MB = 10

app = Flask(__name__, static_folder=FRONTEND_DIR, static_url_path="")
app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD_MB * 1024 * 1024


def allowed_file(filename: str) -> bool:
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS


def compute_hashes(data: bytes) -> dict:
    """File hashes are used in forensics to prove a file has not been altered."""
    return {
        "md5": hashlib.md5(data).hexdigest(),
        "sha1": hashlib.sha1(data).hexdigest(),
        "sha256": hashlib.sha256(data).hexdigest(),
    }


def extract_exif(img: Image.Image) -> dict:
    """Read EXIF metadata (camera, date, software, GPS presence)."""
    result = {}
    try:
        exif = img.getexif()
    except Exception:
        return result

    for tag_id, value in exif.items():
        tag = TAGS.get(tag_id, str(tag_id))
        if isinstance(value, bytes):
            continue
        result[tag] = str(value)[:200]

    # Camera details such as ExposureTime live in the Exif sub-IFD
    try:
        for tag_id, value in exif.get_ifd(0x8769).items():
            tag = TAGS.get(tag_id, str(tag_id))
            if not isinstance(value, bytes):
                result[tag] = str(value)[:200]
    except Exception:
        pass

    result["_has_gps"] = 0x8825 in exif
    return result


def error_level_analysis(img: Image.Image, quality: int = 90):
    """
    Error Level Analysis (ELA).
    The image is re-saved as JPEG at a known quality and compared with the
    original. Regions that were edited/pasted usually recompress differently,
    so they show up brighter in the difference image.

    Returns (ela_image, mean_error, max_error)
    """
    rgb = img.convert("RGB")

    buffer = io.BytesIO()
    rgb.save(buffer, "JPEG", quality=quality)
    buffer.seek(0)
    resaved = Image.open(buffer)

    diff = ImageChops.difference(rgb, resaved)

    extrema = diff.getextrema()  # [(min,max) per channel]
    max_diff = max(ch[1] for ch in extrema) or 1
    scale = 255.0 / max_diff
    ela = ImageEnhance.Brightness(diff).enhance(scale)

    # Mean error across the whole image (0-255)
    gray = diff.convert("L")
    histogram = gray.histogram()
    total = sum(histogram)
    mean_error = sum(i * c for i, c in enumerate(histogram)) / total if total else 0

    return ela, mean_error, max_diff


def verdict_from_ela(mean_error: float, max_error: int) -> dict:
    """
    Very simple heuristic. ELA is an indicator, not proof - always combine it
    with a visual check of the ELA image.
    """
    if max_error > 60 and mean_error > 4:
        level, text = "high", "Large inconsistencies in compression levels found. The image may have been edited."
    elif max_error > 35 or mean_error > 2.5:
        level, text = "medium", "Some compression differences found. Inspect the ELA image for bright patches."
    else:
        level, text = "low", "Compression looks fairly uniform. No obvious sign of editing."
    return {"level": level, "message": text}


def copy_move_detection(img: Image.Image, block=16, min_shift=24, min_matches=15):
    """
    Copy-Move Forgery Detection.
    A common forgery is to copy one region of an image and paste it somewhere
    else in the same image (to hide or duplicate an object).

    Method:
      1. Convert to grayscale and shrink large images (by a whole-number factor) for speed.
      2. Slide a block window over the image (every pixel, because a pasted
         region can land at any offset).
      3. Describe each block with a small 4x4 quantized signature.
      4. Blocks with the same signature far apart from each other are matches.
      5. Many matches that share the SAME shift (dx, dy) = likely copy-move.

    Returns (marked_image, match_count, shift or None)
    """
    rgb = img.convert("RGB")
    # Shrink big images by a whole-number factor (keeps copied pixels aligned)
    factor = max(1, -(-max(rgb.size) // 512))
    if factor > 1:
        rgb = rgb.reduce(factor)
    scale = 1.0 / factor

    marked = rgb.copy()
    gray = np.asarray(rgb.convert("L"), dtype=np.float32)
    h, w = gray.shape
    if h < block or w < block:
        return marked, 0, None

    # All block windows at once: shape (rows, cols, block, block)
    windows = np.lib.stride_tricks.sliding_window_view(gray, (block, block))
    rows, cols = windows.shape[:2]
    cell = block // 4
    small = windows.reshape(rows, cols, 4, cell, 4, cell).mean(axis=(3, 5))  # (rows, cols, 4, 4)
    stds = windows.std(axis=(2, 3))

    # Normalise each block (remove brightness, divide by contrast) so the
    # signature describes the block's *pattern* and is tolerant to JPEG noise.
    means = small.mean(axis=(2, 3), keepdims=True)
    spread = small.std(axis=(2, 3), keepdims=True) + 1e-6
    quantized = np.round((small - means) / spread * 1.2).astype(np.int8)

    signatures = {}
    for y in range(rows):
        for x in range(cols):
            if stds[y, x] < 4:  # skip flat areas (sky, walls) - too many false matches
                continue
            key = quantized[y, x].tobytes()
            signatures.setdefault(key, []).append((x, y))

    shifts = {}
    pairs = []
    for positions in signatures.values():
        if len(positions) < 2 or len(positions) > 12:
            continue
        for i in range(len(positions)):
            for j in range(i + 1, len(positions)):
                (x1, y1), (x2, y2) = positions[i], positions[j]
                dx, dy = x2 - x1, y2 - y1
                if dx < 0 or (dx == 0 and dy < 0):
                    dx, dy = -dx, -dy
                if (dx * dx + dy * dy) ** 0.5 < min_shift:
                    continue
                shifts[(dx, dy)] = shifts.get((dx, dy), 0) + 1
                pairs.append(((x1, y1), (x2, y2), (dx, dy)))

    if not shifts:
        return marked, 0, None

    best_shift, best_count = max(shifts.items(), key=lambda kv: kv[1])
    if best_count < min_matches:  # a few repeated patterns are not enough evidence
        return marked, 0, None

    draw = ImageDraw.Draw(marked, "RGBA")
    for (p1, p2, shift) in pairs:
        if shift == best_shift:
            for (x, y) in (p1, p2):
                draw.rectangle([x, y, x + block, y + block], fill=(255, 0, 0, 40))

    return marked, best_count, {"dx": int(best_shift[0] / scale), "dy": int(best_shift[1] / scale)}


def image_to_data_url(img: Image.Image) -> str:
    buf = io.BytesIO()
    img.save(buf, "PNG")
    return "data:image/png;base64," + base64.b64encode(buf.getvalue()).decode()


@app.route("/")
def index():
    return send_from_directory(FRONTEND_DIR, "index.html")


@app.route("/api/health")
def health():
    return jsonify({"status": "ok"})


@app.route("/api/analyze", methods=["POST"])
def analyze():
    if "image" not in request.files:
        return jsonify({"error": "No image uploaded."}), 400

    file = request.files["image"]
    if file.filename == "" or not allowed_file(file.filename):
        return jsonify({"error": "Please upload a JPG, PNG, BMP or WEBP image."}), 400

    data = file.read()

    try:
        img = Image.open(io.BytesIO(data))
        img.load()
    except Exception:
        return jsonify({"error": "File is not a valid image."}), 400

    exif = extract_exif(img)
    ela_img, mean_error, max_error = error_level_analysis(img)
    cm_img, cm_matches, cm_shift = copy_move_detection(img)

    # Flags that are useful for an investigator
    flags = []
    if cm_shift:
        flags.append(f"Copy-move forgery suspected: {cm_matches} duplicate blocks found with the same offset.")
    software = exif.get("Software")
    if software:
        flags.append(f"Image was processed by software: {software}")
    if not exif or (len(exif) == 1 and "_has_gps" in exif):
        flags.append("No EXIF metadata found (may be stripped, screenshot, or social media download).")
    if exif.get("_has_gps"):
        flags.append("GPS location data is embedded in this image.")

    return jsonify(
        {
            "filename": file.filename,
            "size_kb": round(len(data) / 1024, 2),
            "format": img.format,
            "dimensions": {"width": img.width, "height": img.height},
            "hashes": compute_hashes(data),
            "exif": {k: v for k, v in exif.items() if not k.startswith("_")},
            "flags": flags,
            "ela": {
                "image": image_to_data_url(ela_img),
                "mean_error": round(mean_error, 2),
                "max_error": int(max_error),
                "verdict": verdict_from_ela(mean_error, max_error),
            },
            "copy_move": {
                "image": image_to_data_url(cm_img),
                "matches": cm_matches,
                "shift": cm_shift,
                "detected": cm_shift is not None,
            },
        }
    )


@app.errorhandler(413)
def too_large(_):
    return jsonify({"error": f"File too large. Max size is {MAX_UPLOAD_MB} MB."}), 413


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port, debug=False)
