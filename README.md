# 🔍 Image Forgery Detector

A web application that detects **image forgery** (editing, splicing and copy-move) using digital forensic techniques. Built as part of the *AI for Forensic Science (UG) - Intermediate* course.

## What it does

| Feature | Description |
|---|---|
| **File hashing** | Calculates MD5, SHA-1 and SHA-256 so the integrity of an evidence file can be verified. |
| **Error Level Analysis (ELA)** | Detects splicing/editing. Re-compresses the image and highlights areas whose compression level differs. Edited or pasted regions often appear brighter. |
| **Copy-Move Forgery Detection** | Detects when a region of an image was copied and pasted elsewhere in the same image (e.g. to hide or duplicate an object). Duplicated blocks are marked in red. |
| **EXIF metadata extraction** | Shows camera model, date/time, editing software, and warns if GPS data is embedded or metadata is missing. |
| **Suspicion verdict** | Gives a Low / Medium / High indicator based on the ELA result. |

> ⚠️ ELA is an *indicator*, not proof. A high result needs manual verification.

## Tech stack

- **Frontend:** HTML, CSS, JavaScript
- **Backend:** Python, Flask
- **Image processing:** Pillow, NumPy
- **Deployment:** Gunicorn (Render / Railway / any Python host)

## Project structure

```
image-forgery-detector/
├── backend/
│   ├── app.py              # Flask API + image analysis logic
│   └── requirements.txt
├── frontend/
│   ├── index.html
│   ├── style.css
│   └── script.js
├── Procfile                # For deployment
├── .gitignore
└── README.md
```

## How to run locally

1. Clone the repository
   ```bash
   git clone https://github.com/<your-username>/image-forgery-detector.git
   cd image-forgery-detector
   ```
2. Create a virtual environment and install dependencies
   ```bash
   python -m venv venv
   source venv/bin/activate        # Windows: venv\Scripts\activate
   pip install -r backend/requirements.txt
   ```
3. Start the server
   ```bash
   python backend/app.py
   ```
4. Open **http://localhost:5000** in your browser, upload an image and click **Analyze**.

## API

`POST /api/analyze` with form-data field `image` returns JSON containing hashes, EXIF data, flags and the ELA image (base64).

`GET /api/health` returns `{"status": "ok"}`.

## How ELA works (short explanation)

1. The uploaded image is saved again as JPEG at 90% quality.
2. The difference between the original and the re-saved version is calculated.
3. The difference is brightened so it becomes visible.
4. Untouched areas have a similar error level. Edited areas usually stand out.

## How Copy-Move detection works (short explanation)

1. The image is converted to grayscale (and shrunk if large).
2. A 16x16 window slides across the image and each block gets a small signature.
3. Flat areas (sky, plain walls) are skipped to avoid false matches.
4. Identical blocks in different places are matched, and the offset between them is counted.
5. If many matches share the **same offset**, a region was most likely copied and pasted.

## Deployment (Render)

1. Push this repo to GitHub.
2. On [render.com](https://render.com) create a **New Web Service** and connect the repo.
3. Build command: `pip install -r backend/requirements.txt`
4. Start command: `gunicorn --chdir backend app:app`

## Limitations

- ELA works best on JPEG images; PNG screenshots give weak results.
- Copy-move detection is block based, so it can miss copied regions that were rotated, scaled or heavily blurred.
- Heavily compressed or resized images (e.g. from WhatsApp) can cause false positives.
- Maximum upload size is 10 MB.

## Author

<your name> - <your enrollment number>
