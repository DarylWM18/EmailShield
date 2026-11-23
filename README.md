# EmailShield

EmailShield is an educational email security analyzer that combines a trained text classifier with link and sender checks. It labels email as legitimate, spam, or phishing and provides reasons. Its decisions are not guarantees of safety.

## Run on Windows

Install Python 3.13, then in the project folder run:

```powershell
python -m pip install -r requirements.txt
.\start_windows.bat
```

Open http://127.0.0.1:8765

## Deploy on Render

Connect this repository to a **Web Service** using the Python runtime:

- **Build command:** `pip install -r requirements.txt`
- **Start command:** `python app.py --host 0.0.0.0 --port $PORT`
- **Instance:** Free for a class demo, subject to its limitations
- **Python version:** specified in `.python-version`

The trained model is `models/content_model.joblib`. Do not remove it.

## Privacy

When deployed publicly, the text you analyze is sent to your hosting service. Don't submit passwords, private messages, real personal details, or sensitive academic information. Never trust a legitimate label as proof of safety. This public demo has no user accounts or request-rate limits and is not production security software.
