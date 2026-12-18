# Social Media Impersonation Detector

A modular Flask investigation tool for assessing potential social media impersonation across independent detection modes (**Name-Only**, **Image-Only**, **Name + Image**, and **Advanced**).

## Features & Architecture

- **Independent Detection Modes:**
  - **Name-Only (`name_only`):** Exact, partial, abbreviated, and fuzzy display-name and username-variation matching without requiring an uploaded photo.
  - **Image-Only (`image_only`):** Evaluates uploaded reference images (against manual profile URLs, uploaded suspect screenshots, or optional public Reference Image URL reverse search) using exact hashes, perceptual/crop-resilient matching (`ImageMatcher`), and optional isolated facial similarity (`FacialSimilarityMatcher`).
  - **Name + Image (`combined`):** Independently scores text and visual indicators, prioritizing profiles matching both without dropping single-indicator results.
  - **Advanced (`advanced`):** Configures Exact vs. Fuzzy matching, Username-Only focus, platform selection, facial similarity toggle, thresholds, and indicator weights.
- **Modular Components:**
  - `services/matchers.py`: `NameMatcher`, `UsernameMatcher`
  - `image_compare.py`: `ImageMatcher`, `FacialSimilarityMatcher`
  - `services/search.py`: `PlatformSearchService` (balanced multi-platform SerpAPI search, reverse-image URL search, manual URL parsing)
  - `services/scoring.py`: `DetectionScoringService` (`Strong candidate`, `Possible candidate`, `Weak candidate`, `No significant match`)
  - `services/results_manager.py`: `ResultsManager` (job storage, summary counts, manual review statuses: `legitimate`, `suspected`, `ignored`)
  - `services/security.py`: Upload validation, EXIF/payload stripping, SSRF checks, path sanitization
- **Security & Privacy:** Environment-based secrets (`python-dotenv`), `Flask-WTF` CSRF protection, automatic temporary image cleanup, no debug mode by default, and no bypassing of platform logins or CAPTCHAs.

## Setup

1. **Create and activate a virtual environment** (Python 3.9–3.12):
   ```powershell
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   ```

2. **Install dependencies:**
   - Full local setup (includes `face_recognition` / `dlib`, Selenium, and `pytest`):
     ```powershell
     pip install -r requirements-local.txt
     ```
   - Lightweight runtime only (used for Vercel cloud deployments):
     ```powershell
     pip install -r requirements.txt
     ```

3. **Configure `.env`:**
   ```powershell
   Copy-Item .env.example .env
   ```
   - `FLASK_SECRET_KEY`: Random secret string for sessions/CSRF.
   - `DATABASE_URL`: Optional PostgreSQL URL (e.g., Neon Postgres on Vercel); defaults to local SQLite (`instance/sentinel.db`).
   - `SERPAPI_KEY`: Optional SerpAPI key for automatic Google discovery across Instagram, Facebook, X/Twitter, and LinkedIn.
   - `X_BEARER_TOKEN`: Optional official X API v2 token.
   - Optional secondary credentials (`INSTAGRAM_*`, `FACEBOOK_*`, `TWITTER_*`) for Selenium retrieval when permitted.

4. **Run the application:**
   ```powershell
   .\.venv\Scripts\python.exe app.py
   ```
   Open `http://127.0.0.1:5000`.

## Running Tests

```powershell
.\.venv\Scripts\python.exe -m pytest -v
```

## API & Platform Limitations

- **Reverse Image Search on Local Files:** Google Reverse Image (`SerpAPI`) requires a publicly accessible image URL (`Public Reference Image URL`). For local-only image uploads without a public URL, compare against Manual Suspect Profile URLs or upload Suspect Screenshots directly.
- **Platform Access Controls:** Instagram, Facebook, X/Twitter, and LinkedIn enforce login walls, rate limits, and 2FA/CAPTCHAs on automated sessions. The detector never bypasses these controls; inaccessible profiles are surfaced with their retrieval status and discovery metadata rather than fabricated data.
- **Disclaimer:** Outputs are automated investigation indicators—not proof of impersonation or definitive identity verification.
