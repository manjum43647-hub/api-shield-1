# API Shield — Complete Full-Stack Starter

A working local development project with:
- React + Vite dashboard
- Express REST API backend
- JWT login and protected dashboard endpoints
- API request inspection simulator (safe demo rules)
- Live in-memory metrics and event feed
- Android Kotlin companion app
- GitHub Actions workflow to build the Android debug APK

## Download
[Download the latest Android APK](https://github.com/manjum43647-hub/api-shield-1/releases/download/android-latest/API-Shield.apk) from the public GitHub release.

## Requirements
- Node.js 20+
- npm
- Android Studio (only if building the Android app locally)

## 1. Start the backend
```bash
cd backend
cp .env.example .env
npm install
npm run dev
```
Backend: `http://localhost:5000`

To access the app from another device on your local network:
1. Start the backend and frontend with `npm run dev`.
2. Open the LAN URL printed by Vite (usually `http://<computer-LAN-IP>:5173`).
3. Enter `http://<computer-LAN-IP>:5000` as the Backend API URL on the login screen.

Demo login:
- Email: `admin@apishield.dev`
- Password: `Shield@123`

Change these credentials and JWT_SECRET in `.env` before using outside local development.

## 2. Start the frontend
Open another terminal:
```bash
cd frontend
npm install
npm run dev
```
Open the Vite URL shown in the terminal (normally `http://localhost:5173`).

## 3. Connect Android
The Android app needs a reachable backend URL:
- Android emulator: `http://10.0.2.2:5000`
- Physical phone: use your computer's LAN IP, e.g. `http://192.168.1.10:5000`
- Deployed server: use your HTTPS API URL

For a physical device, both devices must be on the same network and the backend must listen on `0.0.0.0`. For production, use HTTPS.

Open the `android` folder in Android Studio and build:
`Build > Build Bundle(s) / APK(s) > Build APK(s)`.
Output: `android/app/build/outputs/apk/debug/app-debug.apk`.

### Download and install on Android
Open the API Shield website on your device and tap **Download Android APK**. If prompted, allow your browser to install apps from this source, then open the downloaded `API-Shield.apk`. In the app, enter a backend URL reachable from your phone (your computer's LAN IP when on the same Wi-Fi, or your deployed HTTPS API URL).

### Install on Windows
Open the API Shield website in Microsoft Edge or Google Chrome and select **Install on Windows**. If the browser does not show the install prompt, open its menu and choose **Install API Shield**. This installs the website as an app, not a standalone `.exe`; for another computer, host the website over HTTPS first.

## Deploy to Render
1. Sign in to [Render](https://render.com/) and choose **New > Blueprint**.
2. Connect `manjum43647-hub/api-shield-1` and deploy the `render.yaml` blueprint.
3. Enter an administrator email and a strong password when prompted.
4. Once both services are live, open the frontend URL shown by Render.

The blueprint generates a JWT secret and connects the frontend and backend automatically. Each browser profile or Android installation gets its own device-bound session and separate metrics, events, and API keys. This demo still uses one configured admin login rather than individual user accounts. Device data is stored in memory and resets whenever the backend restarts.

## API endpoints
- `GET /api/health`
- `POST /api/auth/login` (accepts an optional installation `deviceId`)
- `GET /api/dashboard/overview` (JWT)
- `GET /api/events` (JWT)
- `POST /api/inspect` (JWT; safe demo inspection)
- `GET /api/keys` (JWT)
- `POST /api/keys` (JWT)

## Notes
- This is a functional educational starter, not a production security gateway.
- Metrics and events are in memory and reset when the backend restarts.
- The inspect endpoint demonstrates basic rule-based detection; it does not replace a WAF, API gateway, SIEM, penetration test, or professional security review.
- Do not commit real secrets or production credentials.
