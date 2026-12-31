# Installation Guide, APK Build, Metrics Template & Viva Q&A

## 1. Prerequisites
- Python 3.10+ (`python --version`)
- Flutter SDK 3.x + Android Studio (`flutter doctor`)
- Android Emulator (API 26+) or physical Android 8.0+ phone

## 2. Check Installed Versions
```powershell
python --version
pip list
flutter --version
dart --version
```

## 3. Build a Release APK (After Testing on Emulator/Phone)
> **Reminder:** Release APKs disable cleartext HTTP (`android:usesCleartextTraffic="false"`). Point the app to an **HTTPS** backend before distributing a release build.
```powershell
cd mobile
flutter build apk --release
# Output: mobile/build/app/outputs/flutter-apk/app-release.apk
```
For local Wi-Fi demo testing with HTTP:
```powershell
flutter build apk --debug
# Output: mobile/build/app/outputs/flutter-apk/app-debug.apk
```

## 4. Sample Test Inputs (SRS Appendix B)
| Class | Subject | Body |
|---|---|---|
| Safe | `Lab record submission` | `Please submit your lab record on Friday before 4 PM.` |
| Spam | `70% off today only` | `Buy now and get extra cashback. Limited stock.` |
| Phishing | `Account locked` | `Verify your password within 2 hours at http://192.0.2.10/verify` |

## 5. Recommended Screenshots for Final Report
1. Splash screen
2. Home Dashboard (stats + 3 recent scans)
3. Email Scanner (with privacy notice & sample text)
4. Analyzing state
5. Result screen — High Risk (Phishing + IP link flags)
6. Result screen — Suspicious (Spam)
7. Result screen — Low Risk ("No obvious threats found")
8. Scan History with filter chips + Detail screen
9. Security Awareness (Offline OK)
10. About screen (limitations + server connection settings)

## 6. Model Metrics Table (Fill ONLY From Your Real Public Dataset Run)
| Metric | Real Test Value | Acceptance Target |
|---|---|---|
| Dataset source(s) | `[Fill after verifying licence]` | SpamAssassin + Nazario |
| Train / Test split | `[e.g. ___ / ___]` | 80:20 stratified |
| Overall accuracy | `[ ___ % ]` | >= 90% |
| Macro F1-score | `[ ___ ]` | >= 0.88 |
| Phishing recall | `[ ___ ]` | >= 0.90 |
| Safe-class precision | `[ ___ ]` | >= 0.90 |

## 7. Viva Questions & Answers

1. **Why use TF-IDF + Logistic Regression instead of a deep neural network?**
   It is fast, lightweight, works well on small-to-medium labelled text datasets, and—most importantly—its linear coefficients allow honest, transparent explanations of which words pushed the prediction toward spam or phishing.

2. **Why is a stratified split and Pipeline necessary?**
   Stratification keeps the `safe`/`spam`/`phishing` ratio consistent in both train and test sets. Fitting `TfidfVectorizer` inside a `Pipeline` on training data only prevents **data leakage** from the test set.

3. **Why did you report synthetic dummy data separately from real metrics?**
   Synthetic templates repeat predictable phrases, which makes accuracy look artificially close to 100%. Real public corpora evaluate true generalisation.

4. **How does the app protect user privacy?**
   It never stores the full email body, masks email addresses and long numbers (like OTPs/card numbers), strips URL query strings before saving to SQLite, and never logs email text.

5. **Why are detected URLs non-clickable and never fetched by the server?**
   Opening a phishing link can trigger tracking pixels, malware downloads, or confirm the user's email address is active. Static heuristics avoid all outbound network risk.

6. **What is the difference between a false positive and a false negative here?**
   A **false positive** flags a legitimate email as suspicious/phishing (inconvenient). A **false negative** misses a real phishing email and labels it "No obvious threats found" (dangerous, which is why phishing recall is prioritised).

7. **Why does the low-risk label say "No obvious threats found" instead of "Safe"?**
   No ML model or heuristic rule set can guarantee an email is 100% safe. Careful wording prevents over-trust.

8. **What must be added before real-world public deployment?**
   HTTPS/TLS encryption, user authentication so each user only sees their own history, a production WSGI server (e.g., Gunicorn/Waitress), database migration to PostgreSQL, and automatic 30-day history retention cleanup.
