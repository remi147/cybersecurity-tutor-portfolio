# 02 · Password Auditor & Hash Demo

## What This Teaches
- Password entropy calculation (Shannon entropy)
- Difference between weak (MD5/SHA-1) and strong (bcrypt/argon2) hashing
- How dictionary attacks work and why common passwords fail instantly

## How to Run
```bash
python password_auditor.py
```

## Lesson Extension Ideas
- Integrate `bcrypt` or `argon2-cffi` for production-safe hashing
- Load a real wordlist (e.g. `rockyou.txt`) for a larger demo
- Add HIBP (HaveIBeenPwned) API check via `requests`
