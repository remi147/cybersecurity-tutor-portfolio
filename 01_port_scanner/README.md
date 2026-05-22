# 01 · Port Scanner with Banner Grabbing

## What This Teaches
- TCP socket programming (`socket` module)
- Threaded I/O with `concurrent.futures.ThreadPoolExecutor`
- Service enumeration through banner grabbing
- Responsible disclosure & ethics of scanning

## How to Run
```bash
pip install -r requirements.txt  # only stdlib used here
python port_scanner.py
```

## Lesson Extension Ideas
- Add UDP scanning
- Map port numbers to known services (`/etc/services`)
- Export results to JSON / CSV for a SIEM feed
