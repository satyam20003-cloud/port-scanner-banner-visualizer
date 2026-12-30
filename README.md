# Port Scanner & Service Banner Visualizer

A fast, zero-dependency Python **VAPT / Reconnaissance** tool that scans common TCP ports concurrently, grabs service banners, maps open ports to known services, and outputs quick security review notes.

---

## Demo Output

![Port Scanner Terminal Output](demo_output1.png)
![Port Scanner Terminal Output](demo_output2.png)


---

## Ethical Use & Disclaimer

This tool is built strictly for **educational use, local testing (`127.0.0.1`), and authorized lab environments**. Never scan external networks, servers, or IP addresses without explicit written permission.

---

## Features

- **Concurrent TCP Scanning:** Uses Python's `ThreadPoolExecutor` to scan 20 common TCP ports (FTP, SSH, Telnet, HTTP/HTTPS, SMB, RDP, MySQL, PostgreSQL, Redis, etc.) in seconds.
- **Service Banner Grabbing:** Reads initial response headers/banners from open ports (including sending a minimal `HEAD` request to HTTP ports).
- **Basic Security Notes:** Pairs each open port with a concise hardening/review tip relevant to vulnerability assessments.
- **Zero External Dependencies:** Built using 100% Python Standard Library (`socket`, `concurrent.futures`, `datetime`).

---

## Project Structure

```text
port-scanner-banner-visualizer/
├── port_scanner.py     # Main Python scanner script
├── demo_output.png     # Terminal screenshot showing localhost scan results
└── README.md           # Project documentation
```
## How to Run

**1. Clone the Repository**:
```text
git clone [https://github.com/satyam20003-cloud/port-scanner-banner-visualizer.git](https://github.com/satyam20003-cloud/port-scanner-banner-visualizer.git)
cd port-scanner-banner-visualizer
```
**2. Optional: Start a Local Test Server** :To see banner grabbing safely on your own machine, open a separate terminal and run:
```text     
python -m http.server 8000 
```

**3. Run the Scanner** : Press Enter to scan 127.0.0.1 (localhost). It will list all open ports, detected services, grabbed banners, and security review notes.
```text
python port_scanner.py
```
### Author
#### Satyam Mishra

**B.E. Computer Science & Engineering, C.K. Pithawala College of Engineering & Technology (CKPCET), GTU, Surat**
