# 🛡️ WinNIDS – Windows Network Intrusion Detection System

**WinNIDS** is a lightweight, real-time **Network Intrusion Detection System (NIDS)** built in **C++** using the **Npcap SDK**.  
It captures live network traffic, analyzes **TCP/IP packets**, and raises alerts for suspicious activities like **SYN floods** and **port scans**.

---

## 🚀 Features

- 📡 **Live packet capture** using [Npcap](https://nmap.org/npcap/)
- 🧠 **Detection Engine** for:
  - 🔥 **SYN Floods** – 20+ SYN packets in 10 seconds from a single source
  - 🔍 **Port Scans** – 5+ unique destination ports within 5 seconds
  - ⚠️ **Weird TCP Flags** (e.g., SYN+FIN)
- 📊 **Periodic statistics** for TCP, UDP, ICMP, and total packets
- 🧾 **Logging system** – Alerts saved to both console and `logs/alerts.log`
- ⚙️ **Configurable thresholds** and detection logic
- 🪟 Designed for **Windows 10/11** using **Npcap SDK** and **CMake**

---

## 🧰 Requirements

| Component | Version | Description |
|-----------|----------|--------------|
| **OS** | Windows 10/11 | Tested environment |
| **Compiler** | MSVC (Visual Studio) | C++17 support required |
| **Npcap SDK** | Latest | [Download here](https://nmap.org/npcap/) |
| **CMake** | ≥ 3.15 | Build system |
| **Libraries** | `wpcap`, `Packet`, `Ws2_32` | Provided by Npcap and Windows SDK |

---

## ⚙️ Build Instructions

### 1. 📦 Install Dependencies
- Install **Npcap** with SDK support  
- Add SDK paths to your CMake configuration:
  - `C:/Program Files/Npcap-sdk/Include`
  - `C:/Program Files/Npcap-sdk/Lib/x64`

### 2. 🏗️ Build with CMake
```bash
mkdir build
cd build
cmake ..
cmake --build . --config Debug
```

### 3. 🏗️ Run

```bash
WinNIDS.exe
```
---
### 📡 Usage

1. Run WinNIDS.exe as Administrator
2. You’ll see a list of available network interfaces:

    ```yaml
    Available Network Interfaces:
    5: Intel(R) Dual Band Wireless-AC 7265 [\Device\NPF_{...}]
    8: Adapter for loopback traffic capture [\Device\NPF_Loopback]
    ...
    ```
3. Enter the number corresponding to your active interface (e.g., 5 for Wi-Fi)
4. The program begins capturing traffic:
    ```csharp
    [INFO] Capturing on: \Device\NPF_{...}
    [INFO] Stats: total=500 TCP=350 UDP=100 ICMP=50
    ```
---
### 🚨 Alert Examples
- SYN Flood
    ```csharp
    [ALERT] SYN flood suspected from 10.237.84.15 (20 SYNs in 10s)
    ```
- Port Scan
    ```csharp
    [ALERT] Port scan detected from 192.168.1.10 (5 ports in 5s)
    ```
- Weird TCP Flags
    ```csharp
    [WARN] Weird TCP flags (SYN+FIN) from 192.168.1.50
    ```
- All alerts are logged to:
    ```bash
    logs/alerts.log
    ```
---
### 🧪 Testing Alerts
**Option 1: Simulated Packets (Built-in)**
Add this in main.cpp before the capture loop:
```cpp
for (int i = 0; i < 25; ++i)
    engine.on_tcp_packet("192.168.1.10", "10.237.84.15", 1000 + i, 80 + i, 0x02);
```
Triggers both SYN flood and port scan alerts immediately.

**Option 2: External Tools**
Run from another machine in same LAN:
```bash
nmap -sS -p 1-100 --max-rate 1000 <target-ip>
```
Or simulate flood:
```bash
sudo hping3 -S -p 80 --flood <target-ip>
```
---

### 📂 Project Structure
    nids/
    ├── include/
    │   ├── detection_engine.h     # Detection logic header
    │   ├── logger.h               # Logger class header
    │   └── packet_parser.h        # Packet parsing context
    ├── src/
    │   ├── detection_engine.cpp   # SYN flood & port scan detection
    │   ├── logger.cpp             # Console & file logging
    │   ├── packet_parser.cpp      # Ethernet/IP/TCP parsing
    │   └── main.cpp               # Entry point, interface selection, capture loop
    ├── CMakeLists.txt             # Build configuration
    └── logs/
        └── alerts.log             # Output logs

---

### 🧱 Detection Logic Summary
| Detection       | Condition                                 | Cooldown  |
| --------------- | ----------------------------------------- | --------- |
| **SYN Flood**   | ≥20 SYNs (no ACK) in 10s from same source | 20s       |
| **Port Scan**   | ≥5 unique destination ports in 5s         | 20s       |
| **Weird Flags** | SYN + FIN combination                     | Immediate |

---

### 📘 License
This project is distributed under the MIT License.
You are free to use, modify, and distribute it with attribution.

---

### 👨‍💻 Author
Suborno Deb Bappon
📧 subornodebbappon20@gmail.com
