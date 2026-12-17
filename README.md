# Cisco CBS350 Network Discovery & Inventory Automation V23

A Python-based network discovery and inventory automation tool designed for Cisco CBS350 and CBS Series switches.

This project connects to multiple Cisco switches over SSH, collects device information, interface status, connected MAC addresses, and network neighbor details, then generates a structured and professionally formatted Excel inventory report.

The goal is to simplify network documentation, improve infrastructure visibility, and reduce repetitive manual inventory tasks.

## 🚀 Features

- **Multi-Switch Discovery** – Scan multiple Cisco switches using a configurable IP list.
- **SSH-Based Access** – Connect securely using SSH with Paramiko.
- **Credential Verification** – Validate Cisco login credentials before starting the discovery process.
- **System Information Collection** – Retrieve hostname, model, serial number, firmware version, MAC address, uptime, and system details.
- **Port Inventory** – Collect interface descriptions, status, speed, duplex, negotiation, and other interface information.
- **MAC Address Discovery** – Identify learned MAC addresses associated with switch ports.
- **CDP Neighbor Discovery** – Collect Cisco Discovery Protocol neighbor information.
- **LLDP Neighbor Discovery** – Discover connected network devices using Link Layer Discovery Protocol.
- **Network Device Identification** – Identify Aruba / HPE access points using LLDP information and known MAC OUI prefixes.
- **Parallel Scanning** – Scan multiple switches concurrently using Python ThreadPoolExecutor.
- **Excel Report Generation** – Automatically export network inventory data to a formatted Excel workbook.
- **Automatic Report Formatting** – Includes styled headers, filters, frozen panes, borders, and adjusted column widths.
- **Scan Summary** – Provides an overview of successful devices, failed devices, port records, and discovered neighbors.
- **Automatic Report Opening** – Opens the generated Excel report after successful completion on Windows.

## 📊 Excel Report Structure

The generated workbook contains the following worksheets:

| Worksheet | Description |
|---|---|
| Summary | Scan statistics, exporter details, and report information |
| Switch Inventory | Switch hostname, IP, model, serial number, firmware, and system details |
| Port Inventory | Interface descriptions, status, speed, duplex, and connected MAC information |
| CDP Neighbors | Cisco Discovery Protocol neighbor details |
| LLDP Neighbors | LLDP neighbor and interface information |
| Failed Devices | Switches that could not be successfully scanned and associated errors |

## 🛠️ Technologies Used

- Python
- Paramiko
- Pandas
- OpenPyXL
- ThreadPoolExecutor
- SSH
- Cisco CBS350 CLI
- CDP
- LLDP

## 📋 Requirements

- Windows PC with Python installed
- Network connectivity to the target Cisco switches
- SSH access enabled on the switches
- Valid Cisco switch login credentials
- Python packages:
  - paramiko
  - pandas
  - openpyxl

## ⚙️ Installation

Clone the repository:

```bash
git clone https://github.com/xitizbasnet/Cisco-CBS350-Network-Discovery-Inventory.git
```

Navigate to the project directory:

```bash
cd Cisco-CBS350-Network-Discovery-Inventory
```

Install the required dependencies:

```bash
pip install paramiko pandas openpyxl
```

## 🔧 Configuration

Before running the script, configure the target switch IP addresses in the `SWITCH_IPS` list.

```python
SWITCH_IPS = [
    "192.168.1.10",
    "192.168.1.11",
    "192.168.1.12",
]
```

Adjust the maximum number of concurrent switch connections if required:

```python
MAX_WORKERS = 10
```

The default SSH port is:

```python
SSH_PORT = 22
```

## ▶️ Usage

Run the script:

```bash
python cisco_inventory_v23.py
```

The program will:

1. Request the report exporter’s full name.
2. Prompt for Cisco SSH username and password.
3. Verify credentials against a reachable switch.
4. Connect to configured switches concurrently.
5. Collect switch, interface, MAC, CDP, and LLDP information.
6. Generate a formatted Excel inventory report.
7. Save the report to the Windows Desktop.
8. Attempt to open the generated Excel workbook automatically.

## 🔐 Security Considerations

- Use this tool only on networks and devices you are authorized to administer.
- Keep switch management access restricted to trusted networks.
- Never commit production credentials, passwords, or sensitive network configuration details to GitHub.
- Review and replace the example or private IP addresses before sharing or deploying the script.
- Use appropriate SSH access controls and least-privilege administrative accounts where supported.

## 🎯 Project Objective

This project was developed to make network inventory collection faster, easier, and more consistent.

It helps network administrators and engineers gain better visibility into switch infrastructure, connected devices, interface status, and neighboring network equipment without manually collecting the information from each switch.

## 🤝 Contributions

Suggestions, improvements, and contributions are welcome.

Feel free to open an issue or submit a pull request to help improve the project.

## 👨‍💻 Author

**Xitiz Basnet**

GitHub: [@xitizbasnet](https://github.com/xitizbasnet)

## 📄 Disclaimer

This is an independent network automation project intended for authorized network administration and inventory management.

Cisco is a trademark of Cisco Systems, Inc. This project is not affiliated with, endorsed by, or sponsored by Cisco Systems, Inc.

---

⭐ If you find this project useful, consider giving the repository a star!
