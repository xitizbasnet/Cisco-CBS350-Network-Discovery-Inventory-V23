import sys

try:
    import paramiko
    import pandas as pd
    import time
    import getpass
    import re
    import os
    from pathlib import Path
    from datetime import datetime
    from concurrent.futures import ThreadPoolExecutor, as_completed
    from openpyxl.styles import Font, PatternFill, Alignment, Border, Side
except Exception as import_err:
    print("=" * 70)
    print("STARTUP / IMPORT ERROR")
    print("=" * 70)
    print(f"\n{import_err}\n")
    input("Press ENTER to close this window...")
    sys.exit(1)

# Enable ANSI escape colors in Windows CMD / PowerShell
os.system("")

# ANSI Color Constants
RED = "\033[91m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
RESET = "\033[0m"


# ============================================================
# CISCO NETWORK DISCOVERY & INVENTORY
# Cisco CBS350 / CBS Series
# ============================================================


# ============================================================
# CONFIGURATION
# ============================================================

SWITCH_IPS = [
    "192.168.1.2",
    "192.168.1.3",
    "192.168.1.4",
    "192.168.1.5",
    "192.168.1.6",
    # "192.168.1.7",
    "192.168.1.8",
    "192.168.1.9",
    "192.168.1.10",
    "192.168.1.11",
    "192.168.1.12",
    "192.168.1.13",
    "192.168.1.14",
    "192.168.1.15",
    "192.168.1.16",
    "192.168.1.17",
    "192.168.1.19",
    "192.168.1.20",
    "192.168.1.21",
    # "172.16.1.254",
]

# Maximum number of switches scanned simultaneously
MAX_WORKERS = 10

# SSH port
SSH_PORT = 22

# Known HPE / Aruba Networks MAC OUI Prefixes (first 6 hex chars, lowercase)
ARUBA_OUIS = {
    "b837b2",  # Aruba / HPE Instant On
    "9cdab7",  # Aruba / HPE Instant On
    "94b40f",
    "204c03",
    "000b86",
    "001a1e",
    "00246c",
    "186472",
    "24dec6",
    "40e3d6",
    "6cf37f",
    "703a0e",
    "808db7",
    "84d47e",
    "904c81",
    "9c1c12",
    "a8bd27",
    "aca31e",
    "b45d50",
    "c8b5ad",
    "d015a6",
    "d8c7c8",
    "e82689",
    "f05c19",
    "f42e7f",
}


# ============================================================
# DESKTOP LOCATION
# ============================================================

def get_desktop():
    try:
        import ctypes
        from ctypes import wintypes

        CSIDL_DESKTOPDIRECTORY = 0x0010
        SHGFP_TYPE_CURRENT = 0

        buffer = ctypes.create_unicode_buffer(wintypes.MAX_PATH)

        result = ctypes.windll.shell32.SHGetFolderPathW(
            None,
            CSIDL_DESKTOPDIRECTORY,
            None,
            SHGFP_TYPE_CURRENT,
            buffer
        )

        if result == 0 and buffer.value:
            desktop = Path(buffer.value)
            desktop.mkdir(parents=True, exist_ok=True)
            return desktop

    except Exception:
        pass

    home = Path.home()

    desktop = home / "Desktop"
    if desktop.exists():
        return desktop

    onedrive_desktop = home / "OneDrive" / "Desktop"
    if onedrive_desktop.exists():
        return onedrive_desktop

    desktop.mkdir(parents=True, exist_ok=True)
    return desktop


DESKTOP = get_desktop()


# ============================================================
# CLEAN TEXT, INTERFACE NAME & DATAFRAME
# ============================================================

def clean_text(value):
    if value is None:
        return ""

    value = str(value)
    value = re.sub(r"\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])", "", value)
    value = re.sub(r"[\x00-\x08\x0B\x0C\x0E-\x1F]", "", value)
    value = value.replace("--More--", "").replace("-- More --", "")
    return value.strip()


def clean_dataframe(df):
    for column in df.columns:
        df[column] = df[column].apply(clean_text)
    return df


def normalize_interface_name(if_name):
    """Normalizes interface names like 'Gi 1/0/5' or 'gi1/0/5' -> 'gi1/0/5'."""
    if not if_name:
        return ""
    return re.sub(r"\s+", "", if_name.strip().lower())


# ============================================================
# READ FROM SSH CHANNEL
# ============================================================

def read_channel(channel, timeout=5):
    output = ""
    start_time = time.time()
    last_data_time = time.time()

    while time.time() - start_time < timeout:
        received = False

        while channel.recv_ready():
            data = channel.recv(65535)
            if not data:
                break
            text = data.decode("utf-8", errors="ignore")
            output += text
            received = True
            last_data_time = time.time()

        if received:
            start_time = time.time()
        else:
            if time.time() - last_data_time > 1:
                break
            time.sleep(0.1)

    return output


# ============================================================
# AUTHENTICATE & OPEN SHELL HELPER
# ============================================================

def open_authenticated_shell(ip, username, password):
    transport = None
    channel = None

    try:
        transport = paramiko.Transport((ip, SSH_PORT))
        transport.start_client(timeout=10)

        try:
            transport.auth_password(username, password)
        except paramiko.BadAuthenticationType as auth_err:
            if "keyboard-interactive" in auth_err.allowed_types:
                transport.auth_interactive(
                    username,
                    lambda title, instructions, prompt_list: [
                        password for _ in prompt_list
                    ]
                )
            else:
                transport.auth_none(username)

        channel = transport.open_session()
        channel.get_pty(term="vt100", width=200, height=50)
        channel.invoke_shell()

        final_login = ""
        deadline = time.time() + 12
        username_sent = False
        password_sent = False

        auth_fail_indicators = (
            "authentication failed",
            "login invalid",
            "invalid password",
            "invalid username",
            "access denied",
            "bad password",
            "authorization failed",
            "% authentication failed",
        )

        while time.time() < deadline:
            chunk = read_channel(channel, timeout=1.5)
            final_login += chunk
            lower_all = final_login.lower()
            lower_chunk = chunk.lower()

            if (username_sent or password_sent) and any(
                err in lower_all for err in auth_fail_indicators
            ):
                raise paramiko.AuthenticationException(
                    "Invalid Cisco username or password."
                )

            if re.search(r"[^\r\n]+[>#]\s*$", final_login, re.MULTILINE):
                return transport, channel

            if not username_sent and any(
                p in lower_all for p in ("user name:", "username:")
            ):
                channel.send(username + "\n")
                username_sent = True
                continue

            if password_sent and any(
                p in lower_chunk for p in ("user name:", "username:")
            ):
                raise paramiko.AuthenticationException(
                    "Invalid Cisco username or password."
                )

            if username_sent and not password_sent and "password:" in lower_all:
                channel.send(password + "\n")
                password_sent = True
                continue

            if (
                "more:" in lower_chunk
                or "--more--" in lower_chunk
                or "-- more --" in lower_chunk
            ):
                channel.send(" ")
                continue

            if not chunk and final_login:
                channel.send("\n")
                time.sleep(0.5)
                final_login += read_channel(channel, timeout=1.5)

        if username_sent or password_sent:
            raise paramiko.AuthenticationException(
                "Invalid Cisco username or password."
            )

        raise Exception(
            f"Cisco switch prompt not detected. Last output: {clean_text(final_login)[-120:]}"
        )

    except Exception:
        if channel:
            try:
                channel.close()
            except Exception:
                pass
        if transport:
            try:
                transport.close()
            except Exception:
                pass
        raise


# ============================================================
# CREDENTIAL VERIFICATION LOOP
# ============================================================

def verify_cisco_credentials():
    while True:
        username = input("Enter Cisco Username: ").strip()
        password = getpass.getpass("Enter Cisco Password: ")

        if not username or not password:
            print(f"{RED}[ERROR] Username and password cannot be empty. Please try again.{RESET}\n")
            continue

        print("Verifying credentials...")

        reachable_tested = False

        for ip in SWITCH_IPS:
            transport = None
            channel = None
            try:
                transport, channel = open_authenticated_shell(ip, username, password)
                print(f"{GREEN}[SUCCESS] Login successful! Verified against {ip}.{RESET}\n")
                return username, password

            except paramiko.AuthenticationException:
                print(f"{RED}[ERROR] Username or password is incorrect. Please try again.{RESET}\n")
                reachable_tested = True
                break

            except Exception:
                continue

            finally:
                if channel:
                    try:
                        channel.close()
                    except Exception:
                        pass
                if transport:
                    try:
                        transport.close()
                    except Exception:
                        pass

        if not reachable_tested:
            raise RuntimeError(
                "Unable to reach any configured switch to verify credentials. Check network connectivity."
            )


# ============================================================
# SEND COMMAND
# ============================================================

def send_command(channel, command, wait_time=1.5):
    channel.send(command + "\n")
    time.sleep(wait_time)

    output = ""
    last_data_time = time.time()

    while True:
        received = False

        while channel.recv_ready():
            data = channel.recv(65535)
            if not data:
                break
            text = data.decode("utf-8", errors="ignore")
            output += text
            received = True
            last_data_time = time.time()

        lower_output = output.lower()

        pagination = (
            "more:" in lower_output
            or "--more--" in lower_output
            or "-- more --" in lower_output
            or "<space>, quit:" in lower_output
            or "one line: <return>" in lower_output
        )

        if pagination:
            output = re.sub(
                r"more:\s*<space>,\s*quit:.*",
                "",
                output,
                flags=re.IGNORECASE
            )
            output = re.sub(r"--more--", "", output, flags=re.IGNORECASE)
            output = re.sub(r"--\s*more\s*--", "", output, flags=re.IGNORECASE)

            channel.send(" ")
            time.sleep(0.7)
            continue

        prompt_found = re.search(
            r"[^\r\n]+[>#]\s*$",
            output,
            re.MULTILINE
        )

        if prompt_found:
            time.sleep(0.3)
            if channel.recv_ready():
                continue
            break

        if not received and time.time() - last_data_time > 3:
            break

        time.sleep(0.1)

    return output


# ============================================================
# PARSE SHOW SYSTEM, VERSION, INVENTORY
# ============================================================

def parse_system(output):
    data = {
        "System Description": "",
        "System Up Time": "",
        "System Contact": "",
        "System Name": "",
        "System Location": "",
        "System MAC Address": "",
        "System Object ID": "",
        "System Model": "",
    }

    for raw_line in output.splitlines():
        line = clean_text(raw_line)
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        key = key.strip()
        value = value.strip()
        if key in data:
            data[key] = value

    match = re.search(r"^\s*1\s+(\S+)", output, re.MULTILINE)
    if match:
        data["System Model"] = match.group(1)

    return data


def parse_version(output):
    match = re.search(r"\bVersion:\s*([^\s]+)", output, re.IGNORECASE)
    return match.group(1) if match else ""


def parse_inventory(output):
    data = {
        "Model": "",
        "Serial Number": "",
        "Product ID": "",
        "Hardware Version": "",
        "Description": "",
    }

    match = re.search(
        r'NAME:\s*"1"\s+'
        r'DESCR:\s*"([^"]+)"\s+'
        r'PID:\s*(\S+)\s+'
        r'VID:\s*(\S+)\s+'
        r'SN:\s*(\S+)',
        output,
        re.IGNORECASE
    )

    if match:
        data["Description"] = match.group(1)
        data["Model"] = match.group(2)
        data["Hardware Version"] = match.group(3)
        data["Serial Number"] = match.group(4)
        data["Product ID"] = match.group(2)

    return data


# ============================================================
# PARSE MAC ADDRESS TABLE & LLDP AP ISOLATION
# ============================================================

def parse_mac_address_table(output, switch_mac=""):
    port_macs = {}
    clean_switch_mac = re.sub(r"[^0-9a-f]", "", switch_mac.lower())

    for raw_line in output.splitlines():
        line = clean_text(raw_line)
        if not line:
            continue

        lower = line.lower()

        if (
            lower.startswith("vlan")
            or lower.startswith("flags:")
            or lower.startswith("aging")
            or lower.startswith("show mac")
            or line.startswith("-")
            or " cpu" in lower
            or "\tcpu" in lower
            or lower.endswith("self")
        ):
            continue

        mac_match = re.search(
            r"\b([0-9a-f]{2}(?::[0-9a-f]{2}){5}|[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4})\b",
            line,
            re.IGNORECASE
        )
        port_match = re.search(
            r"\b((?:gi|fa|te|tw|eth|fo|hu|po)[0-9/.-]+)\b",
            line,
            re.IGNORECASE
        )

        if not mac_match or not port_match:
            continue

        raw_mac = mac_match.group(1).lower()
        hex_only = re.sub(r"[^0-9a-f]", "", raw_mac)
        if len(hex_only) != 12:
            continue

        if clean_switch_mac and hex_only == clean_switch_mac:
            continue

        formatted_mac = ":".join(hex_only[i:i+2] for i in range(0, 12, 2))
        port_key = normalize_interface_name(port_match.group(1))

        if port_key not in port_macs:
            port_macs[port_key] = []

        if formatted_mac not in port_macs[port_key]:
            port_macs[port_key].append(formatted_mac)

    return port_macs


def get_lldp_port_macs(lldp_neighbors):
    """
    Maps normalized local switch interface (e.g. 'gi1/0/12') to the LLDP
    neighbor's hardware MAC address (such as an Aruba Instant On AP22).
    """
    lldp_map = {}

    for neighbor in lldp_neighbors:
        local_if = normalize_interface_name(neighbor.get("Local Interface", ""))
        dev_id = neighbor.get("Neighbor", "").strip()
        sys_desc = neighbor.get("System Description", "").strip()

        if not local_if or not dev_id:
            continue

        mac_match = re.search(
            r"([0-9a-f]{2}(?::[0-9a-f]{2}){5}|[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}|[0-9a-f]{12})",
            dev_id,
            re.IGNORECASE
        )
        if mac_match:
            hex_only = re.sub(r"[^0-9a-f]", "", mac_match.group(1).lower())
            if len(hex_only) == 12:
                formatted_mac = ":".join(hex_only[i:i+2] for i in range(0, 12, 2))
                is_ap = (
                    hex_only[:6] in ARUBA_OUIS
                    or any(
                        kw in sys_desc.lower()
                        for kw in ("aruba", "instant on", "ap22", "ap11", "ap12", "ap15", "ap25", "access point")
                    )
                )
                lldp_map[local_if] = {
                    "mac": formatted_mac,
                    "is_ap": is_ap,
                    "desc": sys_desc,
                }

    return lldp_map


def format_port_mac_summary(interface, description, port_macs, lldp_port_macs=None):
    if lldp_port_macs is None:
        lldp_port_macs = {}

    if_key = normalize_interface_name(interface)
    macs = port_macs.get(if_key, [])
    lldp_info = lldp_port_macs.get(if_key)
    desc_lower = (description or "").lower()

    is_ap_port = bool(
        re.search(r"(?:^|[^a-z0-9])ap(?:[^a-z0-9]|$)", desc_lower)
        or "aruba" in desc_lower
        or "wifi" in desc_lower
        or (lldp_info and lldp_info["is_ap"])
    )

    # 1. Priority: LLDP-discovered Aruba AP MAC
    if lldp_info and is_ap_port:
        return lldp_info["mac"]

    # 2. Match Aruba/HPE OUI directly from the port's learned MAC table
    if macs:
        aruba_matches = [
            m for m in macs
            if re.sub(r"[^0-9a-f]", "", m.lower())[:6] in ARUBA_OUIS
        ]
        if len(aruba_matches) == 1:
            return aruba_matches[0]
        if len(aruba_matches) > 1 and is_ap_port:
            return aruba_matches[0]

    # 3. Single end-device connected
    if len(macs) == 1:
        return macs[0]

    # 4. Multiple MACs learned
    if len(macs) > 1:
        if lldp_info:
            return f"{lldp_info['mac']} (Uplink/Neighbor)"
        return f"Trunk/Uplink ({len(macs)} MACs)"

    # 5. No MAC learned on port
    if if_key.startswith("po") or any(kw in desc_lower for kw in ("trunk", "uplink")):
        return "MAC Not Found (Trunk/Uplink)"

    return "MAC Not Found"


# ============================================================
# PARSE INTERFACE DESCRIPTIONS & STATUS
# ============================================================

def parse_interface_descriptions(output):
    descriptions = {}

    for raw_line in output.splitlines():
        line = clean_text(raw_line)
        if not line:
            continue

        lower = line.lower()
        if (
            lower.startswith("more:")
            or "<space>" in lower
            or "quit:" in lower
            or "one line:" in lower
            or "show interfaces description" in lower
            or lower.startswith("port")
            or line.startswith("-")
        ):
            continue

        match = re.match(
            r"^((?:Gi|Fa|Te|Tw|Eth|Fo|Hu|Po)[A-Za-z0-9/.-]+)\s+(.*)$",
            line,
            re.IGNORECASE
        )
        if not match:
            continue

        interface = match.group(1).strip()
        description = match.group(2).strip()

        if interface.lower() == "more":
            continue

        descriptions[normalize_interface_name(interface)] = description

    return descriptions


def parse_interface_status(output, hostname, ip, descriptions, port_macs, lldp_port_macs):
    ports = []
    valid_prefixes = ("gi", "fa", "te", "tw", "eth", "fo", "hu", "po")

    for raw_line in output.splitlines():
        line = clean_text(raw_line)
        if not line:
            continue

        lower = line.lower()
        if (
            lower.startswith("more:")
            or "<space>" in lower
            or "quit:" in lower
            or "one line:" in lower
            or "show interfaces status" in lower
            or lower.startswith("port")
            or line.startswith("-")
        ):
            continue

        parts = line.split()
        if not parts:
            continue

        interface = parts[0]
        if not interface.lower().startswith(valid_prefixes):
            continue

        port_type = parts[1] if len(parts) > 1 else ""
        duplex = parts[2] if len(parts) > 2 else ""
        speed = parts[3] if len(parts) > 3 else ""
        negotiation = parts[4] if len(parts) > 4 else ""
        flow_control = parts[5] if len(parts) > 5 else ""
        link_state = parts[6] if len(parts) > 6 else ""
        back_pressure = parts[7] if len(parts) > 7 else ""
        mdix = parts[8] if len(parts) > 8 else ""

        description = descriptions.get(normalize_interface_name(interface), "")
        mac_summary = format_port_mac_summary(interface, description, port_macs, lldp_port_macs)

        ports.append({
            "Hostname": hostname,
            "IP Address": ip,
            "Interface": interface,
            "Description": description,
            "Connected MAC Address": mac_summary,
            "Type": port_type,
            "Status": link_state,
            "Speed": speed,
            "Duplex": duplex,
            "Negotiation": negotiation,
            "Flow Control": flow_control,
            "Back Pressure": back_pressure,
            "MDIX": mdix,
        })

    return ports


# ============================================================
# PARSE CBS350 CDP & LLDP
# ============================================================

def parse_cdp(output, hostname, ip):
    neighbors = []
    current = {
        "Device ID": "",
        "Neighbor IP": "",
        "Platform": "",
        "Capabilities": "",
        "Local Interface": "",
        "Neighbor Interface": "",
        "Holdtime": "",
        "Version": "",
        "Duplex": "",
        "Native VLAN": "",
        "Neighbor Hostname": "",
    }

    def save_neighbor():
        if not (current["Device ID"] or current["Neighbor Hostname"]):
            return
        neighbors.append({
            "Local Hostname": hostname,
            "Local IP": ip,
            "Neighbor Hostname": current["Neighbor Hostname"],
            "Device ID": current["Device ID"],
            "Neighbor IP": current["Neighbor IP"],
            "Platform": current["Platform"],
            "Capabilities": current["Capabilities"],
            "Local Interface": current["Local Interface"],
            "Neighbor Interface": current["Neighbor Interface"],
            "Holdtime": current["Holdtime"],
            "Version": current["Version"],
            "Duplex": current["Duplex"],
            "Native VLAN": current["Native VLAN"],
        })

    for raw_line in output.splitlines():
        line = clean_text(raw_line)
        if not line:
            continue

        if line.startswith("--------------------------------"):
            save_neighbor()
            current = {
                "Device ID": "",
                "Neighbor IP": "",
                "Platform": "",
                "Capabilities": "",
                "Local Interface": "",
                "Neighbor Interface": "",
                "Holdtime": "",
                "Version": "",
                "Duplex": "",
                "Native VLAN": "",
                "Neighbor Hostname": "",
            }
            continue

        if line.startswith("Device-ID:"):
            current["Device ID"] = line.split("Device-ID:", 1)[1].strip()
        elif line.startswith("Platform:"):
            current["Platform"] = line.split("Platform:", 1)[1].strip()
        elif line.startswith("Capabilities:"):
            current["Capabilities"] = line.split("Capabilities:", 1)[1].strip()
        elif line.startswith("Interface:"):
            value = line.split("Interface:", 1)[1].strip()
            match = re.match(
                r"([^,]+),\s*Port ID \(outgoing port\):\s*(.+)",
                value,
                re.IGNORECASE
            )
            if match:
                current["Local Interface"] = match.group(1).strip()
                current["Neighbor Interface"] = match.group(2).strip()
            else:
                current["Local Interface"] = value
        elif line.startswith("Holdtime:"):
            current["Holdtime"] = line.split("Holdtime:", 1)[1].strip()
        elif line.startswith("Version:"):
            current["Version"] = line.split("Version:", 1)[1].strip()
        elif line.startswith("Duplex:"):
            current["Duplex"] = line.split("Duplex:", 1)[1].strip()
        elif line.startswith("Native VLAN:"):
            current["Native VLAN"] = line.split("Native VLAN:", 1)[1].strip()
        elif line.startswith("SysName:"):
            current["Neighbor Hostname"] = line.split("SysName:", 1)[1].strip()
        else:
            ip_match = re.match(r"^\s*IP\s+(\d+\.\d+\.\d+\.\d+)", line, re.IGNORECASE)
            if ip_match:
                current["Neighbor IP"] = ip_match.group(1)

    save_neighbor()
    return neighbors


def parse_lldp(output, hostname, ip):
    neighbors = []
    current = {
        "Neighbor": "",
        "Neighbor IP": "",
        "Platform": "",
        "Local Interface": "",
        "Neighbor Interface": "",
        "System Description": "",
    }

    def save_neighbor():
        if not (current["Neighbor"] or current["Neighbor Interface"] or current["Local Interface"]):
            return
        neighbors.append({
            "Local Hostname": hostname,
            "Local IP": ip,
            "Neighbor": current["Neighbor"],
            "Neighbor IP": current["Neighbor IP"],
            "Platform": current["Platform"],
            "Local Interface": current["Local Interface"],
            "Neighbor Interface": current["Neighbor Interface"],
            "System Description": current["System Description"],
        })

    for raw_line in output.splitlines():
        line = clean_text(raw_line)
        if not line:
            continue

        lower = line.lower()
        if "more:" in lower or "<space>" in lower or "quit:" in lower:
            continue

        if line.startswith("----"):
            save_neighbor()
            current = {
                "Neighbor": "",
                "Neighbor IP": "",
                "Platform": "",
                "Local Interface": "",
                "Neighbor Interface": "",
                "System Description": "",
            }
            continue

        if (
            line.startswith("Device ID:")
            or line.startswith("Device-ID:")
            or line.startswith("Chassis ID:")
        ):
            save_neighbor()
            current = {
                "Neighbor": "",
                "Neighbor IP": "",
                "Platform": "",
                "Local Interface": "",
                "Neighbor Interface": "",
                "System Description": "",
            }
            current["Neighbor"] = line.split(":", 1)[1].strip()
        elif line.startswith("System Name:") and not current["Neighbor"]:
            current["Neighbor"] = line.split(":", 1)[1].strip()
        elif line.startswith("Local Interface:") or line.startswith("Local Port:"):
            current["Local Interface"] = line.split(":", 1)[1].strip()
        elif line.startswith("Port ID:"):
            current["Neighbor Interface"] = line.split(":", 1)[1].strip()
        elif line.startswith("Port Description:") and not current["System Description"]:
            current["System Description"] = line.split(":", 1)[1].strip()
        elif line.startswith("System Description:"):
            current["System Description"] = line.split(":", 1)[1].strip()
        elif line.startswith("Management Address:"):
            current["Neighbor IP"] = line.split(":", 1)[1].strip()
        else:
            ip_match = re.search(r"\b(\d+\.\d+\.\d+\.\d+)\b", line)
            if ip_match and not current["Neighbor IP"]:
                current["Neighbor IP"] = ip_match.group(1)

    save_neighbor()
    return neighbors


# ============================================================
# COLLECT ONE SWITCH
# ============================================================

def collect_switch(ip, username, password):
    transport = None
    channel = None

    result = {
        "success": False,
        "ip": ip,
        "switch": {},
        "ports": [],
        "cdp": [],
        "lldp": [],
        "error": "",
    }

    try:
        print(f"[START] Connecting to {ip}")
        transport, channel = open_authenticated_shell(ip, username, password)
        print(f"{GREEN}[LOGIN SUCCESS] {ip}{RESET}")

        print("[COMMAND] show system")
        system_output = send_command(channel, "show system", 2)
        system = parse_system(system_output)
        hostname = system["System Name"] or "Unknown"
        print(f"[HOSTNAME] {hostname}")

        print("[COMMAND] show version")
        version_output = send_command(channel, "show version", 2)
        firmware = parse_version(version_output)

        print("[COMMAND] show inventory")
        inventory_output = send_command(channel, "show inventory", 2)
        inventory = parse_inventory(inventory_output)

        print("[COMMAND] show cdp neighbors detail")
        cdp_output = send_command(channel, "show cdp neighbors detail", 2)
        cdp = parse_cdp(cdp_output, hostname, ip)
        print(f"[CDP] {len(cdp)} neighbors")

        print("[COMMAND] show lldp neighbors detail")
        lldp_output = send_command(channel, "show lldp neighbors detail", 2)
        lldp = parse_lldp(lldp_output, hostname, ip)
        lldp_port_macs = get_lldp_port_macs(lldp)
        print(f"[LLDP] {len(lldp)} neighbors")

        print("[COMMAND] show mac address-table")
        mac_output = send_command(channel, "show mac address-table", 2)
        port_macs = parse_mac_address_table(mac_output, system["System MAC Address"])
        print(f"[MAC TABLE] {sum(len(v) for v in port_macs.values())} MAC entries across {len(port_macs)} ports")

        print("[COMMAND] show interfaces description")
        description_output = send_command(channel, "show interfaces description", 2)
        descriptions = parse_interface_descriptions(description_output)
        print(f"[DESCRIPTIONS] {len(descriptions)}")

        print("[COMMAND] show interfaces status")
        status_output = send_command(channel, "show interfaces status", 2)
        ports = parse_interface_status(
            status_output, hostname, ip, descriptions, port_macs, lldp_port_macs
        )

        existing = {normalize_interface_name(row["Interface"]) for row in ports}

        for interface, description in descriptions.items():
            if interface not in existing:
                mac_summary = format_port_mac_summary(
                    interface, description, port_macs, lldp_port_macs
                )
                ports.append({
                    "Hostname": hostname,
                    "IP Address": ip,
                    "Interface": interface,
                    "Description": description,
                    "Connected MAC Address": mac_summary,
                    "Type": "",
                    "Status": "",
                    "Speed": "",
                    "Duplex": "",
                    "Negotiation": "",
                    "Flow Control": "",
                    "Back Pressure": "",
                    "MDIX": "",
                })

        switch_record = {
            "Hostname": hostname,
            "IP Address": ip,
            "Model": (inventory["Model"] or system["System Model"]),
            "Serial Number": inventory["Serial Number"],
            "Product ID": inventory["Product ID"],
            "Hardware Version": inventory["Hardware Version"],
            "Firmware Version": firmware,
            "System Description": system["System Description"],
            "Uptime": system["System Up Time"],
            "System Contact": system["System Contact"],
            "System Location": system["System Location"],
            "MAC Address": system["System MAC Address"],
            "System Object ID": system["System Object ID"],
        }

        result["success"] = True
        result["switch"] = switch_record
        result["ports"] = ports
        result["cdp"] = cdp
        result["lldp"] = lldp

        print()
        print(f"{GREEN}[SUCCESS] {hostname} ({ip}){RESET}")
        print(f"          Model: {switch_record['Model']}")
        print(f"          Serial: {switch_record['Serial Number']}")
        print(f"          Firmware: {switch_record['Firmware Version']}")
        print(f"          Port records: {len(ports)}")
        print(f"          Descriptions: {len(descriptions)}")
        print(f"          CDP neighbors: {len(cdp)}")
        print(f"          LLDP neighbors: {len(lldp)}")

    except Exception as error:
        result["error"] = clean_text(str(error))
        print()
        print(f"{RED}[FAILED] {ip}{RESET}")
        print(f"         {error}")

    finally:
        if channel:
            try:
                channel.close()
            except Exception:
                pass
        if transport:
            try:
                transport.close()
            except Exception:
                pass

    return result


# ============================================================
# FORMAT EXCEL WORKSHEETS
# ============================================================

def format_excel(writer):
    workbook = writer.book

    header_fill = PatternFill(
        start_color="1F4E78",
        end_color="1F4E78",
        fill_type="solid"
    )
    header_font = Font(
        name="Calibri",
        size=11,
        bold=True,
        color="FFFFFF"
    )

    even_row_fill = PatternFill(
        start_color="D9E1F2",
        end_color="D9E1F2",
        fill_type="solid"
    )
    odd_row_fill = PatternFill(
        start_color="FFFFFF",
        end_color="FFFFFF",
        fill_type="solid"
    )
    body_font = Font(
        name="Calibri",
        size=10,
        color="000000"
    )

    thin_side = Side(style="thin", color="8EA9DB")
    medium_blue = Side(style="medium", color="1F4E78")

    for worksheet in workbook.worksheets:
        worksheet.views.sheetView[0].showGridLines = False
        worksheet.freeze_panes = "A2"

        max_row = worksheet.max_row
        max_col = worksheet.max_column

        if max_row > 1 and max_col >= 1:
            worksheet.auto_filter.ref = worksheet.dimensions

        for row_idx in range(1, max_row + 1):
            is_header = row_idx == 1
            worksheet.row_dimensions[row_idx].height = 24 if is_header else 20

            for col_idx in range(1, max_col + 1):
                cell = worksheet.cell(row=row_idx, column=col_idx)

                top_border = medium_blue if row_idx == 1 else thin_side
                bottom_border = medium_blue if row_idx in (1, max_row) else thin_side
                left_border = medium_blue if col_idx == 1 else thin_side
                right_border = medium_blue if col_idx == max_col else thin_side

                cell.border = Border(
                    top=top_border,
                    bottom=bottom_border,
                    left=left_border,
                    right=right_border,
                )

                if is_header:
                    cell.fill = header_fill
                    cell.font = header_font
                    cell.alignment = Alignment(
                        horizontal="left",
                        vertical="center",
                        wrap_text=True
                    )
                else:
                    cell.fill = even_row_fill if row_idx % 2 == 0 else odd_row_fill
                    cell.font = body_font
                    cell.alignment = Alignment(
                        horizontal="left",
                        vertical="center"
                    )

        for col_idx in range(1, max_col + 1):
            column_letter = worksheet.cell(row=1, column=col_idx).column_letter
            max_length = 0

            for row_idx in range(1, max_row + 1):
                val = worksheet.cell(row=row_idx, column=col_idx).value
                if val is not None:
                    lines = str(val).splitlines() or [str(val)]
                    longest_line = max(len(line) for line in lines)
                    if longest_line > max_length:
                        max_length = longest_line

            worksheet.column_dimensions[column_letter].width = max(max_length + 5, 14)


# ============================================================
# MAIN
# ============================================================

def main():
    print()
    print("=" * 70)
    print("       CISCO NETWORK DISCOVERY & INVENTORY")
    print("=" * 70)
    print()
    print(f"Switches configured: {len(SWITCH_IPS)}")
    print(f"Parallel connections: {MAX_WORKERS}")
    print()

    while True:
        exporter_name = input("Enter Report Exporter Full Name: ").strip()
        if exporter_name:
            break
        print(f"{RED}[ERROR] Exporter full name is required for record keeping.{RESET}")

    print()
    username, password = verify_cisco_credentials()

    safe_exporter = re.sub(r'[\\/*?:"<>|]', "", exporter_name).strip()
    safe_exporter = re.sub(r"\s+", "_", safe_exporter)
    now = datetime.now()
    month_abbr = now.strftime("%b").lower()
    date_time_str = now.strftime(f"{month_abbr}_%d_%Y_%H_%M_%S")
    excel_file = DESKTOP / f"cisco_Inventory_{date_time_str}_by_{safe_exporter}.xlsx"

    print("Excel report will be saved to:")
    print(excel_file)
    print()
    print("Starting discovery...")
    print()

    results = []

    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
        futures = {
            executor.submit(collect_switch, ip, username, password): ip
            for ip in SWITCH_IPS
        }

        for future in as_completed(futures):
            ip = futures[future]
            try:
                results.append(future.result())
            except Exception as error:
                results.append({
                    "success": False,
                    "ip": ip,
                    "switch": {},
                    "ports": [],
                    "cdp": [],
                    "lldp": [],
                    "error": str(error),
                })

    switch_rows = []
    port_rows = []
    cdp_rows = []
    lldp_rows = []
    failed_rows = []

    for result in results:
        if result["success"]:
            switch_rows.append(result["switch"])
            port_rows.extend(result["ports"])
            cdp_rows.extend(result["cdp"])
            lldp_rows.extend(result["lldp"])
        else:
            failed_rows.append({
                "IP Address": result["ip"],
                "Error": result["error"],
            })

    df_switch = clean_dataframe(pd.DataFrame(switch_rows))
    df_ports = clean_dataframe(pd.DataFrame(port_rows))
    df_cdp = clean_dataframe(pd.DataFrame(cdp_rows))
    df_lldp = clean_dataframe(pd.DataFrame(lldp_rows))
    df_failed = clean_dataframe(pd.DataFrame(failed_rows))

    total_switches = len(SWITCH_IPS)
    successful = len(switch_rows)
    failed = len(failed_rows)
    total_ports = len(port_rows)

    ports_with_description = sum(
        1 for row in port_rows if row.get("Description", "").strip()
    )

    connected_ports = sum(
        1 for row in port_rows if row.get("Status", "").lower() in ("up", "connected")
    )

    ports_with_mac = sum(
        1 for row in port_rows
        if row.get("Connected MAC Address", "") and not row.get("Connected MAC Address", "").startswith("MAC Not Found")
    )

    cdp_count = len(cdp_rows)
    lldp_count = len(lldp_rows)

    df_summary = pd.DataFrame({
        "Metric": [
            "Report Exported By",
            "Report Generated",
            "Total Switches",
            "Successful Switches",
            "Failed Switches",
            "Total Port Records",
            "Ports With Description",
            "Connected Ports",
            "Ports With Learned MAC",
            "CDP Neighbors",
            "LLDP Neighbors",
            "Excel File",
        ],
        "Value": [
            clean_text(exporter_name),
            datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            total_switches,
            successful,
            failed,
            total_ports,
            ports_with_description,
            connected_ports,
            ports_with_mac,
            cdp_count,
            lldp_count,
            str(excel_file),
        ],
    })

    print()
    print("Creating Excel report...")

    with pd.ExcelWriter(excel_file, engine="openpyxl") as writer:
        df_summary.to_excel(writer, sheet_name="Summary", index=False)
        df_switch.to_excel(writer, sheet_name="Switch Inventory", index=False)
        df_ports.to_excel(writer, sheet_name="Port Inventory", index=False)
        df_cdp.to_excel(writer, sheet_name="CDP Neighbors", index=False)
        df_lldp.to_excel(writer, sheet_name="LLDP Neighbors", index=False)
        df_failed.to_excel(writer, sheet_name="Failed Devices", index=False)

        format_excel(writer)

    print()
    print("=" * 70)
    print(f"{GREEN}             SCAN COMPLETED{RESET}")
    print("=" * 70)
    print()
    print(f"Exported by            : {exporter_name}")
    print(f"Total switches         : {total_switches}")
    print(f"Successful             : {successful}")
    print(f"Failed                 : {failed}")
    print(f"Total port records     : {total_ports}")
    print(f"Ports with description : {ports_with_description}")
    print(f"Connected ports        : {connected_ports}")
    print(f"Ports with learned MAC : {ports_with_mac}")
    print(f"CDP neighbors          : {cdp_count}")
    print(f"LLDP neighbors         : {lldp_count}")
    print()
    print(f"{GREEN}Excel report created successfully!{RESET}")
    print()
    print("Saved to:")
    print(excel_file)
    print()
    print("Opening Excel report automatically...")

    try:
        os.startfile(str(excel_file))
        print(f"{GREEN}[OK] Excel report opened successfully.{RESET}")
    except Exception as error:
        print(f"{RED}[WARNING] Could not open Excel automatically.{RESET}")
        print(f"          {error}")

    print()
    print("=" * 70)
    print()
    print("SCAN FINISHED.")
    print("This window will remain open.")
    input("Press ENTER to close this window...")


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        print()
        print("=" * 70)
        print(f"{RED}PROGRAM ERROR{RESET}")
        print("=" * 70)
        print()
        print(error)
        print()
        input("Press ENTER to close this window...")
