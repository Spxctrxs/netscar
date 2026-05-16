from flask import Flask, jsonify, send_from_directory
import nmap
import subprocess
import threading
import os
import requests
from datetime import datetime

app = Flask(__name__, static_folder='static')

devices = []
known_macs = set()
last_scan = None

# ==================== HELPER FUNCTIONS (Fuwak this. Fix later or smth) ====================

def get_local_subnet():
    try:
        if os.name == 'nt':
            output = subprocess.check_output("ipconfig", shell=True).decode()
            for line in output.splitlines():
                if "IPv4 Address" in line:
                    ip = line.split(":")[1].strip()
                    return ip.rsplit('.', 1)[0] + '.0/24'
        else:
            output = subprocess.check_output("ip route", shell=True).decode()
            for line in output.splitlines():
                if "default via" in line and "src" in line:
                    parts = line.split()
                    for i, p in enumerate(parts):
                        if p == "src":
                            ip = parts[i+1]
                            return ip.rsplit('.', 1)[0] + '.0/24'
    except:
        pass
    return "192.168.1.0/24"


def get_vendor_from_mac(mac):
    """Try local nmap first, then online API as fallback"""
    if mac == "Unknown" or not mac:
        return "Unknown"
    
    # Trying online lookup (Barely works for shi)
    try:
        response = requests.get(f"https://api.macvendors.com/{mac}", timeout=3)
        if response.status_code == 200:
            return response.text.strip()[:40]
    except:
        pass
    
    return "Unknown Vendor"


def get_device_type(vendor):
    if not vendor or vendor == "Unknown":
        return "Unknown Device"
    v = vendor.lower()
    if any(x in v for x in ['apple', 'iphone', 'macbook', 'ipad', 'airpod']):
        return "Apple Device"
    elif any(x in v for x in ['samsung', 'huawei', 'xiaomi', 'oppo', 'realme', 'oneplus']):
        return "Android Device"
    elif any(x in v for x in ['tp-link', 'd-link', 'netgear', 'asus', 'mercusys', 'zyxel']):
        return "Router / Access Point"
    elif any(x in v for x in ['intel', 'dell', 'hp', 'lenovo', 'acer', 'msi']):
        return "Computer / Laptop"
    elif any(x in v for x in ['amazon', 'echo', 'ring', 'google']):
        return "Smart Home Device"
    return "Unknown Device"


def scan_network():
    global devices, last_scan, known_macs
    nm = nmap.PortScanner()
    subnet = get_local_subnet()
    
    print(f"[NetScar] Starting scan on {subnet} ...")
    try:
        # Better arguments for local network discovery
        nm.scan(hosts=subnet, arguments='-sn -T4 --min-hostgroup 50')
        
        new_devices = []
        new_count = 0

        for host in nm.all_hosts():
            if nm[host].state() != 'up':
                continue
                
            mac = nm[host]['addresses'].get('mac', 'Unknown')
            vendor = "Unknown"
            
            if mac != "Unknown":
                vendor = get_vendor_from_mac(mac)
            
            device_type = get_device_type(vendor)
            is_new = mac != "Unknown" and mac not in known_macs

            if is_new and mac != "Unknown":
                known_macs.add(mac)
                new_count += 1
                print(f"[ALERT] NEW DEVICE → {host} | {vendor}")

            new_devices.append({
                "ip": host,
                "mac": mac,
                "vendor": vendor,
                "type": device_type,
                "status": "online",
                "is_new": is_new,
                "last_seen": datetime.now().strftime("%H:%M:%S")
            })

        devices = new_devices
        last_scan = datetime.now()
        print(f"[NetScar] Scan completed → {len(devices)} devices | {new_count} new devices detected")

    except Exception as e:
        print(f"[NetScar] Error during scan: {e}")


# ==================== ROUTES ====================

@app.route('/')
def index():
    return send_from_directory('static', 'index.html')


@app.route('/api/devices')
def get_devices():
    return jsonify({
        "devices": devices,
        "last_scan": last_scan.strftime("%H:%M:%S") if last_scan else "Never"
    })


@app.route('/api/scan', methods=['POST'])
def trigger_scan():
    thread = threading.Thread(target=scan_network, daemon=True)
    thread.start()
    return jsonify({"status": "scanning", "message": "Network scan started"})


@app.route('/api/ping/<ip>')
def ping_device(ip):
    try:
        count_flag = "-n 1" if os.name == 'nt' else "-c 1"
        timeout_flag = "-w 2" if os.name == 'nt' else "-W 2"
        subprocess.check_output(f"ping {count_flag} {timeout_flag} {ip}", 
                              shell=True, timeout=4)
        return jsonify({"success": True, "response": "Reply received"})
    except:
        return jsonify({"success": False, "response": "No response"})


# ==================== START SERVER ====================

if __name__ == '__main__':
    print("="*70)
    print("NetScar v0.1 Starting...")
    print("Run PowerShell as Administrator for best MAC detection")
    print("="*70)
    
    scan_network()   # Initial scan
    
    from waitress import serve
    serve(app, host='0.0.0.0', port=5000)