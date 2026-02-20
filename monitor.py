import winreg
import json
import time
import os
import datetime
from colorama import Fore, Style, init

# Import our custom modules
import scanner   # For winreg and hashlib
import forensics # For malware pattern analysis
import healer    # For automated remediation

init(autoreset=True)

def load_config():
    """Step 1: Define Sensitive Registry Keys."""
    base_dir = os.path.dirname(os.path.abspath(__file__))
    config_path = os.path.join(base_dir, 'config.json')
    with open(config_path, 'r') as f:
        return json.load(f)

def log_to_csv(timestamp, status, path, risk, pattern, file_hash):
    """Step 6: Final Reporting (Consolidated Log)."""
    report_path = "logs/final_report.csv"
    os.makedirs("logs", exist_ok=True)
    file_exists = os.path.isfile(report_path)
    with open(report_path, "a") as f:
        if not file_exists:
            f.write("Timestamp,Status,Key_Path,Risk_Level,Pattern_Detected,File_Hash\n")
        f.write(f"{timestamp},{status},{path},{risk},{pattern},{file_hash}\n")

def run_monitor():
    config = load_config()
    baseline_file = 'baseline.json'
    
    # STEP 2: Baseline Creation
    if not os.path.exists(baseline_file):
        print(Fore.CYAN + "[*] No baseline found. Capturing initial snapshot...")
        # Dictionary comprehension to scan all keys in the config
        baseline = {item['label']: scanner.scan_registry(item['hive'], item['path']) for item in config['watchlist']}
        with open(baseline_file, 'w') as f:
            json.dump(baseline, f, indent=4)
        print(Fore.GREEN + "[+] Baseline created successfully.")
    else:
        with open(baseline_file, 'r') as f:
            baseline = json.load(f)

    print(Fore.WHITE + Style.BRIGHT + "\n[!] WRC Monitoring System Active. Press Ctrl+C to exit.")
    
    # STEP 3: Continuous Monitoring Loop
    try:
        while True:
            for item in config['watchlist']:
                live_data = scanner.scan_registry(item['hive'], item['path'])
                base_section = baseline.get(item['label'], {})
                
                for key_name, data in live_data.items():
                    full_path = f"{item['path']}\\{key_name}"
                    
                    # Detect Changes (Add/Modify)
                    if key_name not in base_section or base_section[key_name]['value'] != data['value']:
                        timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                        status = "MODIFIED" if key_name in base_section else "NEW_ENTRY"
                        
                        # STEP 4: Change Analysis (Malware Behavior Patterns)
                        patterns = forensics.analyze_malware_pattern(data['value'])
                        risk = "High" if (patterns or "0" in data['value']) else item.get('risk', 'Low')
                        pattern_str = "|".join(patterns) if patterns else "None"
                        
                        # Output Alert
                        color = Fore.RED if risk in ["High", "Critical"] else Fore.YELLOW
                        print(color + f"[{timestamp}] ALERT: {status} in {item['label']}")
                        print(color + f" > Path: {full_path}\n > Risk: {risk}\n > Hash: {data['hash']}")

                        # STEP 5: Alert/Log Generation
                        log_to_csv(timestamp, status, full_path, risk, pattern_str, data['hash'])
                        
                        # --- UPDATED AUTO-HEAL TRIGGER ---
                        # If it's a NEW ENTRY in a Startup key, we heal it REGARDLESS of the risk score.
                        if status == "NEW_ENTRY" and "Startup" in item['label']:
                            print(Fore.LIGHTRED_EX + f"[!] CRITICAL: Unauthorized Startup detected: {key_name}")
                            print(Fore.LIGHTRED_EX + "[!] INITIATING AUTO-HEAL PROTOCOL...")
                            healer.delete_unauthorized_value(item['hive'], item['path'], key_name)
                        
                        # Otherwise, heal based on the High/Critical risk score (e.g., Defender policy tampering)
                        elif risk in ["High", "Critical"]:
                            print(Fore.LIGHTRED_EX + "[!] HIGH RISK DETECTED: INITIATING AUTO-HEAL...")
                            if item['label'] == "Defender_Policy":
                                # Restore to baseline value if known, else default to 0 (Enabled)
                                original = base_section.get(key_name, {}).get("value", "0")
                                healer.reset_security_policy(item['hive'], item['path'], key_name, original)
                        
                        # Update Baseline dictionary for next loop iteration
                        base_section[key_name] = data
            
            time.sleep(config.get('poll_interval', 10))
            
    except KeyboardInterrupt:
        print(Fore.CYAN + "\n[!] Shutting down monitoring system safely.")

if __name__ == "__main__":
    run_monitor()