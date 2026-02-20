import winreg
import hashlib
import os

def get_file_hash(file_path):
    """
    Forensic Integrity Check (Requirement: hashlib).
    Calculates SHA-256 for the executable linked in the registry.
    """
    try:
        # Clean path: remove quotes and arguments like /silent or -auto
        clean_path = file_path.split(' ')[0].replace('"', '')
        if os.path.exists(clean_path):
            with open(clean_path, "rb") as f:
                return hashlib.sha256(f.read()).hexdigest()
    except Exception:
        return "N/A"
    return "File_Not_Found"

def scan_registry(hive_name, path):
    """
    Registry Auditing (Requirement: winreg).
    Captures names, values, and forensic hashes for a specific path.
    """
    hives = {
        "HKEY_LOCAL_MACHINE": winreg.HKEY_LOCAL_MACHINE,
        "HKEY_CURRENT_USER": winreg.HKEY_CURRENT_USER
    }
    
    results = {}
    try:
        # KEY_WOW64_64KEY ensures we see the true 64-bit registry (Industry Standard)
        key = winreg.OpenKey(hives[hive_name], path, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY)
        i = 0
        while True:
            try:
                name, value, _ = winreg.EnumValue(key, i)
                # Store value and immediately perform forensic hashing
                results[name] = {
                    "value": str(value),
                    "hash": get_file_hash(str(value)) if "\\" in str(value) else "N/A"
                }
                i += 1
            except OSError:
                break # Reached end of registry values
        winreg.CloseKey(key)
    except Exception as e:
        # This handles cases where keys might be missing or access is denied
        pass
    return results