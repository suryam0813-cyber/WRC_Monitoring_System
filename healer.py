import winreg
from colorama import Fore

HIVES = {
    "HKEY_LOCAL_MACHINE": winreg.HKEY_LOCAL_MACHINE,
    "HKEY_CURRENT_USER": winreg.HKEY_CURRENT_USER
}

def delete_unauthorized_value(hive_name, path, value_name):
    """Practical Technique: Automated Remediation of unauthorized entries."""
    try:
        key = winreg.OpenKey(HIVES[hive_name], path, 0, winreg.KEY_SET_VALUE | winreg.KEY_WOW64_64KEY)
        winreg.DeleteValue(key, value_name)
        winreg.CloseKey(key)
        print(Fore.GREEN + f"[*] AUTO-HEAL: Deleted malicious value: {value_name}")
        return True
    except Exception as e:
        print(Fore.RED + f"[!] AUTO-HEAL FAILED: {e}")
        return False

def reset_security_policy(hive_name, path, value_name, original_value):
    """Practical Technique: Detecting and reversing configuration tampering."""
    try:
        key = winreg.OpenKey(HIVES[hive_name], path, 0, winreg.KEY_SET_VALUE | winreg.KEY_WOW64_64KEY)
        winreg.SetValueEx(key, value_name, 0, winreg.REG_DWORD, int(original_value))
        winreg.CloseKey(key)
        print(Fore.GREEN + f"[*] AUTO-HEAL: Security policy '{value_name}' restored.")
    except Exception as e:
        print(Fore.RED + f"[!] AUTO-HEAL FAILED: {e}")