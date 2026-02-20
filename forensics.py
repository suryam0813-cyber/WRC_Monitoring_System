import hashlib
import os

def get_file_hash(file_path):
    """Forensic Integrity: Generates SHA-256 hash of the target file."""
    try:
        # Clean path from quotes or arguments
        clean_path = file_path.split(' ')[0].replace('"', '')
        if os.path.exists(clean_path):
            with open(clean_path, "rb") as f:
                return hashlib.sha256(f.read()).hexdigest()
    except:
        return "N/A"
    return "File_Not_Found"

def analyze_malware_pattern(value_data):
    """Step 4: Change Analysis against known malware behaviors."""
    suspicious_indicators = [".vbs", ".ps1", ".bat", "powershell", "temp", "appdata"]
    detected_patterns = []
    
    val_lower = str(value_data).lower()
    for indicator in suspicious_indicators:
        if indicator in val_lower:
            detected_patterns.append(indicator)
            
    return detected_patterns