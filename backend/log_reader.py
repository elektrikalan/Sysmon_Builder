"""Sysmon log reader — reads logs from Windows Event Viewer."""

import subprocess
import json
import os
import tempfile
from typing import Optional


def read_sysmon_logs(max_events: int = 200, event_id: Optional[int] = None) -> dict:
    """Read Sysmon logs from Windows Event Log.
    
    Uses an elevated PowerShell approach: first tries Get-WinEvent directly,
    if access denied, tries wevtutil with XML parsing.
    """

    # Method 1: Try Get-WinEvent (works if running as admin)
    result = _try_get_winevent(max_events, event_id)
    if result["success"] or "yönetici" in result.get("message", "").lower():
        return result

    # Method 2: Try wevtutil with XML output
    result2 = _try_wevtutil(max_events, event_id)
    if result2["success"]:
        return result2

    # Return first error with admin hint
    if "erişim" in result.get("message", "").lower() or "access" in result.get("message", "").lower():
        return {
            "success": False, "logs": [], "count": 0,
            "message": "Sysmon loglarına erişim engellendi. Uygulamayı yönetici (admin) olarak çalıştırın.\n"
                       "Başlat → PowerShell (Yönetici) → cd proje_dizini → python main.py"
        }
    return result


def _try_get_winevent(max_events: int, event_id: Optional[int]) -> dict:
    """Try reading logs with Get-WinEvent."""
    try:
        if event_id:
            filter_ht = f"@{{LogName='Microsoft-Windows-Sysmon/Operational'; Id={event_id}}}"
        else:
            filter_ht = "@{LogName='Microsoft-Windows-Sysmon/Operational'}"

        # Write script to temp file to avoid encoding issues
        script = f"""
$ErrorActionPreference = 'Stop'
try {{
    $events = Get-WinEvent -FilterHashtable {filter_ht} -MaxEvents {max_events}
    $results = @()
    foreach ($evt in $events) {{
        $xml = [xml]$evt.ToXml()
        $eventData = @{{}}
        foreach ($d in $xml.Event.EventData.Data) {{
            if ($d.Name) {{ $eventData[$d.Name] = $d.'#text' }}
        }}
        $obj = @{{
            TimeCreated = $evt.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')
            EventId = $evt.Id
            Computer = $evt.MachineName
            Level = $evt.LevelDisplayName
            EventData = $eventData
        }}
        $results += $obj
    }}
    $results | ConvertTo-Json -Depth 4 -Compress
}} catch {{
    Write-Error $_.Exception.Message
    exit 1
}}
"""
        # Use temp file to avoid PowerShell escaping issues
        script_path = os.path.join(tempfile.gettempdir(), "sysmon_reader.ps1")
        with open(script_path, "w", encoding="utf-8-sig") as f:
            f.write(script)

        result = subprocess.run(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass",
             "-File", script_path],
            capture_output=True, text=True, timeout=30,
            encoding="utf-8", errors="replace"
        )

        # Clean up
        try:
            os.unlink(script_path)
        except OSError:
            pass

        if result.returncode != 0:
            stderr = result.stderr.strip()
            if "No events were found" in stderr or "NoMatchingEventsFound" in stderr:
                return {"success": True, "logs": [], "count": 0, "message": "Sysmon logu bulunamadı."}
            if "Access" in stderr or "denied" in stderr.lower() or "engellendi" in stderr:
                return {"success": False, "logs": [], "count": 0,
                        "message": "Erişim engellendi — yönetici yetkisi gerekli."}
            return {"success": False, "logs": [], "count": 0, "message": f"PowerShell hatası: {stderr[:300]}"}

        output = result.stdout.strip()
        if not output:
            return {"success": True, "logs": [], "count": 0}

        # Parse JSON output
        try:
            data = json.loads(output)
            # Ensure it's a list
            if isinstance(data, dict):
                data = [data]
            return {"success": True, "logs": data, "count": len(data)}
        except json.JSONDecodeError:
            return {"success": False, "logs": [], "count": 0,
                    "message": "JSON parse hatası. Çıktı uzunluğu: " + str(len(output))}

    except subprocess.TimeoutExpired:
        return {"success": False, "logs": [], "count": 0, "message": "Zaman aşımı (30s)"}
    except Exception as e:
        return {"success": False, "logs": [], "count": 0, "message": str(e)[:300]}


def _try_wevtutil(max_events: int, event_id: Optional[int]) -> dict:
    """Fallback: try reading with wevtutil and parse XML."""
    import xml.etree.ElementTree as ET

    try:
        cmd = ["wevtutil", "qe", "Microsoft-Windows-Sysmon/Operational",
               f"/c:{max_events}", "/f:xml", "/rd:true"]

        if event_id:
            query = f"*[System[EventID={event_id}]]"
            cmd = ["wevtutil", "qe", "Microsoft-Windows-Sysmon/Operational",
                   f"/c:{max_events}", "/f:xml", "/rd:true", f"/q:{query}"]

        result = subprocess.run(
            cmd, capture_output=True, text=True, timeout=30,
            encoding="utf-8", errors="replace"
        )

        if result.returncode != 0:
            return {"success": False, "logs": [], "count": 0,
                    "message": result.stderr.strip()[:300]}

        xml_text = result.stdout.strip()
        if not xml_text:
            return {"success": True, "logs": [], "count": 0}

        # wevtutil outputs multiple <Event> elements, wrap in root
        wrapped = f"<Events>{xml_text}</Events>"
        try:
            root = ET.fromstring(wrapped)
        except ET.ParseError:
            return {"success": False, "logs": [], "count": 0,
                    "message": "XML parse hatası"}

        ns = {"ns": "http://schemas.microsoft.com/win/2004/08/events/event"}
        logs = []

        for event_el in root.findall(".//ns:Event", ns):
            sys_el = event_el.find("ns:System", ns)
            data_el = event_el.find("ns:EventData", ns)

            entry = {
                "EventId": int(sys_el.findtext("ns:EventID", "0", ns)) if sys_el is not None else 0,
                "TimeCreated": "",
                "Computer": sys_el.findtext("ns:Computer", "", ns) if sys_el is not None else "",
                "Level": "",
                "EventData": {}
            }

            tc = sys_el.find("ns:TimeCreated", ns) if sys_el is not None else None
            if tc is not None:
                raw_time = tc.get("SystemTime", "")
                entry["TimeCreated"] = raw_time[:19].replace("T", " ") if raw_time else ""

            if data_el is not None:
                for d in data_el.findall("ns:Data", ns):
                    name = d.get("Name", "")
                    if name:
                        entry["EventData"][name] = d.text or ""

            logs.append(entry)

        return {"success": True, "logs": logs, "count": len(logs)}

    except subprocess.TimeoutExpired:
        return {"success": False, "logs": [], "count": 0, "message": "Zaman aşımı (30s)"}
    except Exception as e:
        return {"success": False, "logs": [], "count": 0, "message": str(e)[:300]}


def get_sysmon_status() -> dict:
    """Check if Sysmon is installed and running."""
    try:
        result = subprocess.run(
            ["powershell", "-NoProfile", "-Command",
             "Get-Service Sysmon* -ErrorAction SilentlyContinue | "
             "Select-Object Name, Status, DisplayName | ConvertTo-Json -Compress"],
            capture_output=True, text=True, timeout=10,
            encoding="utf-8", errors="replace"
        )
        output = result.stdout.strip()
        if not output:
            return {"installed": False, "running": False, "service": None}

        svc = json.loads(output)
        if isinstance(svc, list):
            svc = svc[0] if svc else None
        if svc:
            return {
                "installed": True,
                "running": svc.get("Status") == 4,
                "service": svc.get("DisplayName", svc.get("Name", "Sysmon"))
            }
        return {"installed": False, "running": False, "service": None}
    except Exception:
        return {"installed": False, "running": False, "service": None}


def read_current_sysmon_config() -> dict:
    """Read the currently active Sysmon configuration XML.
    Sysmon natively doesn't export XML. We fetch the path from Event ID 16 or by parsing sysmon -c output."""
    import re
    import os

    # Method 1: Try Event ID 16
    try:
        ps_script = (
            "$evt = Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=16} -MaxEvents 1 -ErrorAction SilentlyContinue; "
            "if ($evt) { "
            "  [xml]$x = $evt.ToXml(); "
            "  $configPath = ($x.Event.EventData.Data | Where-Object { $_.Name -eq 'Configuration' }).'#text'; "
            "  if ($configPath -and (Test-Path $configPath)) { "
            "    Get-Content $configPath -Raw "
            "  } "
            "}"
        )
        
        result = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps_script],
            capture_output=True, text=True, timeout=10,
            encoding="utf-8", errors="replace"
        )
        
        output = result.stdout.strip()
        if result.returncode == 0 and output.startswith("<") and "Sysmon" in output:
            return {"success": True, "config": output}
    except Exception:
        pass

    # Method 2: Try parsing 'sysmon -c' or 'sysmon64 -c' output for the config file path
    try:
        for cmd in ["sysmon64", "sysmon"]:
            result = subprocess.run(
                [cmd, "-c"], capture_output=True, text=True, timeout=10,
                encoding="utf-8", errors="replace"
            )
            output = result.stdout
            
            # Look for: - Config file:  C:\path\to\file.xml
            match = re.search(r"-\s+Config file:\s+(.+)", output, re.IGNORECASE)
            if match:
                config_path = match.group(1).strip()
                if os.path.exists(config_path):
                    with open(config_path, "r", encoding="utf-8", errors="replace") as f:
                        xml_content = f.read().strip()
                        if xml_content.startswith("<") and "Sysmon" in xml_content:
                            return {"success": True, "config": xml_content}
            
            # If we successfully ran the command but no valid path was found, we can break
            if "System Monitor" in output:
                break
    except Exception:
        pass

    return {
        "success": False, 
        "config": "", 
        "message": "Aktif Sysmon konfigürasyonu (XML dosyası) bulunamadı. Orijinal dosya silinmiş veya taşınmış olabilir. Lütfen bir XML dosyasını manuel olarak içe aktarın."
    }
