# ─── Sysmon Event Definitions ────────────────────────────────────────────────

SYSMON_EVENTS = [
    {
        "id": 1, "name": "ProcessCreate", "tag": "ProcessCreate",
        "description": "Bir process oluşturulduğunda tetiklenir. CommandLine, parent process ve hash bilgilerini içerir.",
        "fields": ["UtcTime","ProcessGuid","ProcessId","Image","FileVersion","Description","Product","Company",
                   "OriginalFileName","CommandLine","CurrentDirectory","User","LogonGuid","LogonId",
                   "TerminalSessionId","IntegrityLevel","Hashes","ParentProcessGuid","ParentProcessId",
                   "ParentImage","ParentCommandLine","ParentUser"],
        "critical": True, "category": "Process", "configurable": True
    },
    {
        "id": 2, "name": "FileCreateTime", "tag": "FileCreateTime",
        "description": "Dosya oluşturma zamanı değiştirildiğinde (timestomping) tetiklenir.",
        "fields": ["UtcTime","ProcessGuid","ProcessId","Image","TargetFilename","CreationUtcTime","PreviousCreationUtcTime","User"],
        "critical": False, "category": "File", "configurable": True
    },
    {
        "id": 3, "name": "NetworkConnect", "tag": "NetworkConnect",
        "description": "TCP/UDP ağ bağlantıları kurulduğunda tetiklenir. IP, port ve process bilgilerini içerir.",
        "fields": ["UtcTime","ProcessGuid","ProcessId","Image","User","Protocol","Initiated",
                   "SourceIsIpv6","SourceIp","SourceHostname","SourcePort","SourcePortName",
                   "DestinationIsIpv6","DestinationIp","DestinationHostname","DestinationPort","DestinationPortName"],
        "critical": True, "category": "Network", "configurable": True
    },
    {
        "id": 4, "name": "ServiceStateChange", "tag": "ServiceStateChange",
        "description": "Sysmon servisinin durumu değiştiğinde tetiklenir (başlatma/durdurma).",
        "fields": ["UtcTime","State","Version","SchemaVersion"],
        "critical": False, "category": "Sysmon", "configurable": False
    },
    {
        "id": 5, "name": "ProcessTerminate", "tag": "ProcessTerminate",
        "description": "Bir process sonlandırıldığında tetiklenir.",
        "fields": ["UtcTime","ProcessGuid","ProcessId","Image","User"],
        "critical": False, "category": "Process", "configurable": True
    },
    {
        "id": 6, "name": "DriverLoad", "tag": "DriverLoad",
        "description": "Bir kernel driver yüklendiğinde tetiklenir. Kötü amaçlı driver tespiti için kritik.",
        "fields": ["UtcTime","ImageLoaded","Hashes","Signed","Signature","SignatureStatus"],
        "critical": True, "category": "Driver", "configurable": True
    },
    {
        "id": 7, "name": "ImageLoad", "tag": "ImageLoad",
        "description": "Process içine DLL/modül yüklendiğinde tetiklenir. DLL injection tespiti için kullanılır.",
        "fields": ["UtcTime","ProcessGuid","ProcessId","Image","ImageLoaded","FileVersion","Description",
                   "Product","Company","OriginalFileName","Hashes","Signed","Signature","SignatureStatus","User"],
        "critical": True, "category": "Image", "configurable": True
    },
    {
        "id": 8, "name": "CreateRemoteThread", "tag": "CreateRemoteThread",
        "description": "Uzak process içinde thread oluşturulduğunda tetiklenir. Process injection göstergesi.",
        "fields": ["UtcTime","SourceProcessGuid","SourceProcessId","SourceImage","TargetProcessGuid",
                   "TargetProcessId","TargetImage","NewThreadId","StartAddress","StartModule","StartFunction",
                   "SourceUser","TargetUser"],
        "critical": True, "category": "Process", "configurable": True
    },
    {
        "id": 9, "name": "RawAccessRead", "tag": "RawAccessRead",
        "description": "Ham disk okuma erişimi yapıldığında tetiklenir. Credential dumping ile ilişkilidir.",
        "fields": ["UtcTime","ProcessGuid","ProcessId","Image","Device","User"],
        "critical": True, "category": "File", "configurable": True
    },
    {
        "id": 10, "name": "ProcessAccess", "tag": "ProcessAccess",
        "description": "Bir process başka bir processe erişim açtığında tetiklenir. LSASS dump tespiti için kritik.",
        "fields": ["UtcTime","SourceProcessGUID","SourceProcessId","SourceThreadId","SourceImage",
                   "TargetProcessGUID","TargetProcessId","TargetImage","GrantedAccess","CallTrace",
                   "SourceUser","TargetUser"],
        "critical": True, "category": "Process", "configurable": True
    },
    {
        "id": 11, "name": "FileCreate", "tag": "FileCreate",
        "description": "Dosya oluşturulduğunda veya üzerine yazıldığında tetiklenir.",
        "fields": ["UtcTime","ProcessGuid","ProcessId","Image","TargetFilename","CreationUtcTime","User"],
        "critical": False, "category": "File", "configurable": True
    },
    {
        "id": 12, "name": "RegistryEvent (Object create/delete)", "tag": "RegistryEvent",
        "description": "Registry key veya value oluşturulduğunda/silindiğinde tetiklenir.",
        "fields": ["EventType","UtcTime","ProcessGuid","ProcessId","Image","TargetObject","User"],
        "critical": True, "category": "Registry", "configurable": True
    },
    {
        "id": 13, "name": "RegistryEvent (Value Set)", "tag": "RegistryEvent",
        "description": "Registry DWORD veya QWORD değeri ayarlandığında tetiklenir.",
        "fields": ["EventType","UtcTime","ProcessGuid","ProcessId","Image","TargetObject","Details","User"],
        "critical": True, "category": "Registry", "configurable": True
    },
    {
        "id": 14, "name": "RegistryEvent (Key/Value Rename)", "tag": "RegistryEvent",
        "description": "Registry key veya value yeniden adlandırıldığında tetiklenir.",
        "fields": ["EventType","UtcTime","ProcessGuid","ProcessId","Image","TargetObject","NewName","User"],
        "critical": False, "category": "Registry", "configurable": True
    },
    {
        "id": 15, "name": "FileCreateStreamHash", "tag": "FileCreateStreamHash",
        "description": "Alternate Data Stream (ADS) oluşturulduğunda tetiklenir. Zone.Identifier gibi akışları izler.",
        "fields": ["UtcTime","ProcessGuid","ProcessId","Image","TargetFilename","CreationUtcTime","Hash","Contents","User"],
        "critical": False, "category": "File", "configurable": True
    },
    {
        "id": 16, "name": "ServiceConfigurationChange", "tag": "ServiceConfigurationChange",
        "description": "Sysmon konfigürasyonu değiştirildiğinde tetiklenir.",
        "fields": ["UtcTime","Configuration","ConfigurationFileHash"],
        "critical": False, "category": "Sysmon", "configurable": False
    },
    {
        "id": 17, "name": "PipeEvent (Pipe Created)", "tag": "PipeEvent",
        "description": "Named pipe oluşturulduğunda tetiklenir. Lateral movement ve C2 kanalı tespiti için kullanılır.",
        "fields": ["UtcTime","ProcessGuid","ProcessId","PipeName","Image","User"],
        "critical": True, "category": "Pipe", "configurable": True
    },
    {
        "id": 18, "name": "PipeEvent (Pipe Connected)", "tag": "PipeEvent",
        "description": "Named pipe'a bağlanıldığında tetiklenir.",
        "fields": ["UtcTime","ProcessGuid","ProcessId","PipeName","Image","User"],
        "critical": False, "category": "Pipe", "configurable": True
    },
    {
        "id": 19, "name": "WmiEvent (WmiEventFilter)", "tag": "WmiEvent",
        "description": "WMI event filter kaydedildiğinde tetiklenir. WMI persistence tespiti için kritik.",
        "fields": ["EventType","UtcTime","Operation","User","EventNamespace","Name","Query"],
        "critical": True, "category": "WMI", "configurable": True
    },
    {
        "id": 20, "name": "WmiEvent (WmiEventConsumer)", "tag": "WmiEvent",
        "description": "WMI event consumer kaydedildiğinde tetiklenir.",
        "fields": ["EventType","UtcTime","Operation","User","Name","Type","Destination"],
        "critical": True, "category": "WMI", "configurable": True
    },
    {
        "id": 21, "name": "WmiEvent (ConsumerToFilter)", "tag": "WmiEvent",
        "description": "WMI consumer ile filter arasında binding oluşturulduğunda tetiklenir.",
        "fields": ["EventType","UtcTime","Operation","User","Consumer","Filter"],
        "critical": True, "category": "WMI", "configurable": True
    },
    {
        "id": 22, "name": "DNSEvent", "tag": "DnsQuery",
        "description": "DNS sorguları yapıldığında tetiklenir. DNS exfiltration ve C2 domain tespiti için kullanılır.",
        "fields": ["UtcTime","ProcessGuid","ProcessId","QueryName","QueryStatus","QueryResults","Image","User"],
        "critical": True, "category": "Network", "configurable": True
    },
    {
        "id": 23, "name": "FileDelete (Archived)", "tag": "FileDelete",
        "description": "Dosya silindiğinde arşivlenerek tetiklenir. Silinen dosyaların hash'ini saklar.",
        "fields": ["UtcTime","ProcessGuid","ProcessId","User","Image","TargetFilename","Hashes","IsExecutable","Archived"],
        "critical": False, "category": "File", "configurable": True
    },
    {
        "id": 24, "name": "ClipboardChange", "tag": "ClipboardChange",
        "description": "Sistem clipboard içeriği değiştirildiğinde tetiklenir.",
        "fields": ["UtcTime","ProcessGuid","ProcessId","Image","Session","ClientInfo","Hashes","Archived","User"],
        "critical": False, "category": "System", "configurable": True
    },
    {
        "id": 25, "name": "ProcessTampering", "tag": "ProcessTampering",
        "description": "Process image'ına müdahale edildiğinde tetiklenir. Hollowing ve herpaderp tespiti.",
        "fields": ["UtcTime","ProcessGuid","ProcessId","Image","Type","User"],
        "critical": True, "category": "Process", "configurable": True
    },
    {
        "id": 26, "name": "FileDeleteDetected", "tag": "FileDeleteDetected",
        "description": "Dosya silindiğinde tetiklenir (arşivleme olmadan).",
        "fields": ["UtcTime","ProcessGuid","ProcessId","User","Image","TargetFilename","Hashes","IsExecutable"],
        "critical": False, "category": "File", "configurable": True
    },
    {
        "id": 27, "name": "FileBlockExecute", "tag": "FileBlockExecute",
        "description": "Yürütme kısıtlamasına sahip dosyalar engellendiğinde tetiklenir.",
        "fields": ["UtcTime","ProcessGuid","ProcessId","User","Image","TargetFilename","Hashes"],
        "critical": False, "category": "File", "configurable": True
    },
    {
        "id": 28, "name": "FileBlockShredding", "tag": "FileBlockShredding",
        "description": "Dosya shredding işlemleri engellendiğinde tetiklenir.",
        "fields": ["UtcTime","ProcessGuid","ProcessId","User","Image","TargetFilename","Hashes","IsExecutable"],
        "critical": False, "category": "File", "configurable": True
    },
    {
        "id": 29, "name": "FileExecutableDetected", "tag": "FileExecutableDetected",
        "description": "Yeni bir executable dosya oluşturulduğunda tetiklenir.",
        "fields": ["UtcTime","ProcessGuid","ProcessId","User","Image","TargetFilename","Hashes"],
        "critical": True, "category": "File", "configurable": True
    },
    {
        "id": 255, "name": "Error", "tag": "Error",
        "description": "Sysmon hata oluşturduğunda tetiklenir.",
        "fields": ["UtcTime","ID","Description"],
        "critical": False, "category": "Sysmon", "configurable": False
    },
]

CONDITIONS = [
    "is", "is not", "contains", "contains any", "contains all",
    "excludes", "excludes any", "excludes all",
    "begin with", "not begin with", "end with", "not end with",
    "image", "is any", "match image", "not match image",
    "less than", "more than", "greater than", "less or equal", "more or equal"
]

# ─── MITRE ATT&CK Preset Rules ──────────────────────────────────────────────

PRESETS = [
    {
        "name": "LSASS Koruması",
        "description": "LSASS prosesine erişim izleme — Credential Dumping tespiti (T1003)",
        "mitre": "T1003",
        "rules": {
            "10": {
                "enabled": True,
                "onmatch": "include",
                "groupRelation": "or",
                "rules": [
                    {"field": "TargetImage", "condition": "is", "value": "C:\\Windows\\System32\\lsass.exe"}
                ]
            }
        }
    },
    {
        "name": "Suspicious PowerShell",
        "description": "Şüpheli PowerShell komutlarını izler — Execution (T1059.001)",
        "mitre": "T1059.001",
        "rules": {
            "1": {
                "enabled": True,
                "onmatch": "include",
                "groupRelation": "or",
                "rules": [
                    {"field": "CommandLine", "condition": "contains", "value": "-encodedcommand"},
                    {"field": "CommandLine", "condition": "contains", "value": "-enc "},
                    {"field": "CommandLine", "condition": "contains", "value": "bypass"},
                    {"field": "CommandLine", "condition": "contains", "value": "IEX"},
                    {"field": "CommandLine", "condition": "contains", "value": "Invoke-Expression"},
                    {"field": "CommandLine", "condition": "contains", "value": "downloadstring"},
                    {"field": "CommandLine", "condition": "contains", "value": "Net.WebClient"},
                    {"field": "ParentImage", "condition": "is not", "value": "C:\\Windows\\explorer.exe"}
                ]
            }
        }
    },
    {
        "name": "Lateral Movement",
        "description": "Ağ üzerinde yanal hareket tespiti — SMB/RDP/WinRM (T1021)",
        "mitre": "T1021",
        "rules": {
            "3": {
                "enabled": True,
                "onmatch": "include",
                "groupRelation": "or",
                "rules": [
                    {"field": "DestinationPort", "condition": "is", "value": "445"},
                    {"field": "DestinationPort", "condition": "is", "value": "3389"},
                    {"field": "DestinationPort", "condition": "is", "value": "5985"},
                    {"field": "DestinationPort", "condition": "is", "value": "5986"}
                ]
            }
        }
    },
    {
        "name": "Mimikatz Tespiti",
        "description": "Mimikatz araç kullanımını tespit eder — Credential Access (T1003)",
        "mitre": "T1003",
        "rules": {
            "1": {
                "enabled": True,
                "onmatch": "include",
                "groupRelation": "or",
                "rules": [
                    {"field": "CommandLine", "condition": "contains", "value": "mimikatz"},
                    {"field": "CommandLine", "condition": "contains", "value": "sekurlsa"},
                    {"field": "OriginalFileName", "condition": "is", "value": "mimikatz.exe"},
                    {"field": "Image", "condition": "contains", "value": "mimikatz"}
                ]
            }
        }
    },
    {
        "name": "WMI Persistence",
        "description": "WMI ile kalıcılık elde etme girişimleri — Persistence (T1546.003)",
        "mitre": "T1546.003",
        "rules": {
            "19": {
                "enabled": True,
                "onmatch": "include",
                "groupRelation": "or",
                "rules": [
                    {"field": "EventType", "condition": "is", "value": "WmiFilterEvent"}
                ]
            },
            "20": {
                "enabled": True,
                "onmatch": "include",
                "groupRelation": "or",
                "rules": [
                    {"field": "EventType", "condition": "is", "value": "WmiConsumerEvent"}
                ]
            },
            "21": {
                "enabled": True,
                "onmatch": "include",
                "groupRelation": "or",
                "rules": [
                    {"field": "EventType", "condition": "is", "value": "WmiBindingEvent"}
                ]
            }
        }
    },
    {
        "name": "DNS Exfiltration",
        "description": "Şüpheli DNS sorguları — Command & Control (T1071.004)",
        "mitre": "T1071.004",
        "rules": {
            "22": {
                "enabled": True,
                "onmatch": "include",
                "groupRelation": "or",
                "rules": [
                    {"field": "QueryName", "condition": "end with", "value": ".onion"},
                    {"field": "QueryName", "condition": "end with", "value": ".bit"},
                    {"field": "QueryName", "condition": "contains", "value": "pastebin.com"},
                    {"field": "QueryName", "condition": "contains", "value": "raw.githubusercontent.com"}
                ]
            }
        }
    },
    {
        "name": "Process Injection",
        "description": "Uzak thread oluşturma ile process injection tespiti (T1055)",
        "mitre": "T1055",
        "rules": {
            "8": {
                "enabled": True,
                "onmatch": "include",
                "groupRelation": "or",
                "rules": [
                    {"field": "TargetImage", "condition": "is", "value": "C:\\Windows\\System32\\lsass.exe"},
                    {"field": "SourceImage", "condition": "contains", "value": "powershell"},
                    {"field": "SourceImage", "condition": "contains", "value": "cmd.exe"}
                ]
            }
        }
    },
    {
        "name": "Gürültü Azaltma (Noise Reduction)",
        "description": "Yaygın güvenilir uygulamaları hariç tutar — log hacmini azaltır",
        "mitre": "N/A",
        "rules": {
            "1": {
                "enabled": True,
                "onmatch": "exclude",
                "groupRelation": "or",
                "rules": [
                    {"field": "Image", "condition": "is", "value": "C:\\Windows\\System32\\svchost.exe"},
                    {"field": "Image", "condition": "is", "value": "C:\\Windows\\System32\\wbem\\WmiPrvSE.exe"},
                    {"field": "Image", "condition": "is", "value": "C:\\Windows\\System32\\SearchIndexer.exe"},
                    {"field": "ParentImage", "condition": "is", "value": "C:\\Windows\\System32\\services.exe"}
                ]
            },
            "3": {
                "enabled": True,
                "onmatch": "exclude",
                "groupRelation": "or",
                "rules": [
                    {"field": "Image", "condition": "is", "value": "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe"},
                    {"field": "Image", "condition": "is", "value": "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe"},
                    {"field": "DestinationPort", "condition": "is", "value": "80"},
                    {"field": "DestinationPort", "condition": "is", "value": "443"}
                ]
            }
        }
    }
]
