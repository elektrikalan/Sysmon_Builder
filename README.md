# ⚡ Sysmon Config Builder ◈ by Elektromanya

![Status](https://img.shields.io/badge/Status-Active-success) ![Backend](https://img.shields.io/badge/Backend-FastAPI-009688) ![Frontend](https://img.shields.io/badge/Frontend-Vanilla_JS-f7df1e) ![License](https://img.shields.io/badge/License-MIT-blue)

> **"Siber Savunmanızı Görselleştirin ve Güçlendirin."**
> **"Visualize and Fortify Your Cyber Defense."**

---

## 🇹🇷 TÜRKÇE

### ◈ Proje Hakkında
**Sysmon Config Builder**, Windows System Monitor (Sysmon) aracı için karmaşık XML konfigürasyon dosyalarını oluşturmayı, yönetmeyi ve gerçek zamanlı analiz etmeyi sağlayan modern bir **Blue Team** operasyon merkezidir. Bu araç, siber güvenlik uzmanlarının XML dosyaları içinde manuel düzenleme yapma yükünü ortadan kaldırarak; sezgisel, yüksek performanslı ve "premium" bir arayüz üzerinden savunma stratejileri geliştirmesine olanak tanır.

### ◈ Temel İşlevler

#### 1. Dinamik Olay ve Kural Yönetimi
*   **Kapsamlı Event Desteği:** Sysmon'un tüm Event ID'lerini (Process Creation, NetworkConnect, RegistryEvent, DNSQuery vb.) kapsar.
*   **Hızlı Kontrol:** Olayları tek tuşla aktif/pasif hale getirebilir, kural gruplarını (Include/Exclude) ve mantıksal operatörleri (AND/OR) görsel olarak yönetebilirsiniz.
*   **Esnek Düzenleme:** Kurallar üzerinde anlık değişiklik yapma, alan (field) ve koşul (condition) bazlı detaylı filtreleme imkanı sunar.

#### 2. Canlı Tehdit Avcılığı (Live Logs)
*   **Gerçek Zamanlı İzleme:** Windows Olay Görüntüleyicisi üzerinden Sysmon loglarını anlık olarak çeker.
*   **Logdan Kurala:** Log ekranında yakalanan herhangi bir değeri (IP, Dosya Yolu, Komut Satırı vb.) tek tıkla mevcut konfigürasyona kural olarak ekleyebilir, ekleme aşamasında kuralı "Auto-Edit" moduyla özelleştirebilirsiniz.
*   **Gelişmiş Filtreleme:** Binlerce log arasında ID veya içerik bazlı arama yaparak şüpheli aktiviteleri saniyeler içinde tespit edebilirsiniz.

#### 3. Akıllı Şablonlar (MITRE ATT&CK Presets)
*   **Hazır Stratejiler:** LSASS Koruması, Mimikatz Tespiti, DNS Exfiltration gibi kritik MITRE tekniklerine dayalı hazır kural setlerini tek tıkla içe aktarabilirsiniz.
*   **Önizleme Modu:** Presetleri uygulamadan önce hangi kuralları içerdiğini ve hangi koşullarla çalıştığını detaylıca görebilirsiniz.

#### 4. Gelişmiş Entegrasyon
*   **Mevcut Konfiği Çekme:** Sistemde hali hazırda çalışan Sysmon ayarlarını otomatik olarak parse eder ve düzenleme ekranına getirir.
*   **XML Import/Export:** Mevcut XML dosyalarınızı içeri aktarabilir veya oluşturduğunuz profesyonel konfigürasyonu Sysmon'a uygulanmaya hazır şekilde dışarı aktarabilirsiniz.

#### 5. Modern ve Esnek Arayüz (UI)
*   **Dinamik Yerleşim:** Genişletilebilir, daraltılabilir ve tamamen gizlenebilir yan paneller ile çalışma alanınızı ihtiyacınıza göre ayarlayın.
*   **Premium Temalar:** Profesyonelce tasarlanmış Koyu (Dark) ve Açık (Light) mod seçenekleri.

### ◈ Çalıştırma Talimatları
1.  **Bağımlılıklar:** `pip install fastapi uvicorn pillow`
2.  **Başlatma:** `python main.py`
3.  **Erişim:** Tarayıcıdan `http://localhost:8000` adresini açın.
*   *Önemli: Canlı log çekme ve servis durumunu görme işlemleri için uygulamanın **Yönetici (Administrator)** haklarıyla çalıştırılması gerekmektedir.*

---

## 🇬🇧 ENGLISH

### ◈ About the Project
**Sysmon Config Builder** is a modern **Blue Team** operations center designed for creating, managing, and real-time analysis of complex Windows System Monitor (Sysmon) XML configuration files. It eliminates the burden of manual XML editing for cybersecurity professionals, enabling them to build defense strategies through an intuitive, high-performance, and "premium" interface.

### ◈ Key Functions

#### 1. Dynamic Event & Rule Management
*   **Comprehensive Event Support:** Covers all Sysmon Event IDs (Process Creation, NetworkConnect, RegistryEvent, DNSQuery, etc.).
*   **Quick Control:** Toggle events with a single click, and visually manage rule groups (Include/Exclude) and logical operators (AND/OR).
*   **Flexible Editing:** Allows for instant modifications to rules, providing granular filtering based on fields and conditions.

#### 2. Real-Time Threat Hunting (Live Logs)
*   **Instant Monitoring:** Pulls Sysmon logs directly from the Windows Event Viewer in real-time.
*   **Log-to-Rule Workflow:** Add any captured value from the logs (IP, Path, CommandLine, etc.) to your current config as a rule with one click. Use "Auto-Edit" mode to refine the rule during the process.
*   **Advanced Filtering:** Search by ID or content across thousands of logs to detect suspicious activities in seconds.

#### 3. Intelligent Presets (MITRE ATT&CK)
*   **Ready-to-Use Strategies:** Import pre-defined rule sets based on critical MITRE tactics like LSASS Protection, Mimikatz Detection, and DNS Exfiltration with a single click.
*   **Preview Mode:** View detailed rule structures and conditions of a preset before applying it to your active configuration.

#### 4. Seamless Integration
*   **Pull Active Config:** Automatically parses the currently running Sysmon settings from the system and loads them into the editor.
*   **XML Import/Export:** Import your existing XML files or export your newly created configurations as a professional XML ready to be applied.

#### 5. Modern & Flexible Interface (UI)
*   **Dynamic Layout:** Adjust your workspace with expandable, collapsible, and hideable sidebars.
*   **Premium Themes:** Professionally designed Dark and Light mode options.

### ◈ Usage Instructions
1.  **Dependencies:** `pip install fastapi uvicorn pillow`
2.  **Launch:** `python main.py`
3.  **Access:** Navigate to `http://localhost:8000` in your browser.
*   *Note: To enable live log fetching and service status features, the application must be run with **Administrator** privileges.*

---
**Developed by Elektromanya © 2024 - 2026**
