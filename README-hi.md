# dsh-audit-log

[简体中文](README.md) | [English](README-en.md) | [繁體中文](README-zh-TW.md) | [日本語](README-ja.md) | [한국어](README-ko.md) | **हिन्दी** | [Español](README-es.md) | [Português](README-pt.md) | [Français](README-fr.md) | [Deutsch](README-de.md) | [Русский](README-ru.md)

**DeepSeek Harness (DSH 0.3/0.4.x)** के लिए स्थानीय हैश-चेन ऑडिट लॉग प्लगइन, जो PerryLink **Trust Suite** की ऑडिट अखंडता और अवधारण प्रणाली है: छेड़छाड़-रोधी प्रविष्टि, पूर्ण-चेन सत्यापन, प्रीफ़िक्स अवधारण छंटाई, केवल-पठन CUA साक्ष्य ब्रिज और SIEM-अनुकूल JSONL/JSON निर्यात (केवल Host, शून्य बाहरी निर्भरता)।

## इंस्टॉलेशन

```bash
dsh plugin --profile <profile> add dsh-audit-log
```

- **संगतता**: DeepSeek Harness `>=0.3.0-rc.4 <0.4.0-0 || >=0.4.0-alpha.1 <0.5.0-0` (`0.4.1-alpha.1` डिफ़ॉल्ट PTC मोड संगत), Node.js `^24.22.3 || >=26.13.1`।
- **Trust Suite समन्वय**: `dsh-permission-rules`, `dsh-auto-review`, `dsh-review-inbox` और `dsh-review-lenses` के साथ होस्ट इवेंट अनुबंध द्वारा स्वतंत्र रूप से कार्य करता है ([docs/TRUST-SUITE.md](docs/TRUST-SUITE.md) देखें)।

## टूल्स और इंटरफ़ेस

यह केवल Host टूल/CLI प्लगइन है (कोई अलग Web UI नहीं) जो 4 मॉडल टूल, 1 Host सेवा और 1 CLI प्रदान करता है:

| टूल / इंटरफ़ेस | प्रकार | विवरण |
| --- | --- | --- |
| `audit_log_append` | मॉडल टूल | हैश-चेन ऑडिट इवेंट जोड़ता है (कॉलर द्वारा पुरानी तिथि दर्ज करना वर्जित)। |
| `audit_log_verify` | मॉडल टूल | हैश चेन, क्रम निरंतरता, `anchor` और `head` की अखंडता जांचता है। |
| `audit_log_export` | मॉडल टूल | SIEM-अनुकूल JSONL / JSON ऑडिट रिकॉर्ड निर्यात करता है। |
| `audit_log_tail` | मॉडल टूल | नवीनतम ऑडिट लॉग प्रविष्टियां दिखाता है। |
| `ctx.auditLog` | Host सेवा | अन्य प्लगइन्स के लिए आंतरिक लेखन, सत्यापन व `prune()` API। |
| `dsh-audit-log` | CLI | कमांड-लाइन क्वेरी, सत्यापन और निर्यात टूल (`./bin/dsh-audit-log.mjs`)। |

## सामान्य उपयोग

1. **अखंडता जांच**: `audit_log_verify` से हैश चेन व एंकर जांचें और `audit_log_tail` से हालिया इवेंट देखें।
2. **स्वतः संग्रह व CUA ब्रिज**: डिफ़ॉल्ट `autoIngest` और `cuaIngest` के साथ `permissionRules/*`, `autoReview/verdict` तथा CUA मेटाडेटा स्वतः दर्ज होते हैं।
3. **SIEM संग्रहण**: `audit_log_export` या `dsh-audit-log` CLI से JSONL/JSON निर्यात करें।

## कॉन्फ़िगरेशन

सभी विकल्प वैकल्पिक हैं; विस्तृत विवरण के लिए [docs/configuration.md](docs/configuration.md) देखें:

| कुंजी | डिफ़ॉल्ट | विवरण |
| --- | --- | --- |
| `autoIngest` | `true` | `permissionRules/decision`, `permissionRules/network` और `autoReview/verdict` स्वतः दर्ज करता है। |
| `cuaIngest` | `true` | `cua/operation-submit` और `user-questions/request` का संरचित मेटाडेटा केवल-पठन रूप में सहेजता है। |
| `maxEntries` | `10000` | अधिकतम प्रविष्टियां; सीमा पार होने पर सबसे पुराना भाग छांटकर एंकर अपडेट करता है। |
| `retentionDays` | `0` | दिनों के आधार पर अवधारण सीमा (`0` का अर्थ अक्षम)। |
| `maxEvidenceBytes` | `16384` | एक प्रविष्टि के `evidence` पेलोड का अधिकतम बाइट आकार। |
| `maxDetailBytes` | `65536` | `detailHash` गणना से पहले `detail` का अधिकतम बाइट आकार। |
| `exportLimit` | `1000` | प्रति `audit_log_export` कॉल डिफ़ॉल्ट अधिकतम निर्यात सीमा। |

## सुरक्षा और गोपनीयता

- **शून्य बाहरी नेटवर्क**: केवल `$DSH_HOME/audit-log/` में स्थानीय पठन/लेखन करता है, कोई नेटवर्क या मॉडल कॉल नहीं करता।
- **केवल-पठन CUA सीमा और Fail-Closed**: `cua/operation-prepare` नहीं सुनता और न ही इनपुट टेक्स्ट या स्क्रीनशॉट सहेजता है; `detail` केवल `detailHash` के रूप में सहेजा जाता है और स्टेट फ़ाइल गायब होने पर `missing-anchor` के साथ लेखन रोक देता है।

## दस्तावेज़ और लाइसेंस

- चीनी मार्केट विवरण: [docs/MARKET-zh.md](docs/MARKET-zh.md)
- अंग्रेज़ी मार्केट विवरण: [docs/MARKET-en.md](docs/MARKET-en.md)
- कॉन्फ़िगरेशन: [docs/configuration.md](docs/configuration.md) · Trust Suite: [docs/TRUST-SUITE.md](docs/TRUST-SUITE.md)
- स्क्रीनशॉट योजना: [docs/SCREENSHOT-STORYBOARD.md](docs/SCREENSHOT-STORYBOARD.md)
- लाइसेंस: Apache-2.0 (विवरण के लिए [LICENSE](LICENSE) देखें)
