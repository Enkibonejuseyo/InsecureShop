# InsecureShop Write-ups

[InsecureShop](https://github.com/hax0rgb/InsecureShop)(의도적으로 취약하게 설계된 안드로이드 학습용 앱)의 취약점 분석 write-up 모음입니다. 문제 번호는 InsecureShop 저장소 기준으로 통일했습니다.

## 목차

| # | 취약점 | OWASP Mobile Top 10 (2024) |
|---|---|---|
| 1 | [Hardcoded Credentials](01-hardcoded-credentials/) | M1 Improper Credential Usage |
| 2 | [Insufficient URL Validation](02-insufficient-url-validation/) | M4 Insufficient Input/Output Validation |
| 3 | [Weak Host Validation](03-weak-host-validation/) | M4 Insufficient Input/Output Validation |
| 4 | [Arbitrary Code Execution](04-arbitrary-code-execution/) | M8 Security Misconfiguration |
| 5 | [Access to Protected Components](05-access-to-protected-components/) | M8 Security Misconfiguration |
| 6 | [Unprotected Data URIs](06-unprotected-data-uri/) | M4 Insufficient Input/Output Validation |
| 7 | [Theft of Arbitrary Files](07-theft-of-arbitrary-files/) | M8 Security Misconfiguration |
| 8 | [Using Components with Known Vulnerabilities](08-using-components-with-known-vulnerabilities/) | M2 Inadequate Supply Chain Security |
| 9 | [Insecure Broadcast Receiver](09-insecure-broadcast-receiver/) | M8 Security Misconfiguration |
| 10 | [AWS Cognito Misconfiguration](10-aws-cognito-misconfiguration/) | M8 Security Misconfiguration |
| 11 | [Insecure use of FilePaths in FileProvider](11-insecure-fileprovider-paths/) | M8 Security Misconfiguration |
| 12 | [Implicit Intent Broadcast of Sensitive Data](12-implicit-intent-broadcast/) | M8 Security Misconfiguration |
| 13 | [Intercepting Implicit Intent (WebView)](13-intercepting-implicit-intent/) | M8 Security Misconfiguration |
| 14 | [Insecure SetResult in Exported Activity](14-insecure-setresult/) | M8 Security Misconfiguration |
| 15 | [Insecure Content Provider](15-insecure-content-provider/) | M8 Security Misconfiguration |
| 16 | [Lack of SSL Certificate Validation](16-lack-of-ssl-cert-validation/) | M5 Insecure Communication |
| 17 | [Insecure WebView Properties](17-insecure-webview-properties/) | M8 Security Misconfiguration |
| 18 | [Insecure Data Storage](18-insecure-data-storage/) | M9 Insecure Data Storage |
| 19 | [Insecure Logging](19-insecure-logging/) | M8 Security Misconfiguration |

## 구성

각 폴더는 `README.md`(write-up 본문)와, 스크린샷이 있으면 `images/`로 이루어져 있습니다.
