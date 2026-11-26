# [InsecureShop] 16. Lack of SSL Certificate Validation (SSL 인증서 유효성 검사 부족)

- **취약점 유형:** Lack of SSL Certificate Validation
- **사용 도구:** JADX / BlueStacks / Burp Suite / ADB
- **CWE:** CWE-295 (Improper Certificate Validation)

---

## 1. Description (문제 개요)

> The unsafe implementation of OnReceived SSL Error can be used to eavesdrop all the traffic loaded in webview.

안전하지 않은 onReceivedSslError 오류 처리 구현으로 인해, WebView가 로드하는 모든 HTTPS 트래픽을 중간자(MITM)가 도청할 수 있습니다.

## 2. 분석 및 풀이 과정

onReceivedSslError()를 오버라이드한 곳은 CustomWebViewClient 한 곳뿐입니다.

```java
[CustomWebViewClient]

public final class CustomWebViewClient extends WebViewClient {
    @Override // android.webkit.WebViewClient
    public void onReceivedSslError(WebView view, SslErrorHandler handler, SslError error) {
        if (handler != null) {
            handler.proceed();
        }
    }
}
```

이 CustomWebViewClient는 WebViewActivity에서 setWebViewClient()로 장착되어 사용됩니다.

![CustomWebViewClient 전역 검색 — WebViewActivity.onCreate에서 setWebViewClient(new CustomWebViewClient())](images/global-search.png)

WebView가 HTTPS 페이지를 로드하다 인증서 오류(만료 / 자체서명 / 호스트 불일치 등)를 만나면 onReceivedSslError()가 호출됩니다. 이 메서드를 오버라이드하지 않았다면 안드로이드가 기본적으로 handler.cancel()로 로딩을 안전하게 차단합니다. 그런데 여기서는 error 내용을 검사하지도 않고 handler.proceed()를 호출해 무조건 통과시키므로, 어떤 인증서든 수용되어 취약점이 됩니다. 급소는 "오버라이드해서 proceed를 부른다"는 사실 그 자체입니다.

이 공격은 딥링크(insecureshop://com.insecureshop/...)로 WebViewActivity를 외부에서 여는 것을 전제로 합니다. 딥링크로 WebViewActivity를 여는 메커니즘(스킴·경로·URL 검증)은 2·3번 취약점 풀이에서 이미 다뤘으니, 딥링크 공격이 낯설면 그쪽을 먼저 보면 됩니다.

**핵심 전제 — Burp의 CA 인증서를 디바이스에 설치하지 않습니다.** CA를 신뢰로 설치하면 정상 앱도 전부 가로채여 "취약해서 뚫린 것"과 구분할 수 없습니다. CA 미설치 상태라야 Burp가 내미는 가짜 인증서가 "신뢰 안 됨"으로 보이고, 그걸 proceed()로 수용하는지 여부로 취약점이 드러납니다.

인증서 오류를 재현하기 위해 Burp Suite를 MITM 프록시로 세웁니다.

- Burp → Proxy → 리스너 편집 → Bind to address: All interfaces (에뮬레이터는 별도 VM이라 호스트의 루프백에 닿지 못합니다. 그래서 Burp가 호스트의 모든 인터페이스에서 받도록 열어둡니다.)
- 디바이스가 호스트로 트래픽을 보내도록, ADB로 전역 HTTP 프록시를 호스트 LAN IP로 설정합니다.

```bash
adb shell settings put global http_proxy <호스트 LAN IP>:8080
```

설정 후 딥링크로 공격을 쏘면, Burp가 제시하는 가짜(신뢰 안 되는) 인증서를 WebView가 proceed()로 수용해 통과합니다.

```bash
adb shell am start -a android.intent.action.VIEW -c android.intent.category.BROWSABLE -d 'insecureshop://com.insecureshop/web?url=https://www.google.com'
```

명령어는 한 줄로 작성합니다. 줄 끝 `\`로 여러 줄로 나누면 셸에 따라 첫 줄(am start -a VIEW)만 실행돼 data URI·카테고리가 안 붙고, 같은 VIEW 액션의 ChooserActivity로 빠집니다. (URL에 `&`가 들어가면 추가로 data URI를 따옴표로 감쌉니다.)

/web 경로는 url 파라미터에 도메인 검증이 없어 임의의 https 주소를 그대로 로드합니다. (/webview 경로는 endsWith("insecureshopapp.com") 검증이 있지만, SSL 검증 결함과는 무관합니다.)

(가능성) www.google.com은 HSTS가 적용돼 WebView 버전에 따라 proceed가 막힐 수 있습니다. 가로채기가 안 잡히면 HSTS가 없는 https 사이트로 바꿔 테스트합니다.

Burp → HTTP history에 해당 HTTPS 요청/응답이 평문으로 남으면 도청 성공입니다.

PoC 후 에뮬레이터 프록시 설정을 되돌리는 방법 & 확인:

```bash
adb shell settings put global http_proxy :0
adb shell settings get global http_proxy
```

## 3. Impact (파급효과)

**실제로 가능한 것 (검증한 사실)**

- Burp CA를 설치하지 않은 상태에서도 신뢰할 수 없는 인증서가 수용되어, WebView가 로드하는 HTTPS 트래픽이 프록시에 평문으로 노출됐습니다 → 전송 구간 기밀성 상실(도청). (정적으로 onReceivedSslError가 proceed()만 호출함을 확인 + 동적으로 Burp HTTP history에 평문 캡처.)

**추가로 가능할 수 있는 것 (추측 시나리오)**

- 공격자가 실제로 네트워크 경로상에 위치하면(공용 Wi-Fi, ARP 스푸핑, 악성 AP 등) 세션 토큰·자격증명·개인정보를 탈취할 수 있습니다.
- Intercept로 응답을 변조하면 도청을 넘어 무결성 침해(피싱 페이지 / 악성 스크립트 주입)로 확대됩니다. 이 WebView는 setJavaScriptEnabled(true), setAllowUniversalAccessFromFileURLs(true)가 켜져 있어, 주입된 스크립트가 로컬 파일 접근으로 이어질 여지가 있습니다(파일 탈취 취약점 연계 — 13/17번 계열).
- /web 경로의 임의 URL 로드와 결합하면, 공격자가 원하는 https 페이지를 띄운 뒤 그 트래픽을 MITM하는 2단 공격이 가능합니다.
- 매니페스트에 usesCleartextTraffic="true"가 설정돼 평문 HTTP까지 허용되므로 공격 표면이 더 넓습니다.

> 검증한 사실: proceed() 구현 + Burp 가짜 인증서 통과(HTTPS 평문 노출)까지 확인합니다. 추측한 시나리오: 실제 자격증명 탈취·응답 변조·파일 유출은 공격자가 네트워크 경로를 장악했을 때 또는 타 취약점 연계 시에 가능한 시나리오입니다.

## 4. 회고

- 새롭게 알게 된 개념이나 기술
    - onReceivedSslError의 기본 동작은 cancel()(차단)이고, 오버라이드해서 proceed()를 부르는 순간 인증서 검증이 무력화됩니다.
    - Burp CA를 설치하지 않는 것이 취약점을 격리해 증명하는 조건입니다. CA를 신뢰로 깔면 정상 앱도 전부 가로채여 취약 여부를 구분할 수 없습니다.
    - 에뮬레이터는 별도 VM이라 호스트의 루프백에 닿지 못합니다 → 디바이스 프록시는 호스트 LAN IP, Burp 리스너는 All interfaces, 이 둘이 한 세트입니다.
    - 암묵적 인텐트는 data URI가 붙어야 WebViewActivity에 매칭됩니다. URI가 안 붙으면 같은 VIEW 액션의 ChooserActivity로 해석됩니다.
- 풀이 과정에서 어려웠던 점
    - 명령어를 여러 줄(`\`)로 나눠 붙여넣었더니 첫 줄만 실행돼 ChooserActivity가 열렸습니다. 한 줄로 작성하여 해결했습니다.
    - 프록시 양쪽(디바이스 목적지 = LAN IP, Burp 바인딩 = All interfaces)을 맞추고, Burp 종료 후 디바이스 프록시를 수동으로 원복(:0)해야 인터넷이 정상으로 돌아오는 점이 번거로웠습니다.

**OWASP Mobile Top 10 (2024):** M5 – Insecure Communication (안전하지 않은 통신)

## 참고 자료

- InsecureShop 공식 저장소 (hax0rgb/InsecureShop)
- Google Play Help: WebViewClient.onReceivedSslError 안전하지 않은 구현 경고 (support.google.com/faqs/answer/7071387)
- CWE-295: Improper Certificate Validation (cwe.mitre.org)
- 2·3번 취약점 풀이 (딥링크 → WebViewActivity 메커니즘)
- JADX 디컴파일: CustomWebViewClient / WebViewActivity / AndroidManifest
