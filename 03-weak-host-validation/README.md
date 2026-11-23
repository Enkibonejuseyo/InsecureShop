# [InsecureShop] 3. Weak Host Validation Check (취약한 호스트 검증)

- **취약점 유형:** Weak Host Validation
- **사용 도구:** JADX / ADB
- **CWE:** CWE-20 (Improper Input Validation)

---

## 1. Description (문제 개요)

> Possible to bypass host validation check to load any arbitrary URL in webview.
호스트(Host) 검증을 우회하여 WebView에서 공격자가 원하는 임의의 URL을 로드할 수 있습니다.
>

## 2. 분석 및 풀이 과정

2번 문제와의 차이는, 2번이 검증이 미흡한 경우라면 3번은 검증을 우회하는 것이 목적이라는 점입니다.

먼저 2번 문제를 풀 때 [코드](2%20Insufficient%20URL%20Validation%20(%EB%B6%88%EC%B6%A9%EB%B6%84%ED%95%9C%20URL%20%EA%B2%80%EC%A6%9D)%203fa9a67ec5fd80a887b9e441b5f06f60.md)를 참고해보면 ↓

![image.png](images/image.png)

`/webview` 에서 url 파라미터 값이 `insecureshopapp.com`으로 끝나야 data에 URL을 저장하는 것을 알 수 있습니다.

바로 URI Fragments가 떠올랐습니다.

**URI Fragment란?**

URL의 # 뒤에 오는 문자열을 말합니다.

보통 웹 페이지의 섹션이나 리소스 식별에 사용됩니다.
예) `http://www.example.com/page#example`과 같은 형식입니다.

그런데 이 Fragment는 기본적으로 HTTP request message로는 전송되지 않습니다.
Fragment가 포함된 URL을 HTTP 요청 메시지로 보내면 Fragment를 제외한 주소가 전송됩니다.
Fragment는 일반적으로 클라이언트 측에서 처리되는 정보이므로 HTTP 요청 시 서버로 전송되지 않습니다. 단, 클라이언트의 JavaScript 등에서 Fragment를 활용할 수 있습니다.

이 정보를 토대로 정리하면, 현재 `/webview`에서는 검증이 `endsWith$default`로 이뤄지기 때문에 url 파라미터가 insecureshopapp.com으로 끝나야 data에 URL이 저장된다는 것을 알 수 있습니다.

이는 `https://www.naver.com#...`처럼 Fragment를 뒤에 붙이더라도 실제 접속 대상 Host는 `www.naver.com`으로 유지된다는 의미입니다.

이를 InsecureShop에 적용하면 됩니다.

`insecureshop://com.insecureshop/webview?url=https://www.naver.com#insecureshopapp.com`

![?url=https://www.naver.com 까지만 요청된 모습](images/image_1.png)

?url=https://www.naver.com 까지만 요청된 모습

하지만 이것으로 끝이라고 생각하면 안 됩니다.

ADB를 통해 전달한 Deep Link 역시 Android에서 URI로 처리됩니다.

이때 인코딩하지 않은 `#`은 전체 Deep Link의 Fragment 구분자로 인식되므로, `url` 파라미터에 포함되지 않습니다.

따라서 `getQueryParameter("url")`을 호출해도 `https://www.naver.com`까지만 추출됩니다.

그렇기 때문에 `#`을 `%23`으로 인코딩하여 시도합니다.

![image.png](images/image_2.png)

![image.png](images/image_3.png)

정상적으로 되는 것을 알 수 있습니다.

**`#`을 인코딩하면 우회가 되는 이유**

앞서 `#`은 URI를 파싱할 때 Fragment 구분자로 인식되어 제외되었지만, `%23`은 구분자로 취급되지 않습니다.

그렇기 때문에 제외되지 않습니다. 그렇다면 `%23`이 어떻게 다시 `#`으로 바뀌는지 살펴봅니다.

앞서 코드의 `getQueryParameter("url")`이 해당 값을 꺼내면서 디코딩을 수행하는데, 이때 인코딩했던 `%23`이 다시 디코딩되어 `#`으로 반환됩니다.

![이해를 돕기 위한 개념도](images/image_4.png)

이해를 돕기 위한 개념도

**이것이 Host Validation Bypass인 이유**

해당 검증 로직은 URL에서 실제 host를 추출해 비교하는 것이 아니라 `endsWith()`로 전체 URL 문자열의 끝부분만 비교합니다. 그래서 허용된 도메인 문자열을 Fragment에 삽입하면 실제 접속 Host가 달라도 검증을 우회할 수 있습니다.

이를 통해 InsecureShop의 /webview 경로에서 호스트 검증 우회 → 외부 웹페이지 로드가 가능함을 확인합니다.

## 3. Impact (파급효과)

**실제로 가능한 것**

- `endsWith()`로 끝부분만 비교할 경우 Fragment로 우회가 가능하다는 것을 깨달았습니다.
- Host 검증을 우회해 허용되지 않은 외부 웹페이지를 앱 내부 WebView에서 로드할 수 있음을 확인했습니다.

**추가로 가능할 수 있는 것**

- 공격자가 악성 웹페이지를 앱 내부에 표시하여 사용자를 피싱 사이트로 유도할 가능성이 있습니다. (미검증)

## 4. 회고

- 인코딩/디코딩을 생각하지 못해서 그 부분에서 시간을 좀 썼습니다.

**OWASP Mobile Top 10 (2024):** M4 – Insufficient Input/Output Validation (불충분한 입출력 검증)

> [https://owasp.github.io/www-project-mobile-top-10/2023-risks/m4-insufficient-input-output-validation.html](https://owasp.github.io/www-project-mobile-top-10/2023-risks/m4-insufficient-input-output-validation.html)
>
