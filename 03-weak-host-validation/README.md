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

2번 문제랑 차이는 2번은 검증이 미흡했다면 3번 문제는 검증을 우회하는게 목적인 거 같습니다.

먼저 2번 문제를 풀 때 [코드](2%20Insufficient%20URL%20Validation%20(%EB%B6%88%EC%B6%A9%EB%B6%84%ED%95%9C%20URL%20%EA%B2%80%EC%A6%9D)%203fa9a67ec5fd80a887b9e441b5f06f60.md)를 참고해보면 ↓

![image.png](images/image.png)

`/webview` 에서 url 파라미터 값이 `insecureshopapp.com`으로 끝나야 data에 URL을 저장하는 것을 알 수 있습니다.

바로 URI Fragments가 떠올랐습니다.

**URI Fragments?**

URL의 # 뒤에 오는 문자열을 말합니다

보통 웹 페이지의 섹션이나 리소스 식별에 사용이 됩니다.
예) `http://www.example.com/page#example` 이런 식

근데 이 프래그먼트는 기본적으로 http request messages로 보내지지 않습니다.
프래그먼트 URL을 HTTP 요청 메세지로 보내면 프래그먼트 제외한 주소가 전송이 됨. 
Fragment는 일반적으로 클라이언트 측에서 처리되는 정보이므로 HTTP 요청 시 서버로 전송되지 않습니다. 단, 클라이언트의 JavaScript 등에서 Fragment를 활용할 수 있습니다

이 정보를 토대로 정리하면 [아까 말을 곱씹어보면](3%20Weak%20Host%20Validation%20Check%20(%EC%B7%A8%EC%95%BD%ED%95%9C%20%ED%98%B8%EC%8A%A4%ED%8A%B8%20%EA%B2%80%EC%A6%9D)%203fa9a67ec5fd80eab9e3dec555d82b12.md) 현재 `/webview` 에서 검증이 `endsWith$default` 으로 인해 url 파라미터가 insecureshopapp.com으로 끝나야 data에 URL이 저장된다를 알 수 있습니다.

이 말은 [https://www.naver.com#이런 식으로 아무렇게쳐도 네이버로 들어가집니다](https://www.naver.com#이런식으로아무렇게쳐도네이버로) 
와 같이 Fragment를 추가하더라도 실제 접속 대상 Host는 `www.naver.com`으로 유지됩니다.

이걸 insecureshop으로 적용을 하면 될 것입니다.

`insecureshop://com.insecureshop/webview?url=https://www.naver.com#insecureshopapp.com` 

![?url=https://www.naver.com 까지만 요청된 모습](images/image_1.png)

?url=https://www.naver.com 까지만 요청된 모습

라고 생각하면 안 됩니다. 

ADB를 통해 전달한 Deep Link 역시 Android에서 URI로 처리됩니다. 

이때 인코딩하지 않은 `#`은 전체 Deep Link의 Fragment 구분자로 인식되므로, `url` 파라미터에 포함되지 않습니다.

따라서 `getQueryParameter("url")`을 호출해도 `https://www.naver.com`까지만 추출됩니다.

그렇기 때문에 #을 %23으로 인코딩을 해서 시도

![image.png](images/image_2.png)

![image.png](images/image_3.png)

정상적으로 되는 것을 알 수 있습니다

**왜? 인코딩하면 되나요?**

아까 `#`은 URI 파싱할 때 Fragment구분자로 인식되어 제외가 되었는데 당연히 `%23`은 구분자로 취급이 되지 않습니다.

그렇기 때문에 제외 되지 않고, 그러면 이게 어떻게 다시 `#`으로 되냐?

아까 코드 함수에서 `getQueryParameter("url")` 이 해당 값을 꺼내면서 디코딩을 하게 되는데 이때 인코딩했던 `%23`이 다시 디코딩되어 `#`으로 반환됩니다.

![이해를 돕기 위한 자료(GPT)](images/image_4.png)

이해를 돕기 위한 자료(GPT)

이게 왜 Host Validation Bypass?

→ 해당 검증 로직 URL이 실제 host 추출해 비교하는 게 아니라 `endsWith()` 로 전체 URL 문자열의 끝부분만 비교를 함. 그래서 허용된 도메인 문자열을 Fragment에 삽입하면 실제 접속 Host가 달라도 검증을 우회할 수 있습니다.

이를 통해 InsecureShop의 /webview 경로에서 호스트 검증 우회 → 외부 웹페이지 로드가 가능함을 확인합니다

## 3. Impact (파급효과)

**실제로 가능한 것**

- endsWith()로 끝부분만 비교를 할 경우 프래그먼트로 우회가 가능함을 깨달았습니다
- Host 검증을 우회해 허용되지 않은 외부 웹페이지를 앱 내부 WebView에서 로드할 수 있음을 확인

**추가로 가능할 수 있는 것**

- 공격자가 악성 웹페이지를 앱 내부에 표시하여 사용자를 피싱 사이트로 유도할 가능성이 있습니다. (미검증)

## 4. 회고

- 인코딩/디코딩을 생각하지 못해서 그 부분에서 시간을 좀 썼습니다

**OWASP Mobile Top 10 (2024):** M4 – Insufficient Input/Output Validation (불충분한 입출력 검증)

> [https://owasp.github.io/www-project-mobile-top-10/2023-risks/m4-insufficient-input-output-validation.html](https://owasp.github.io/www-project-mobile-top-10/2023-risks/m4-insufficient-input-output-validation.html)
>
