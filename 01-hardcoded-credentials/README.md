# [InsecureShop] 1. Hardcoded Credentials (하드코딩된 자격 증명)

- **취약점 유형:** Hardcoded Credentials
- **사용 도구:** JADX
- **CWE:** CWE-798 (Use of Hard-coded Credentials)

---

## 1. Description (문제 개요)

> Credentials are hardcoded somewhere that can be used to login to the application.

로그인에 사용할 수 있는 자격 증명이 앱 내부에 하드코딩되어 있는 문제입니다. LoginActivity의 로그인 검증 로직이 서버 인증 없이, 앱 내부(Util 클래스)에 하드코딩된 계정 정보와 입력값을 비교하는 방식으로 동작합니다. APK를 디컴파일하면 유효한 로그인 자격 증명을 바로 획득할 수 있습니다.

## 2. 분석 및 풀이 과정

**분석 경로**

1. LoginActivity의 로그인 버튼 클릭 처리부에서 입력값을 가져온 뒤 `Util.INSTANCE.verifyUserNamePassword(username, password)`를 호출합니다.
2. Util 클래스에서 verifyUserNamePassword를 확인했습니다.
    
    ![image.png](images/image.png)
    
3. 같은 클래스 내 getUserCreds()에서 비교 대상 계정 정보가 코드에 하드코딩되어 있음을 확인했습니다.
    
    ![image.png](images/image_1.png)
    

**재현 단계**

1. jadx로 APK를 디컴파일합니다.
2. LoginActivity를 따라갑니다.
3. onLogin 함수의 g를 따라갑니다.
4. Util 클래스의 getUserCreds() 함수를 엽니다.
5. 하드코딩된 계정(shopuser / !ns3csh0p)을 확인합니다.
6. 해당 계정으로 앱에 직접 로그인해 정상 로그인되는지 확인합니다.
    
    ![image.png](images/image_2.png)
    

**원인**

verifyUserNamePassword가 서버와 통신하지 않고, 같은 클래스의 getUserCreds()가 반환하는 HashMap에 하드코딩된 계정 정보와 입력값을 containsKey/equals 비교만으로 인증을 결정합니다. 자격 증명이 클라이언트(APK) 코드 자체에 평문으로 존재합니다.

## 3. Impact (파급효과)

**실제로 가능한 것**

- APK 파일만 확보하면(스토어 다운로드, 사이드로딩 등) 디컴파일을 통해 모든 사용자가 동일한 유효 계정 정보를 즉시 얻을 수 있습니다.
- 로그인 검증이 서버 요청 없이 클라이언트 내부에서 전부 끝나는 구조이므로, 서버 측 인증이라는 신뢰 경계 자체가 존재하지 않습니다.

## 4. 회고

- 새롭게 알게 된 개념이나 기술: 클라이언트 내부에서만 이뤄지는 인증은 APK 디컴파일로 그대로 추출·우회될 수 있다는 점을 확인했습니다.

**OWASP Mobile Top 10 (2024):** M1 – Improper Credential Usage (부적절한 자격 증명 사용)

## 대응 방안

- 인증은 클라이언트가 아닌 서버에서 수행합니다.
- 클라이언트 코드/리소스에 자격 증명, 비밀키를 하드코딩하지 않습니다.
