# [InsecureShop] 19. Insecure Logging (안전하지 않은 로깅)

- **취약점 유형:** Insecure Logging
- **사용 도구:** JADX / ADB
- **CWE:** CWE-532 (Insertion of Sensitive Information into Log File)

---

## 1. Description (문제 개요)

User credentials are leaked in logcat. Only attackers with physical access to the device can access this information.

> 사용자 자격 증명이 logcat에 노출됩니다. 이 정보는 기기에 물리적으로 접근할 수 있는 공격자만 확인할 수 있습니다.
>

## 2. 분석 및 풀이 과정

크리덴셜이 로깅된다는 의미이며, logcat으로 유출할 수 있다는 뜻으로 보입니다.

전역으로 `log*`를 검색해봤습니다.

![image.png](images/image.png)

`Log.?` 형식이 존재합니다.

e, w, d, i, v가 있습니다.

https://i5i5.tistory.com/286

>
>
>
> Android에서 Log Level은 다음의 순서를 따르고 있습니다. 또한, Android에서 default log level은 INFO로 설정되어 있습니다.
>
> **VERBOSE < DEBUG < INFO < WARN < ERROR <ASSERT**
>

### `E`

![log.e → 내부 에러가 발생했을 때 로깅하는 것으로 보입니다](images/image_1.png)

log.e → 내부 에러가 발생했을 때 로깅하는 것으로 보입니다.

### `i`

![log.i → failed 관련 에러가 많으며, 그렇게 중요하지 않은 정보를 로깅하는 것으로 보입니다](images/image_2.png)

log.i → failed 관련 에러가 많으며, 그렇게 중요하지 않은 정보를 로깅하는 것으로 보입니다.

### `v`

![log.v → 이 역시 그다지 중요해 보이지 않습니다](images/image_3.png)

log.v → 이 역시 그다지 중요해 보이지 않습니다.

### `w`

![log.w → 쿼리 실패 로그, GPS 타임스탬프 등을 로깅합니다. 다소 중요해 보입니다](images/image_4.png)

log.w → 쿼리 실패 로그, GPS 타임스탬프 등을 로깅합니다. 다소 중요해 보입니다.

### `d`

![log.d → 디버깅할 때 필요한 정보들이 로깅됩니다](images/image_5.png)

log.d → 디버깅할 때 필요한 정보들이 로깅됩니다.

Log.d 가장 하단에 보면 userName, password, object_value를 로깅하는 것을 볼 수 있습니다.

![image.png](images/image_6.png)

adb logcat을 실행하고 asdf / asdf로 로그인을 시도해보면

![image.png](images/image_7.png)

username, pw가 로그에 기록되는 것을 확인할 수 있습니다.

![image.png](images/image_8.png)

## 3. Impact (파급효과)

**실제로 가능한 것**

- username / pw를 로그에 그대로 기록합니다.

**추가로 가능할 수 있는 것**

- 공용 폰에 logcat을 켜 두면 비밀번호를 훔쳐볼 수 있습니다.
- 따로 키로거를 설치하지 않아도 자동으로 로깅되므로, 사용자는 본인 비밀번호가 로깅되고 있다는 사실조차 모른 채 넘어가게 됩니다.

## 4. 회고

**OWASP Mobile Top 10 (2024):** M8 – Security Misconfiguration (보안 구성 오류)
