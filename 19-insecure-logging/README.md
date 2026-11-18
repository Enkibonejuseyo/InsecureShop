# [InsecureShop] 19. Insecure Logging (안전하지 않은 로깅)

- **취약점 유형:** Insecure Logging
- **사용 도구:** JADX / ADB
- **CWE:** CWE-532 (Insertion of Sensitive Information into Log File)

---

## 1. Description (문제 개요)

User credentials are leaked in logcat. Only attackers with physical access to the device can access this information.

> 사용자 자격 증명이 logcat에 노출된다. 이 정보는 기기에 물리적으로 접근할 수 있는 공격자만 확인할 수 있다.
> 

## 2. 분석 및 풀이 과정

크리덴셜이 로깅된다는 건데, logcat으로 leak을 할 수 있다 라는거 같음

전역으로 log* 를 검색해봄

![image.png](images/image.png)

`Log.?`형식이 존재하는데 

e, w, d, i, v 가 있음

https://i5i5.tistory.com/286

> 
> 
> 
> Android에서 Log Level은 다음의 순서를 따르고 있다. 또한, Android에서 default log level은 INFO로 설정되어 있다.
> 
> **VERBOSE < DEBUG < INFO < WARN < ERROR <ASSERT**
> 

### `E`

![log.e → 내부 에러 터졌을 때 로깅하는 것으로 보임](images/image_1.png)

log.e → 내부 에러 터졌을 때 로깅하는 것으로 보임

아마 로그인은 INFO로 추정됨
로그인성공! 뭐 이런느낌으로 로깅할거같은데 

### `i`

![log.i → failed 관련 에러가 많은데, 그렇게 중요하지 않은 정보를 로깅하는듯](images/image_2.png)

log.i → failed 관련 에러가 많은데, 그렇게 중요하지 않은 정보를 로깅하는듯

### `v`

![log.v → 여기도 썩 중요해보이지 않음](images/image_3.png)

log.v → 여기도 썩 중요해보이지 않음

### `w`

![log.w → 쿼리 실패 로그, GPS 타임스탬프 등 로깅함. 좀 중요해보이긴 함](images/image_4.png)

log.w → 쿼리 실패 로그, GPS 타임스탬프 등 로깅함. 좀 중요해보이긴 함

### `d`

![log.d → 디버깅할 때 필요한 정보들이 로깅됨](images/image_5.png)

log.d → 디버깅할 때 필요한 정보들이 로깅됨

Log.d 가장 하단에 보면 userName, password, object_value를 로깅하는 것을 볼 수 있음

![image.png](images/image_6.png)

adb logcat을 하고 asdf / asdf 로 로그인 시도를 해보면

![image.png](images/image_7.png)

username, pw 가 로그에 찍히는 것을 알 수 있음

![image.png](images/image_8.png)

근데 이게 왜 위험하지? self-attack 아닌가? 

이전에 저장돼 있던 로그를 볼 수 있으면 좀 위험할듯

친구한테 이거 로그인했다 로그아웃해보셈
시킨뒤에

집가서 로그 까서 비밀번호 훔쳐보기

현재 버퍼에 있는 것만 바로 볼 수 있다고 함

하지만 이게 왜 문제냐? 

공용 폰에 logcat 켜놓고 비번 훔쳐보면 파급력이 있을 듯

따로 키로거를 설치하지 않아도 자동 로깅이 돼버리니까 사용자 입장에선 어케 할 수가 없는 거 같음

## 3. Impact (파급효과)

**실제로 가능한 것**

- username / pw를 로그에 그대로 기록한다

**추가로 가능할 수 있는 것**

공용 폰에 logcat 켜놓고 비번 훔쳐볼 수가 있음
따로 키로거를 설치하지 않아도 자동 로깅이 돼 버리니까 사용자입장에선 본인 비밀번호가 로깅되고 있다는 사실도 모른 채 넘어가게 됨.

## 4. 회고

**OWASP Mobile Top 10 (2024):** M8 – Security Misconfiguration (보안 구성 오류)
