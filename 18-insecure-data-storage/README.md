# [InsecureShop] 18. Insecure Data Storage (안전하지 않은 데이터 저장)

- **취약점 유형:** Insecure Data Storage
- **사용 도구:** JADX / ADB
- **CWE:** CWE-312 (Cleartext Storage of Sensitive Information)

---

## 1. Description (문제 개요)

> The app stores user credentials locally without encrypting them.
앱이 사용자 인증 정보를 암호화하지 않고 기기 내부에 저장합니다.
> 

## 2. 분석 및 풀이 과정

먼저 해당 로그인 정보를 얻는 과정은 [1번 풀이](1%20Hardcoded%20Credentials%20(%ED%95%98%EB%93%9C%EC%BD%94%EB%94%A9%EB%90%9C%20%EC%9D%B8%EC%A6%9D%EC%A0%95%EB%B3%B4)%203f59a67ec5fd80d78160c80c46f2584a.md)를 참고

`LoginActivity`를 확인한 결과, 로그인이 성공하면 사용자가 입력한 아이디와 비밀번호를 `Prefs` 클래스에 전달합니다

```java
if (auth) {
    Prefs.INSTANCE.getInstance(getApplicationContext())
        .setUsername(username);
    Prefs.INSTANCE.getInstance(getApplicationContext())
        .setPassword(password);
}
```

`Prefs` 클래스는 두 값을 별도의 보호 없이 `SharedPreferences`에 저장

```java
public final void setUsername(String value) {
    sharedpreferences.edit().putString("username", value).apply();
}

public final void setPassword(String value) {
    sharedpreferences.edit().putString("password", value).apply();
}
```

따라서 로그인 정보는 다음 파일에 평문 XML로 저장됩니다

```
/data/data/com.insecureshop/shared_prefs/Prefs.xml
```

> 계정이 앱 내부에 하드코딩된 것은 1번 취약점이고, 18번에서는 해당 계정으로 로그인한 뒤 입력한 비밀번호가 로컬에 어떻게 저장되는지만 확인
> 

### Exploit

1. adb 연결 후, 해당 로그인 계정으로 로그인
2. 로그인 성공 후에 `shared_prefs` 이동
3. `Prefs.xml` 읽기

```bash
adb devices 
adb shell
su
cd /data/data/com.insecureshop/shahred_prefs
cat Prefs.xml
```

![image.png](images/image.png)

비밀번호가 암호문이나 해시가 아니라 입력한 원문 그대로 저장도미. 

취약점의 원인은 로그인 비밀번호 원문을 불필요하게 `SharedPreferences`에 저장합니다

## 3. Impact (파급효과)

**실제로 가능한 것**

- `Prefs.xml`에서 로그인 아이디와 비밀번호 원문을 확인할 수 있습니다.
- 앱 내부 파일을 읽을 수 있는 공격자는 별도의 복호화 없이 인증정보를 획득할 수 있습니다.

**추가로 가능할 수 있는 것**

- 크리덴셜 스터핑이 가능합니다

## 4. 회고

**OWASP Mobile Top 10 (2024):** M9 – Insecure Data Storage (안전하지 않은 데이터 저장)
