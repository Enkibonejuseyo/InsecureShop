# [InsecureShop] 2. Insufficient URL Validation (불충분한 URL 검증)

- **취약점 유형:** Insufficient URL Validation
- **사용 도구:** JADX / ADB
- **CWE:** CWE-939 (Improper Authorization in Handler for Custom URL Scheme)

---

## 1. Description (문제 개요)

> Possible to load any arbitrary URL in webview via Deeplink.
딥링크를 통해 웹뷰(WebView)에 임의의 URL을 로드하는 것이 가능합니다.
> 

## 2. 분석 및 풀이 과정

![WebViewActivity](images/image.png)

WebViewActivity

먼저 문제 설명에 따라 AndroidManifest에서 WebViewActivity를 확인하였습니다.

소스 코드를 확인해보면 `android.intent.action.VIEW` 를 확인할 수 있고, 스킴과 호스트. 즉, `insecureshop://com.insecureshop` 을 확인할 수 있습니다

이 정보를 기억하면서 WebViewActivity 안으로 들어갑니다.

![image.png](images/image_1.png)

`onCreate()`는 Activity가 생성될 때 실행되는 초기화 함수이기 때문에 분석 시작점으로 활용하기 좋습니다.

### WebViewActivity 소스코드 분석

```java
protectedvoidonCreate(BundlesavedInstanceState){
super.onCreate(savedInstanceState);
```

`onCreate()` 함수가 activity 처음 생성할 때 실행하는 코드

```java
setContentView(R.layout.activity_webview);
setSupportActionBar((Toolbar) _$$_findCachedViewById(R.id.toolbar));
setTitle(getString(R.string.webview));
```

첫 번째 줄은 <u>activity에 어떤 화면 레이아웃 사용</u>할거냐?
→ 지금 상황에선 WebViewActivity에서 activity_webview 화면 사용할 것입니다

두 번째는 화면 위쪽 Toolbar(앱 상단에 제목이나 뒤로가기 버튼 표시하는 UI 같은 것입니다)를 ActionBar로 설정하는 코드.

번외로 $$_ 이거는 kotlin 코드 디컴파일 된건데 뷰 조회 관련 메서드 이름입니다.

세 번째는 화면 제목 설정하는 코드.

- ~~이거 다 취약점과 관련 없고 쓸데없는 거 같은데 왜 봤나요?~~
    
    → 그래도 어떤 건지 알고 또 관련 없는 걸 알아야 다음에 취약점과 관련 있는 부분들을 바로바로 볼 수 있다고 생각합니다. + 자바 공부겸..?
    

![image.png](images/image_2.png)

그다음 해당 소스코드를 더 살펴봅니다

`getSettings()`는 WebView의 설정 메뉴를 가져온다고 생각하면 됨

**설정메뉴**

- `settings.setJavaScriptEnabled(true);` : Javascript 허용
- `settings2.setLoadWithOverviewMode(true);` 화면 맞게 표시하는거
- `settings3.setUseWideViewPort(true);` viewport 설정
- `settings4.setAllowUniversalAccessFromFileURLs(true);` : `file://` 페이지의 JS가 다른 출처 접근하도록 허용
- `settings5.setUserAgentString(this.USER_AGENT);` : User-Agent 문자 지정

위의 설정을 `getSettings()`가 하나하나 가져오기 보다는 얘네를 관리하는 `WebSettings`를 만든다고 생각하면 됨

![image.png](images/image_3.png)

- `getIntent();`
    
    쉽게 말해서 현재 액티비티의 intent를 가져오는 코드입니다.
    
- `intent.getData();`
    
    `Uri uri = intent.getData();` = intent에서 uri 데이터만 꺼낸다는 의미입니다
    
    예를 들어 uri가 
    `insecureshop://com.insecureshop/web?url=https://example.com` 
    이렇게 되어있으면 uri는 이 주소를 구조적으로 다룰 수 있습니다
    
    - Scheme | `insecureshop`
    - Host | `com.insecureshop`
    - Path | `/web`
    - Query Parameter | `url=https://example.com`

![image.png](images/image_4.png)

- `String data = (String) null;` = data 변수를 초기값 null로 설정
- `if (!StringsKt.equals$default(uri.getPath(), "/web", false, 2, null)) {`
    
    쉽게 말하면 **Path**가 `/web`이 아니면(`!`) 중괄호 코드 실행해라.
    
- `if (StringsKt.equals$default(uri.getPath(), "/webview", false, 2, null)) {`
    
    **Path**가 `/webview`이면 중괄호 코드 실행해라.
    

```java
Intent intent2 = getIntent();
Uri data2 = intent2.getData();

if (data2 == null) {
    Intrinsics.throwNpe();
}

String queryParameter = data2.getQueryParameter("url");

if (queryParameter == null) {
    Intrinsics.throwNpe();
}
```

- intent2는 activity에 전달된 intent.
- data2는 그 intent에 담긴 uri 전체를 말합니다
- getQueryParameter("url")는 url이라는 이름의 파라미터값 가져옵니다
- intrinsics.ThroxNpe() 은 예외 발생시킴 (NullPointerException)

`insecureshop://com.insecureshop/webview?url=https://example.com` 

여기서 getQueryParameter는 https://example.com이 들어감

![image.png](images/image_5.png)

- `if (queryParameter.endsWith("[insecureshopapp.com](http://insecureshopapp.com/)")) {
data = uri.getQueryParameter("url");
}`
    
    `/webview` 경로에서는 `url` 파라미터가 `insecureshopapp.com`으로 끝날 때만 `data`에 URL을 저장함( `?url=insecureshoppapp.com`)
    
- `data = data3 != null ? data3.getQueryParameter("url") : null;` 
>> 조건 ? 참일 때 값 : 거짓일 때 값
    
    data3에 uri가 있는가?
    O → data에 url 파라미터 값 저장
    X → data에 null 저장
    

```java
} else {
    Intent intent4 = getIntent();
    Intrinsics.checkExpressionValueIsNotNull(intent4, "intent");
    Uri data4 = intent4.getData();
    data = data4 != null
        ? data4.getQueryParameter("url")
        : null;
}
```

이거는 이제 Path가 /web 일 때 실행되는 else구문입니다

intent 가져오고 intent null인지 검사하고 intent에서 uri 전체를 가져옵니다.
이 주소가 data4에 들어가고 아까랑 같이
data4에 uri 있습니다? 
O → data에 url 파라미터 값 저장 
X → data에 null 저장

```java
if (data == null) {
    finish();
}

webview.loadUrl(data);
Prefs.INSTANCE.getInstance(this).setData(data);
```

data가 null이면 종료인데 return이랑 달라서 아래 코드까지 수행을 함

`webview.loadUrl(data);` 는 webview에 로드하도록 요청하는거 
= 쉽게 말해 data 변수에 있는거 웹페이지에 열도록 함

<aside>

**최종적인 코드 읽는 순서**

Intent에서 URI 전체를 가져옵니다

URI가 null이 아니면 계속 진행

data를 null로 초기화

URI의 Path가 /web인지 검사

/webview이면 URL 끝부분을 검사

/web이면 URL을 바로 data에 저장

data를 WebView의 loadUrl()에 전달

</aside>

### 취약점 분석

위 코드들을 분석하면서 Insecureshop에는 두 가지 경로가 존재합니다

1. insecureshop://com.insecureshop/webview
2. insecureshop://com.insecureshop/web

먼저 /webview 경로에서는 

```java
if (queryParameter.endsWith("insecureshopapp.com")) {
    data = uri.getQueryParameter("url");
}
```

이런 코드가 있었는데 이를 통해 원래 의도는 url을 insecureshopapp.com으로 제한하려는 의도로 생각됩니다.

그런데 /web에서는 

```java
else {
    Intent intent4 = getIntent();
    Uri data4 = intent4.getData();

    data = data4 != null
        ? data4.getQueryParameter("url")
        : null;
}
```

도메인 검사 조건이 존재하지 않습니다.

이로 인해 외부에서 Deep Link, `https://example.com` 이런거 전달하면, /web이 아니니깐 else구문이 실행이 될 것이고 검증없이 data 변수에 저장이 됨

마지막으로 webview.loadUrl(data)로 `https://example.com` 으로 웹 페이지 로드가 시도될 것을 추측할 수 있습니다

### exploit

![image.png](images/image_6.png)

`WebViewaActivity`의 `intent-filter`를 보면 android.intent.action.VIEW와 스킴 호스트를 알 수 있습니다 해당 정보를 통해 adb 명령어를 사용

adb를 통해 실행

![image.png](images/image_7.png)

`am start -a android.intent.action.VIEW -d "insecureshop://com.insecureshop/web?url=https://www.naver.com"` 

- am start : 액티비티 실행
- -a android.intent.action.VIEW : view 요청 보낼게(URI 보여줘라)
- -d “URI” : 이 URI도 함께 전달(Deel Link 주소 전달)

![image.png](images/image_8.png)

![image.png](images/image_9.png)

이렇게 InsecureShop을 통해 네이버가 열린 것을 확인할 수 있습니다

## 3. Impact (파급효과)

**실제로 가능한 것**

- Deep Link의 /web url 검증이 제대로 이루어지지 않아 웹뷰에서 로드가 가능합니다

**추가로 가능할 수 있는 것**

- 코드 분석을 보면서 JS 실행이 활성화 되어있는 것을 확인했는데, 악용이 가능할 거 같았습니다.

## 4. 회고

**새롭게 알게 된 개념이나 기술**

- WebViewActivity 소스 코드 분석하면서 자바 코드 보는 눈이 조금 생김
- WebView의 `loadUrl()`과 URL 검증 부재로 발생하는 취약점의 원리를 이해합니다

**풀이 과정에서 어려웠던 점**

- `if-else` 구조와 삼항 연산자를 해석하는 데 어려움이 있었습니다.
- `/web`과 `/webview` 경로에 따라 URL 검증 로직이 다르게 적용되는 부분을 이해하는 데 시간이 꽤나 오래 걸렸습니다

**추가로 공부하고 싶은 내용**

- mitigation
- Deep Link 및 WebView 관련 취약점의 다른 공격 사례

**OWASP Mobile Top 10 (2024):** M4 – Insufficient Input/Output Validation (불충분한 입출력 검증)

https://developer.android.com/reference/android/webkit/WebView

https://developer.android.com/guide/components/intents-filters?hl=ko
