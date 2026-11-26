# [InsecureShop] 7. Theft of Arbitrary Files (임의 파일 탈취)

- **취약점 유형:** Theft of Arbitrary Files
- **사용 도구:** JADX / ADB / Android Studio
- **CWE:** CWE-22 (Path Traversal)

---

## 1. Description (문제 개요)

> Possible to steal files from app's local storage via ChooserActivity.
ChooserActivity를 통해 앱의 로컬 저장소에 있는 임의의 파일을 탈취할 수 있습니다.
>

## 2. 분석 및 풀이 과정

먼저 문제 설명에서 ChooserActivity를 통해 파일을 탈취할 수 있다고 하였으므로 ChooserActivity를 확인합니다.

![image.png](images/image.png)

### ChooserActivity 소스코드 분석

#### onCreacte() 메서드 분석

<aside>

```java
@Override
protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_chooser);
        Intent intent = getIntent();
        Intrinsics.checkExpressionValueIsNotNull(intent, "intent");
```

- **`protected void onCreate(Bundle savedInstanceState) {`**
    
    `onCreate()`는 액티비티가 생성될 때 호출되는 메서드입니다.
    여기서는 ChooserActivity가 생성되면서 실행되는 초기화 작업입니다.
    
- **`super.onCreate(savedInstanceState);`**
    
    `super`는 부모 클래스를 의미합니다.
    
    
    
    다음과 같이 AppCompatActivity를 extends(상속)받습니다.
    
    따라서 부모 클래스의 onCreate() 메서드를 호출하는 코드입니다.
    
- **`setContentView(R.layout.activity_chooser);`**
    
    Activity에 표시할 화면 레이아웃을 지정합니다.
    
    보통 이렇게 작성되어 있으면 `res/layout/activity_chooser.xml` 경로를 가리킵니다.
    
    ![해당 경로에 가면 확인할 수 있습니다](images/image_2.png)
    
    해당 경로에 가면 확인할 수 있습니다.
    
    따라서 `R.layout.activity_chooser`는 해당 레이아웃 리소스를 가리키는 코드이며, ChooserActivity에서 사용할 화면 레이아웃을 설정하는 코드입니다.
    
- **`Intent intent = getIntent();`**
    
    먼저 첫 번째 줄은 현재 액티비티(ChooserActivity) 실행할 때 전달된 intent 객체가 있을텐데 그거를 가져와서 intent 변수에 저장하는 것입니다.
    
    - `Intent`는 자료형이고 `intent`는 변수입니다.
    
- **`Intrinsics.checkExpressionValueIsNotNull(intent, "intent");`**
    
    `intent`가 null인지 확인합니다.
    
    그래서 intent가 null이면 예외를 발생시킵니다!
    
</aside>

<aside>

```java
if (intent.getExtras() != null) {
    Parcelable parcelableExtra = getIntent().getParcelableExtra("android.intent.extra.STREAM");
    if (parcelableExtra == null) {
        throw new TypeCastException("null cannot be cast to non-null type android.net.Uri");
    }
    Uri uri = Uri.fromFile(new File(((Uri) parcelableExtra).toString()));
    Intrinsics.checkExpressionValueIsNotNull(uri, "Uri.fromFile(File(uri.toString()))");
    makeTempCopy(uri, getFilename(uri));
}
```

`getExtras()`는 intent에 저장된 추가 데이터를 Bundle 형태로 가져오는 메서드입니다.

- **Bundle이란?**
    
    안드로이드에서 데이터를 Key-Value(키-값) 쌍으로 저장하는 자료구조입니다.
    
    ```java
    // [1]
    Intent intent = new Intent();
    intent.putExtra("name", "Alice");
    intent.putExtra("age", 25);
    
    Bundle bundle = intent.getExtras();
    ------------------------------------------
    // [2]
    {
        "name": "Alice",
        "age": 25
    }
    ```
    
    예를 들어 [1] 코드처럼 작성되어 있으면 bundle에는 [2]처럼 데이터가 들어 있습니다.
    
    데이터를 꺼낼 때는
    
    ```java
    String name = bundle.getString("name");
    int age = bundle.getInt("age");
    ```
    
    쉽게 말해 put으로 넣고 get으로 꺼냅니다.
    
- **`if (intent.getExtras() != null) {`**
    
    intent에 추가 데이터가 있으면(`!=null`) 중괄호 안의 코드를 실행합니다.
    
- **`Parcelable parcelableExtra = getIntent().getParcelableExtra("android.intent.extra.STREAM");`**
    - **Parcelable이란?**
        
        안드로이드에서 객체를 다른 컴포넌트로 전달할 수 있도록 해주는 인터페이스입니다.
        
        이 객체를 전달하기 쉬운 형태로 변환하고, 받은 쪽에서 다시 복원할 수 있게 해줍니다.
        
    - `"android.intent.extra.STREAM”` : 이미지, 동영상, 파일 등을 공유할 때 사용하는 Key입니다.
    
    현재 `intent`에서 `android.intent.extra.STREAM`에 해당하는 `Parcelable` 데이터를 가져와 `parcelableExtra` 변수에 저장합니다.
    
    좀 더 쉽게 말하면 **현재 전달 받은 intent에서 STREAM이라는 Key로 저장된 객체를 꺼내 Parcelable 타입으로 parcelableExtra 변수에 저장합니다**
    
    - 쉬운 예시
        
        만약 다음과 같이 데이터가 들어있다면
        
        ```java
        Intent
         ├── "name" : "Alice"
         ├── "age"  : 25
         └── "android.intent.extra.STREAM"
               └── Uri(사진을 가리키는 주소)
        ```
        
        `Parcelable parcelableExtra = getIntent().getParcelableExtra("android.intent.extra.STREAM");` 코드를 실행하면
        STREAM에 해당하는 사진의 Uri 객체가 parcelableExtra에 저장됩니다.
        
        사진 파일이 저장되는 것은 아닙니다.
        
    
- **`if (parcelableExtra == null) {
    throw new TypeCastException("null cannot be cast to non-null type android.net.Uri"); }`**
    
    앞에서 가져온 parcelableExtra가 null이면 지정된 메시지(null cannot ~)와 함께 예외를 반환합니다.
    
- **`Uri uri = Uri.fromFile(
new File(((Uri) parcelableExtra).toString())
);`**
    - `(Uri) parcelableExtra`는 형변환입니다.
        
        앞에서 Parcelable 자료형으로 선언한 것을 Uri 타입으로 변환합니다.
        
    - `((Uri) parcelableExtra).toString()`
        
        방금 Uri로 변환한 객체를 문자열 형태로 표현하겠다는 뜻입니다.
        
        예를 들어 `file:///sdcard/example.txt` 같은 값이 있다면 이 문자열 표현을 반환합니다.
        
    - `new File(((Uri) parcelableExtra).toString())`
        
        `new`는 새로운 객체를 생성하고, `File`은 파일이나 디렉터리 경로를 표현합니다.
        위에서 받은 문자열을 파일 경로로 취급해 File 객체를 생성합니다.
        
    - `Uri.fromFile(new File(...))`
        
        앞에서의 File 객체를 기반으로 file:// 형식의 URI를 생성합니다.
        
    
    **Parcelable 데이터 → Uri 타입으로 변환한 뒤 문자열로 표현,
    해당 문자열로 File 객체를 생성 → 다시 파일 URI로 만들어 `uri` 변수에 저장합니다**
    
- **`Intrinsics.checkExpressionValueIsNotNull(
uri, "Uri.fromFile(File(uri.toString()))"
);`**
    
    앞서와 똑같은 `uri != null` 검사 코드입니다.
    

- **`makeTempCopy(uri, getFilename(uri));`**
    
    `getFilename(uri)` 와 `makeTempCopy()` 두 메서드가 있습니다.
    
    - `getFilename(uri)`
        
        uri를 인자로 받아 파일 이름을 가져옵니다.
        
    - `makeTempCopy()`
        
        [인자]
        [uri] = 앞에서 생성한 uri 객체
        [getFilename(uri)] = uri를 이용해 얻은 파일 이름
        
    
    생성한 URI와 해당 URI에서 얻은 파일 이름을 `makeTempCopy()` 메서드에 전달해 실행합니다.
    
</aside>

❗**전체 실행 흐름**

- Activity 초기화 → `ChooserActivity` 화면 생성 및 레이아웃 설정
- Intent 객체 가져오기 → `getIntent()`로 전달된 Intent 수신
- 추가 데이터 확인 → `getExtras()`로 데이터 존재 여부 검사
- STREAM 데이터 추출 → `getParcelableExtra()`로 URI 데이터 가져오기
- null 검사 → 데이터가 없으면 예외 발생
- URI 객체 생성 → 전달받은 데이터를 파일 URI 형태로 변환
- 파일 복사 메서드 호출 → `makeTempCopy()`에 URI와 파일 이름 전달

---

#### makeTempCopy()  메서드 분석

<aside>

```java
private final Uri makeTempCopy(Uri fileUri, String original_filename) {
    try {
```

onCreate() 메서드 분석할 때 말했듯 makeTempCopy는  두 인자를 받는 메서드입니다.

`fileUri` :  복사할 원본 파일의 URI
`original_filename` : 복사할 파일 이름
`private` : 클래스 내부에서만 호출 가능합니다.
`final` : 하위 클래스에서 이 메서드를 재정의할 수 없습니다.

반환 자료형은 Uri이고, `try {}`는 예외 발생 코드를 감싸는 역할을 합니다.

</aside>

<aside>

```java
StringBuilder sb = new StringBuilder();
File externalStorageDirectory = Environment.getExternalStorageDirectory();

Intrinsics.checkExpressionValueIsNotNull(
    externalStorageDirectory,
    "Environment.getExternalStorageDirectory()"
);

sb.append(externalStorageDirectory.getAbsolutePath());
sb.append(File.separator);
sb.append("insecureshop");

String path = sb.toString();
```

먼저 StringBuilder 객체를 생성합니다.

- `StringBuilder`는 여러 문자열을 이어 붙일 때 사용하는 클래스입니다.
    - 예시
        
        ```java
        StringBuilder sb = new StringBuilder();
        
        sb.append("Hello");
        sb.append(" World");
        
        System.out.println(sb.toString());
        
        /* 실행 결과
        Hello World
        */
        ```
        

이후 `Environment.getExternalStorageDirectory()`를 호출하여 Android의 외부 저장소 루트 디렉토리를 가져옵니다.

- 외부 저장소 루트 디렉토리
    
    외부 저장소는 사진, 동영상, 다운로드 파일 등을 저장하는 공간입니다.
    루트 디렉터리는 해당 저장 공간의 가장 상위 폴더입니다.
    
    ```
    # 예시
    /storage/emulated/0/ <- 루트 디렉터리
        ├── Download/
        ├── DCIM/
        ├── Pictures/
        └── Movies/
    ```
    

외부 저장소 예시를 다음과 같이 가정합니다.
`/storage/emulated/0`

이후 append()를 통해 세 가지 문자열을 순서대로 연결합니다.

1. `getAbsolutePath()` → 외부 저장소의 절대 경로
2. `File.separator` → 경로 구분자 `/`
3. `"insecureshop"` → 디렉터리 이름

`/storage/emulated/0**/insecureshop**` 이렇게 최종적으로 경로가 만들어집니다.

마지막으로 `sb.toString()`을 호출해 완성 경로를 문자열로 변환 후 `path` 변수에 저장합니다.

</aside>

<aside>

```java
File directory = new File(path);

if (!directory.exists()) {
    directory.mkdirs();
}
```

앞에서 생성한 path로 File 객체를 생성합니다.

그리고 디렉터리가 존재하지 않으면 `mkdirs()`를 호출해 디렉터리를 생성합니다. 즉 파일을 저장할 insecureshop 디렉터리를 준비합니다.

</aside>

<aside>

```java
File fileTemp = new File(path, original_filename);
fileTemp.createNewFile();

Uri uriFromFile = Uri.fromFile(fileTemp);
```

쉽게 말해 경로와 파일 이름을 조합해 File 객체를 생성합니다.

예를 들어 파일 이름이 `test.txt`라면 '경로/파일이름' 형태로 만들어집니다.
`/storage/emulated/0/insecureshop/test.txt`

- **`fileTemp.createNewFile();`**
    
    해당 파일이 존재하지 않을 경우 새 빈 파일을 생성합니다.
    
- **`Uri.fromFile(fileTemp)`**
    
    파일 경로를 URI 형태로 변환하고 `uriFromFile` 변수에 저장합니다.
    
</aside>

<aside>

```java
InputStream inputStreamOpenInputStream = getContentResolver().openInputStream(fileUri);
OutputStream outputStreamOpenOutputStream = getContentResolver().openOutputStream(uriFromFile);

byte[] bArr = new byte[8192];
```

- InputStream : 원본 파일에서 데이터를 읽기 = 파일 읽기
예) fileUri가 사진 파일을 가리키고 있으면 해당 사진의 데이터를 읽을 준비를 합니다.
- OutputStream : 가져온 데이터를 새 파일에 넣습니다 = 파일 쓰기
원본에서 가져온 데이터를 새 파일에 저장할 준비를 합니다.
- **`getContentResolver()`** : 안드로이드에서 URI를 이용해 콘텐츠에 접근할 수 있게 해주는 메서드입니다.
- **`byte[] bArr = new byte[8192];`**
    
    8192바이트 배열을 생성하며 buffer 역할을 합니다.
    → 데이터 한 번에 처리 대신 8192바이트씩 나눠서 읽습니다.
    
</aside>

<aside>

```java
while (true) {
    Integer len = inputStreamOpenInputStream != null ? Integer.valueOf(inputStreamOpenInputStream.read(bArr)) : null;

    if (len == null || len.intValue() != -1) {
        if (len != null) {
            int it = len.intValue();
            if (outputStreamOpenOutputStream != null) {
                outputStreamOpenOutputStream.write(bArr, 0, it);
            }
        }
    }
}
```

InputStream이 null이 아니면 read(bArr)로 데이터를 읽고, 읽은 바이트 수를 len에 저장합니다.
InputStream이 null이면 len에 null을 저장합니다.

- **`if (len == null || len.intValue() != -1) {`**
    
    `-1`은 read()가 파일 끝에 도달하면 반환하는 값입니다. 따라서 파일 끝에 도달하지 않은 경우가 조건입니다.
    
    **len이 null이거나 파일 끝에 도달하지 않았습니다 ⇒ if 문 실행**
    

- **`int it = len.intValue();
if (outputStreamOpenOutputStream != null) {
outputStreamOpenOutputStream.write(bArr, 0, it);
}`**
    
    `len.intValue()`로 읽은 바이트 수를 int 값으로 가져옵니다(`it`).
    
    이후 `write(bArr, 0, it)`를 호출해 버퍼의 0번부터 `it`바이트만큼 복사 대상 파일에 기록합니다.
    
    예를 들어 5000바이트를 읽었다면 5000바이트를 기록합니다.
    
    ⇒ 이를 반복하면서 원본 파일 데이터를 복사합니다.
    
</aside>

<aside>

```java
} catch (Exception e) {
    return null;
}
```

위 try 블록에서 예외가 발생하면 catch 블록 실행됩니다.

예외 객체는 `e` 변수로 받고 null을 반환하여 메서드를 종료합니다.

</aside>

❗**전체 실행 흐름**

- 메서드 인자 수신 → 원본 파일 URI와 파일 이름 전달받기
- 외부 저장소 경로 생성 → 외부 저장소에 `/insecureshop` 경로 결합
- 디렉터리 생성 → 저장 디렉터리가 없으면 새로 생성
- 복사 대상 파일 준비 → 전달받은 파일 이름으로 파일 생성
- 파일 URI 생성 → 복사 대상 파일을 URI 형태로 변환
- 입출력스트림 생성 → 원본 파일을 읽고 대상 파일에 쓰기 위한 스트림 생성
- 버퍼 생성 → 8192바이트 크기의 임시 저장 공간 생성
- 파일 데이터 복사 → 반복문을 통해 원본 파일을 읽고 대상 파일에 기록
- 예외 처리 → 오류 발생 시 `null` 반환

> 원본 파일의 데이터를 읽어 외부 저장소의 `insecureshop` 디렉터리에 복사하도록 구현된 메서드
>

---

<aside>

#### getFilename() 메서드 분석

```java
public final String getFilename(Uri uri) {
    Intrinsics.checkParameterIsNotNull(uri, "uri");
```

첫 줄은 메서드 정의이고, 두 번째 줄은 uri가 null이면 예외를 던지고 그렇지 않으면 진행합니다.

```java
String fileName = (String) null; // fileName 변수 선언 후 초기값 null 설정
Context context = getApplicationContext(); // Android 애플리케이션의 Context 객체 가져오는 메서드
String scheme = uri.getScheme(); // URI에서 scheme부분 추출
// ex) file, https 등
```

- `Context` : 앱의 리소스나 시스템 서비스에 접근할 때 사용하는 객체입니다.

```java
if (Intrinsics.areEqual(scheme, "file")) {
    return uri.getLastPathSegment();
}
return fileName;
```

scheme이 file과 같으면 URI의 마지막 경로를 반환합니다.

**마지막 경로란?**
→ 예) file:///storage/emulated/0/insecureshop/<u>**test.txt**</u>

그러면 파일 이름(test.txt)을 추출한 뒤 getFilename() 메서드를 종료합니다.

```java
if (Intrinsics.areEqual(scheme, "content")) {
    String[] proj = {"_display_name"};
    Intrinsics.checkExpressionValueIsNotNull(context, "context");
    Cursor cursor = context.getContentResolver().query(uri, proj, null, null, null);
    if (cursor != null && cursor.getCount() != 0) {
        int columnIndex = cursor.getColumnIndexOrThrow("_display_name");
        cursor.moveToFirst();
        return cursor.getString(columnIndex);
    }
    return fileName;
}
```

- **`if (Intrinsics.areEqual(scheme, "content")) {`**
    
    이 코드는 먼저 scheme ≠ file 일 경우입니다.
    
    scheme이 **content**라면
    (`content://` : URI는 Android에서 `ContentProvider`를 통해 데이터를 참조할 때 사용하는 URI 형식)
    
- **`String[] proj = {"_display_name"};`**
    
    콘텐츠 정보 중 파일 이름에 해당하는 표시 이름을 조회하도록 합니다.
    
- `Cursor cursor = context.getContentResolver().query(uri, proj, null, null, null);`
    
    ContentResolver : Android에서 ContentProvider가 제공하는 데이터 접근을 가능하게 해줍니다.
    
    이후 query() 호출
    
    - uri : 조회할 콘텐츠 URI
    - proj : `_display_name`
    - null, null, null : 검색 조건 미지정, 인자 미지정, 정렬 기준 미지정
    
    그 다음 조회 결과를 Cursor 객체로 반환합니다.
    
    쉽게 말해 조회 결과가 들어간 표를 행 이동하면서 데이터를 읽게 해줍니다.
    

```java
if (cursor != null && cursor.getCount() != 0) {
    int columnIndex =
        cursor.getColumnIndexOrThrow("_display_name");

    cursor.moveToFirst();
    return cursor.getString(columnIndex);
}
```

조회 결과 객체가 존재하고(&&) 조회된 데이터가 한 개 이상 존재하는지 확인합니다.

- `getColumnIndexOrThrow()` : 지정 컬럼 위치의 인덱스 가져옵니다.
    
    여기서는 `_display_name` 위치를 가져와 columnIndex 변수에 저장합니다.
    컬럼이 존재하지 않으면 예외를 발생시킵니다.
    
- `cursor.moveToFirst();`
    
    조회 결과의 첫 번째 행으로 이동합니다.
    
- `return cursor.getString(columnIndex);`
    
    현재 행에서 지정한 컬럼 값을 문자열로 가져옵니다.
    

파일 이름을 추출하지 못한 경우 기존에 선언된 fileName 변수의 null 초기값을 반환합니다.

</aside>

❗**전체 실행 흐름**

- 메서드 인자 수신 → 파일 이름을 추출할 URI 객체 전달받기
- URI null 검사 → 전달받은 URI가 `null`인지 확인
- 변수 초기화 → 파일 이름 변수 및 Application Context 준비
- URI Scheme 추출 → `getScheme()`으로 URI 유형 확인
- file Scheme 처리 → `getLastPathSegment()`로 파일 이름 추출
- content Scheme 처리 → `ContentResolver.query()`로 `_display_name` 조회
- 조회 결과 확인 → `Cursor`에서 파일 이름을 가져와 반환
- 기타 경우 처리 → 파일 이름을 추출하지 못하면 `null` 반환

> `getFilename()`은 전달받은 URI의 Scheme을 확인하여 `file://` 형식이면 경로의 마지막 부분을 파일 이름으로 반환합니다.
`content://` 형식이면 `ContentResolver`를 통해 `_display_name` 값을 조회하여 반환하는 메서드입니다.
파일 이름을 추출하지 못한 경우에는 `null`을 반환합니다.
>

### 취약점 분석

이 문제의 핵심은 `ChooserActivity`가 외부에서 전달받은 파일 경로를 어떻게 처리하는가 → 앱 내부 저장소에 존재하는 파일을 외부 저장소로 복사할 수 있다는 것입니다.

먼저 외부 앱에서 `ChooserActivity`를 실행할 수 있는지 확인하기 위해 `AndroidManifest.xml`에서 해당 Activity의 선언 부분을 확인합니다.

```java
<activity
    android:name="com.insecureshop.ChooserActivity"
    android:excludeFromRecents="true">
    <intent-filter>
        <action android:name="android.intent.action.VIEW"/>
        <category android:name="android.intent.category.DEFAULT"/>
    </intent-filter>
    <intent-filter>
        <action android:name="android.intent.action.SEND"/>
        <category android:name="android.intent.category.DEFAULT"/>
        <data android:mimeType="application/*"/>
        <data android:mimeType="audio/*"/>
        <data android:mimeType="image/*"/>
        <data android:mimeType="text/*"/>
        <data android:mimeType="video/*"/>
    </intent-filter>
    <meta-data
        android:name="android.service.chooser.chooser_target_service"
        android:value=".ConversationChooserTargetService"/>
</activity>
```

해당 코드를 보면 `android:exported` 속성이 명시되어 있지 않습니다.

 참고 자료를 확인하면

![image.png](images/image_3.png)

처음에는 `exported` 속성이 없으므로 외부에서 실행할 수 없다고 생각했습니다.

하지만 관련 자료를 확인하면서 안드로이드의 Activity 설정을 확인한 결과 `intent-filter`가 존재하는 경우 기본적으로 `exported=true`로 처리될 수 있다는 것을 알게 되었습니다.

![image.png](images/image_4.png)

![image.png](images/image_5.png)

- `android.intent.action.VIEW`: 데이터 조회 요청
- `android.intent.action.SEND`: 데이터 공유 요청

또한 `intent-filter`를 보면 `ACTION_VIEW`와 `ACTION_SEND` 요청을 처리하도록 선언되어 있으며, `text/*`, `image/*` 등 여러 mimetype을 허용하고 있습니다.

특히 `ACTION_SEND`를 통해 파일 URI를 포함한 Intent를 전달할 수 있다는 점에 주목합니다.

따라서 `ChooserActivity`가 외부 호출을 허용하는 상태라면, 외부에서도 파일 URI를 전달하여 앞서 분석한 파일 복사 기능을 실행하도록 유도가 가능합니다.

앞서 분석한 `onCreate()` 메서드에서는 Intent의 `android.intent.extra.STREAM`에 포함된 URI를 추출 → 해당 URI를 `makeTempCopy()` 메서드에 전달

여기서 문제는 **외부에서 전달된 파일 경로가 접근을 허용해도 되는 경로인지 확인하는 검증 과정이 없다**는 점입니다.

외부 호출자가 `STREAM`에 임의의 파일 경로를 지정할 수 있으면, `ChooserActivity`는 해당 파일이 앱 내부 저장소에 존재하는 파일인지 확인하지 않고 복사를 시도합니다.

일반적으로 다른 앱은 InsecureShop의 내부 저장소인 `/data/data/com.insecureshop/`에 직접 접근할 수 없습니다.

하지만 `ChooserActivity`는 InsecureShop 앱의 구성 요소이므로 앱 자신에게 허용된 파일 접근 권한을 사용할 수 있습니다.

이때 외부에서 전달한 경로가 InsecureShop의 내부 파일을 가리킨다면, 앱이 자신의 권한으로 해당 파일을 읽고 외부 저장소에 복사하는 문제가 발생할 수 있습니다.

즉 **외부 호출자가 직접 접근할 수 없는 파일을 InsecureShop이 대신 읽고 복사하도록 유도**할 수 있다는 것이 핵심 취약점입니다.

지금까지 분석한 내용을 바탕으로 예상되는 취약점 흐름은 다음과 같습니다.

1. 외부에서 `ChooserActivity` 실행
2. `ACTION_SEND` Intent의 `STREAM`에 InsecureShop 내부 파일 경로 지정
3. `ChooserActivity`가 전달받은 URI를 처리
4. 파일 경로에 대한 적절한 검증 없이 `makeTempCopy()` 실행
5. InsecureShop이 자신의 권한으로 내부 파일 읽기 시도
6. 읽어온 파일 데이터를 외부 저장소의 `insecureshop` 디렉터리에 복사 시도

외부에서 전달한 파일 경로를 신뢰해 처리하기 때문에 앱 내부 저장소에 존재하는 파일이 외부 저장소로 복사될 가능성이 있습니다.

다만 외부 저장소에 복사된 파일을 다른 앱에서 실제로 읽을 수 있는지는 잘 모르겠습니다.

따라서 앞서 분석한 내용이 실제로 동작하는지 확인을 위해 앱 내부 저장소에 존재하는 파일을 대상으로 `ChooserActivity`를 호출하는 exploit을 진행합니다.

### exploit

1. 앱 내부 저장소 확인

```bash
su
cd /data/data/com.insecureshop
find . -type f
```

`find . -type f` 를 실행한 결과 `cache` 등의 디렉터리에 파일이 많이 존재하여 분석이 어려웠습니다.

따라서 파일을 한 번에 검색하지 않고 디렉터리별로 접근하여 확인하는 방식으로 변경했습니다.

![image.png](images/image_6.png)

그중 `shared_prefs` 디렉터리를 확인합니다.

`shared_prefs`는 안드로이드의 `SharedPreferences`를 이용해 저장된 데이터가 XML 파일 형태로 존재할 수 있는 디렉터리입니다.

앱 설정이나 로그인 상태 등의 정보가 저장될 수 있어 내부 파일 접근 취약점 검증 대상으로 사용했습니다.
(어떤 파일을 대상으로 해도 무방합니다. 외부로 복사되는 동작을 확인하는 것이 목적이기 때문입니다.)

다음 명령어를 실행해 파일 목록과 권한을 확인합니다.
`ll shared_prefs/`

실행 결과 다음 파일들을 확인했습니다.

![image.png](images/image_7.png)

**2. 복사 파일 선정**

확인한 파일 중 `Prefs.xml`을 복사 대상으로 선정했습니다.
(다른 파일도 무방합니다.)

1. InsecureShop 앱 내부 저장소에 존재하는 파일
2. 파일 접근 권한 제한되어있어 다른 앱에서 직접 읽기 불가
3. 원본 파일과 복사된 파일을 비교하여 취약점 재현 여부를 검증 가능

`ls -l` 결과로 확인한 파일 권한입니다.

![image.png](images/image_8.png)

other에게 접근 권한이 없는 것을 확인했습니다. 따라서 일반적인 다른 앱은 해당 파일을 읽을 수 없습니다.

해당 파일 경로 :

`/data/data/com.insecureshop/shared_prefs/Prefs.xml`

**3. 원본 파일이랑 sha256 비교**

복사가 정상적으로 이루어졌는지 확인하기 위함입니다.

![image.png](images/image_9.png)

`b386d7cfd247a7c5f3215de7cc3de5195c3c04566afa820d10d3d3e3bd13f116`

**4. ChooserActivity 실행**

ChooserActivity를 실행해 내부 파일 복사를 시도합니다.

이때 root 권한으로 복사하는 것이 아니라 앱 자신의 권한으로 복사를 시도해야 합니다.
(root 권한으로 시도하면 취약점이 없어도 파일을 읽을 수 있습니다.)

일반 adb 쉘에서 다음 명령어 실행

`am start -n com.insecureshop/.ChooserActivity --eu android.intent.extra.STREAM /data/data/com.insecureshop/shared_prefs/Prefs.xml`

- `-n` : 실행할 activity 지정
- `--eu` : URI 형태 데이터 전달

`-eu` 옵션은 `onCreate()` 메서드에서 `getParcelableExtra("android.intent.extra.STREAM")`을 통해 URI 객체를 가져오도록 구현되어 있습니다.
즉 `ChooserActivity`가 처리하는 형식에 맞춰 `Prefs.xml`의 경로를 전달합니다.

![image.png](images/image_10.png)

 `ChooserActivity`를 대상으로 `ACTION_SEND` 실행 요청이 전달되었습니다. 단, 이 메시지는 Activity 실행 요청 결과이므로 실제 파일 복사가 성공했는지는 별도로 확인해야 합니다.

**5. 외부 저장소에서 복사 파일 확인**

[앞서 분석한 `makeTempCopy()` 메서드](7%20Theft%20of%20Arbitrary%20(%EC%9E%84%EC%9D%98%EC%9D%98%20%EB%8C%80%EC%83%81%20%ED%83%88%EC%B7%A8)%203fc9a67ec5fd80ff928eea7b9737f107.md)에서 외부 저장소에 `insecureshop` 디렉터리를 생성하고, 해당 경로에 파일을 복사하도록 구현되어 있었습니다.

일반적인 안드로이드 에뮬레이터에서 외부 저장소는 다음 경로에 해당합니다.

```
/storage/emulated/0
```

또한 `/sdcard`는 일반적으로 동일한 저장소를 가리키므로, 복사본의 예상 경로는 다음과 같습니다.

```
/sdcard/insecureshop/Prefs.xml
```

따라서 다음 명령어로 파일 존재 여부를 확인합니다.

```bash
ls -l /sdcard/insecureshop/
```

![image.png](images/image_11.png)

**6. SHA-256 비교를 통한 파일 동일성 검증**

![image.png](images/image_12.png)

`sha256sum` 실행 결과 원본과 동일한 파일임을 알 수 있습니다.

이를 통해 외부 저장소의 `Prefs.xml`이 원본 파일과 동일한 내용을 가지고 있다는 강한 증거를 확보합니다.

따라서 단순히 파일 이름만 같은 빈 파일이 존재하는 것이 아니라, 원본 내부 파일의 내용이 외부 저장소에도 존재함을 확인할 수 있습니다.

**7. Exploit 결과**

`ChooserActivity`에 InsecureShop 내부 파일의 경로를 전달하여 외부 저장소로 파일이 복사되는지 확인

1. 앱 내부 저장소에서 `Prefs.xml` 파일 확인
2. 원본 파일의 sha256 해시값 확보
3. 일반 adb 셸에서 `ChooserActivity` 실행 요청 성공
4. 외부 저장소 `/sdcard/insecureshop/`에서 `Prefs.xml` 파일 확인
5. 원본과 외부 저장소 파일의 sha256 해시값 일치

## 3. Impact (파급효과)

**실제로 가능한 것**

- 외부에서 `ChooserActivity`를 호출해 앱 내부 저장소의 `Prefs.xml` 파일을 외부 저장소로 복사하는 동작이 가능합니다.
- 원본과 복사본의 해시값이 일치하는 것으로 내부 파일과 동일한 내용이 외부 저장소에 존재함을 검증했습니다.

**추가로 가능할 수 있는 것**

- 내부에 민감한 값이 존재할 경우 정보 유출로 이어질 수 있습니다.
- 파일 탈취가 가능할 것으로 보입니다.

## 4. 회고

- 새롭게 알게 된 개념이나 기술
    - `android:exported`와 `intent-filter` 설정에 따라 Activity가 외부에서 실행될 수 있다는 점을 알게 되었습니다.
    - ADB의 `am start`와 `--eu` 옵션을 이용해 Activity에 파일 URI를 전달하는 방법을 익혔습니다.
- 풀이 과정에서 어려웠던 점
    - 코드를 읽는 것이 아직 미숙하다고 느꼈습니다.
    - 이미 실행 중인 Activity에 Intent가 전달되어 `onCreate()`가 다시 실행되지 않는 문제를 겪었고, 앱을 재부팅하여 해결했습니다.

**OWASP Mobile Top 10 (2024):** M8 – Security Misconfiguration (보안 구성 오류)
