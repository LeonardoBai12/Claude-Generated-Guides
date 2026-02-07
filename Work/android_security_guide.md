# Android Security - Complete Guide

**For Senior Android Developers**

A comprehensive guide to securing Android applications in production environments, with focus on practical implementation and real-world scenarios.

---

# Part 1: Fundamentals

## What is Mobile Security?

Mobile security is a multi-layered defense strategy protecting:
- User data (personal information, credentials, financial data)
- App integrity (preventing tampering, reverse engineering)
- Device resources (preventing abuse, malware)
- Network communications (preventing interception, manipulation)

### The Core Principle

**"Never trust the client"**

Everything on the mobile device can be compromised:
- Code can be decompiled
- Data can be extracted
- Network traffic can be intercepted
- The device itself may be rooted/jailbroken

Your job is to make attacks difficult and protect user data, while understanding that backend validation is the ultimate security layer.

---

## Security Principles

### Defense in Depth

Multiple layers of security controls, so if one fails, others remain:

```
User Data
    ↓
[Encryption Layer]
    ↓
[Secure Storage Layer]
    ↓
[Access Control Layer]
    ↓
[Network Security Layer]
    ↓
[Backend Validation]
```

### Least Privilege

Request only necessary permissions:

```kotlin
// Bad - requesting unnecessary permissions
<uses-permission android:name="android.permission.READ_CONTACTS" />
<uses-permission android:name="android.permission.ACCESS_FINE_LOCATION" />
<uses-permission android:name="android.permission.CAMERA" />

// Good - only what's needed
<uses-permission android:name="android.permission.INTERNET" />
```

### Fail Secure

Default to secure state on errors:

```kotlin
fun authenticateUser(token: String): Boolean {
    return try {
        validateToken(token)
    } catch (e: Exception) {
        false // Fail secure - deny access
    }
}
```

### Security by Design

Built-in from architecture phase, not added later:

```
Design Phase → Threat Modeling
Development → Secure Coding
Testing → Security Testing
Deployment → Security Monitoring
```

### Zero Trust

Verify everything, trust nothing:

```kotlin
// Don't trust client-side validation
fun processPayment(amount: Double) {
    // Always validate on backend
    if (!backend.validatePayment(amount)) {
        throw SecurityException("Invalid payment")
    }
}
```

### Data Minimization

Collect only what's necessary:

```kotlin
// Bad - sending unnecessary data
data class UserProfile(
    val name: String,
    val email: String,
    val phone: String,
    val address: String,
    val cpf: String,        // Unnecessary
    val birthDate: String   // Unnecessary
)

// Good - minimal data
data class UserProfile(
    val name: String,
    val email: String
)
```

---

## The Android Security Model

### Application Sandbox

Each app runs in its own isolated process:

```
User A (UID 10001)
├── App A Process
├── Private Data Directory (/data/data/com.app.a)
└── Cannot access other apps' data

User B (UID 10002)
├── App B Process
├── Private Data Directory (/data/data/com.app.b)
└── Cannot access other apps' data
```

### Permission System

Apps must request permissions for sensitive operations:

```kotlin
// Runtime permission request
val permission = Manifest.permission.CAMERA

if (checkSelfPermission(permission) != PackageManager.PERMISSION_GRANTED) {
    requestPermissions(arrayOf(permission), REQUEST_CODE)
}
```

### Secure Boot Chain

```
Device Powers On
    ↓
Bootloader (verified)
    ↓
Kernel (verified)
    ↓
System Partition (verified)
    ↓
Apps Launch
```

### Hardware-Backed Security

Modern Android devices have dedicated security chips:
- **Trusted Execution Environment (TEE)**: Isolated from main OS
- **Hardware-backed Keystore**: Keys never leave secure hardware
- **Biometric sensors**: Fingerprint, face recognition

---

## Threat Landscape

### Common Attack Vectors

| Threat | Description | Impact |
|--------|-------------|--------|
| Data Breaches | Unauthorized access to stored data | High |
| MITM Attacks | Network traffic interception | High |
| Reverse Engineering | Extracting secrets from APK | Medium |
| Code Injection | SQL injection, XSS | High |
| Cryptographic Failures | Weak encryption, hardcoded keys | High |
| Authentication Bypass | Broken auth mechanisms | Critical |
| Insecure Storage | Plain text sensitive data | Critical |
| Insufficient Logging | No audit trail | Medium |

### Real-World Example: Banking App

**Attack Surface:**
```
Mobile App
├── Stored Data
│   ├── Auth tokens (must encrypt)
│   ├── Transaction history (must encrypt)
│   └── User preferences (can be plain)
├── Network Communication
│   ├── Login API (must pin cert)
│   ├── Payment API (must pin cert)
│   └── Analytics (can be unpinned)
├── Code
│   ├── API keys (must obfuscate/hide)
│   ├── Business logic (must obfuscate)
│   └── UI code (low risk)
└── Device State
    ├── Rooted? (detect and warn)
    ├── Emulator? (detect and limit)
    └── Debuggable? (prevent in production)
```

---

# Part 2: Data Protection

## Secure Storage Options

### Storage Hierarchy

| Storage Type | Security Level | Use Case | Location |
|--------------|---------------|----------|----------|
| Android Keystore | ⭐⭐⭐⭐⭐ | Cryptographic keys ONLY | Hardware/TEE |
| Encrypted DataStore | ⭐⭐⭐⭐⭐ | Auth tokens, sensitive prefs | `/data/data/` |
| Encrypted Room | ⭐⭐⭐⭐ | Large sensitive datasets | `/data/data/` |
| SharedPreferences | ⭐⭐ | Non-sensitive UI state | `/data/data/` |
| Internal Storage | ⭐⭐⭐ | App-private files | `/data/data/` |
| External Storage | ⭐ | Public files, NO secrets | `/sdcard/` |

### Decision Tree

```
What are you storing?

├─ Cryptographic keys?
│  └─ Android Keystore
│
├─ Auth tokens?
│  └─ Encrypted DataStore
│
├─ Large sensitive dataset (100+ records)?
│  └─ Encrypted Room Database
│
├─ User preferences (non-sensitive)?
│  └─ DataStore Preferences
│
├─ Temporary files?
│  └─ Cache directory
│
└─ Public files (images, documents)?
   └─ External Storage (but never secrets!)
```

---

## Android Keystore System

### What is Android Keystore?

A secure container for cryptographic keys that:
- Stores keys in hardware (TEE/Secure Element) when available
- Keys never leave the secure environment
- Cannot be extracted, even from rooted devices
- Supports biometric-protected keys

### Key Generation

```kotlin
private fun generateKey(): SecretKey {
    val keyGenerator = KeyGenerator.getInstance(
        KeyProperties.KEY_ALGORITHM_AES,
        "AndroidKeyStore"
    )
    
    val keyGenSpec = KeyGenParameterSpec.Builder(
        "my_key_alias",
        KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
    )
        .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
        .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
        .setKeySize(256)
        .setUserAuthenticationRequired(false)  // Can require biometric
        .build()
    
    keyGenerator.init(keyGenSpec)
    return keyGenerator.generateKey()
}
```

### Key Retrieval

```kotlin
private fun getKey(alias: String): SecretKey {
    val keyStore = KeyStore.getInstance("AndroidKeyStore").apply {
        load(null)
    }
    
    return keyStore.getKey(alias, null) as SecretKey
}
```

### Biometric-Protected Keys

```kotlin
private fun generateBiometricKey(): SecretKey {
    val keyGenerator = KeyGenerator.getInstance(
        KeyProperties.KEY_ALGORITHM_AES,
        "AndroidKeyStore"
    )
    
    val keyGenSpec = KeyGenParameterSpec.Builder(
        "biometric_key",
        KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
    )
        .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
        .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
        .setUserAuthenticationRequired(true)  // Requires biometric!
        .setInvalidatedByBiometricEnrollment(true)  // Invalidate if fingerprint changes
        .build()
    
    keyGenerator.init(keyGenSpec)
    return keyGenerator.generateKey()
}
```

---

## Encrypted DataStore

### What is Encrypted DataStore?

Modern replacement for SharedPreferences with:
- Built-in encryption using Android Keystore
- Async/await API (coroutines)
- Type safety
- Data consistency guarantees

### Dependencies

```gradle
// build.gradle.kts
dependencies {
    implementation("androidx.security:security-crypto:1.1.0-alpha06")
    implementation("androidx.datastore:datastore-preferences:1.0.0")
}
```

### Implementation

```kotlin
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.preferencesDataStore

// Create master key
private fun getMasterKey(context: Context): MasterKey {
    return MasterKey.Builder(context)
        .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
        .build()
}

// Create encrypted DataStore
private val Context.secureDataStore by preferencesDataStore(
    name = "secure_prefs"
)

// Save data
suspend fun saveToken(context: Context, token: String) {
    val tokenKey = stringPreferencesKey("auth_token")
    
    context.secureDataStore.edit { prefs ->
        prefs[tokenKey] = token
    }
}

// Read data
suspend fun getToken(context: Context): String? {
    val tokenKey = stringPreferencesKey("auth_token")
    
    val prefs = context.secureDataStore.data.first()
    return prefs[tokenKey]
}

// Delete data
suspend fun clearToken(context: Context) {
    val tokenKey = stringPreferencesKey("auth_token")
    
    context.secureDataStore.edit { prefs ->
        prefs.remove(tokenKey)
    }
}
```

### Complete Example: Token Storage

```kotlin
class SecureTokenStorage(private val context: Context) {
    
    private val Context.tokenDataStore by preferencesDataStore(
        name = "auth_tokens"
    )
    
    companion object {
        private val ACCESS_TOKEN_KEY = stringPreferencesKey("access_token")
        private val REFRESH_TOKEN_KEY = stringPreferencesKey("refresh_token")
        private val TOKEN_EXPIRY_KEY = stringPreferencesKey("token_expiry")
    }
    
    suspend fun saveTokens(
        accessToken: String,
        refreshToken: String,
        expiryMillis: Long
    ) {
        context.tokenDataStore.edit { prefs ->
            prefs[ACCESS_TOKEN_KEY] = accessToken
            prefs[REFRESH_TOKEN_KEY] = refreshToken
            prefs[TOKEN_EXPIRY_KEY] = expiryMillis.toString()
        }
    }
    
    suspend fun getAccessToken(): String? {
        val prefs = context.tokenDataStore.data.first()
        return prefs[ACCESS_TOKEN_KEY]
    }
    
    suspend fun getRefreshToken(): String? {
        val prefs = context.tokenDataStore.data.first()
        return prefs[REFRESH_TOKEN_KEY]
    }
    
    suspend fun isTokenExpired(): Boolean {
        val prefs = context.tokenDataStore.data.first()
        val expiry = prefs[TOKEN_EXPIRY_KEY]?.toLongOrNull() ?: return true
        
        return System.currentTimeMillis() > expiry
    }
    
    suspend fun clearAllTokens() {
        context.tokenDataStore.edit { prefs ->
            prefs.clear()
        }
    }
}
```

---

## Database Encryption

### SQLCipher for Room

Room databases can be encrypted using SQLCipher:

```gradle
// build.gradle.kts
dependencies {
    implementation("net.zetetic:android-database-sqlcipher:4.5.4")
    implementation("androidx.sqlite:sqlite-ktx:2.4.0")
}
```

### Implementation

```kotlin
import net.sqlcipher.database.SupportFactory

class SecureDatabaseManager(private val context: Context) {
    
    private fun getPassphrase(): ByteArray {
        // CRITICAL: Get passphrase from Android Keystore, NOT hardcoded!
        val key = getKeyFromKeystore("db_passphrase_key")
        
        // Derive passphrase from key
        return key.encoded
    }
    
    fun createDatabase(): AppDatabase {
        val passphrase = getPassphrase()
        val factory = SupportFactory(passphrase)
        
        return Room.databaseBuilder(
            context,
            AppDatabase::class.java,
            "encrypted_app.db"
        )
            .openHelperFactory(factory)  // Enable encryption
            .build()
    }
}

// Room Database definition
@Database(entities = [User::class, Transaction::class], version = 1)
abstract class AppDatabase : RoomDatabase() {
    abstract fun userDao(): UserDao
    abstract fun transactionDao(): TransactionDao
}
```

### Passphrase Management

```kotlin
object DatabaseKeyManager {
    
    private const val KEY_ALIAS = "database_encryption_key"
    
    fun getOrCreateDatabaseKey(context: Context): ByteArray {
        val keyStore = KeyStore.getInstance("AndroidKeyStore").apply {
            load(null)
        }
        
        // Check if key exists
        if (!keyStore.containsAlias(KEY_ALIAS)) {
            generateDatabaseKey()
        }
        
        val key = keyStore.getKey(KEY_ALIAS, null) as SecretKey
        return key.encoded
    }
    
    private fun generateDatabaseKey() {
        val keyGenerator = KeyGenerator.getInstance(
            KeyProperties.KEY_ALGORITHM_AES,
            "AndroidKeyStore"
        )
        
        val keyGenSpec = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .build()
        
        keyGenerator.init(keyGenSpec)
        keyGenerator.generateKey()
    }
}
```

---

## What Never to Store

### Never Store in Plain Text

```kotlin
// NEVER DO THIS!
val prefs = getSharedPreferences("app", MODE_PRIVATE)

// These should NEVER be in plain text:
prefs.edit()
    .putString("password", "user123")           // CRITICAL RISK!
    .putString("credit_card", "4111111111111")  // CRITICAL RISK!
    .putString("api_key", "sk_live_123456")     // HIGH RISK!
    .putString("auth_token", "Bearer xyz")      // HIGH RISK!
    .putString("cpf", "123.456.789-00")         // COMPLIANCE RISK!
    .apply()
```

### Never Hardcode Secrets

```kotlin
// NEVER DO THIS!
object ApiConfig {
    const val API_KEY = "sk_live_1234567890abcdef"  // Can be extracted!
    const val SECRET = "my_secret_password"          // Can be extracted!
    const val ENCRYPTION_KEY = "hardcoded_key"       // Can be extracted!
}
```

### Never Log Sensitive Data

```kotlin
// NEVER DO THIS!
Log.d("Auth", "User token: $authToken")          // Logged forever!
Log.d("Payment", "Credit card: $cardNumber")     // Logged forever!
Log.d("User", "CPF: ${user.cpf}")               // Logged forever!

// CORRECT: Redact sensitive data
Log.d("Auth", "User authenticated: ${user.id}")  // Safe
Log.d("Payment", "Payment method: ${payment.type}") // Safe
```

### Secure Logging

```kotlin
object SecureLogger {
    
    fun log(tag: String, message: String) {
        if (BuildConfig.DEBUG) {
            Log.d(tag, message)
        }
        // In production, logs are suppressed
    }
    
    fun logSensitive(tag: String, data: String) {
        // Never log sensitive data, even in debug
        log(tag, "Sensitive operation completed")
    }
    
    fun logError(tag: String, error: Throwable) {
        // Strip sensitive data from error messages
        val sanitized = sanitizeErrorMessage(error.message ?: "Unknown error")
        Log.e(tag, sanitized)
    }
    
    private fun sanitizeErrorMessage(message: String): String {
        return message
            .replace(Regex("token[=:]\\s*\\S+"), "token=***")
            .replace(Regex("password[=:]\\s*\\S+"), "password=***")
            .replace(Regex("\\d{3}\\.\\d{3}\\.\\d{3}-\\d{2}"), "***.***.***-**")
    }
}
```

### ProGuard: Remove Logs in Production

```proguard
# proguard-rules.pro
# Remove all debug logging
-assumenosideeffects class android.util.Log {
    public static *** d(...);
    public static *** v(...);
    public static *** i(...);
}
```

---

# Part 3: Network Security

## HTTPS Configuration

### Why HTTPS?

HTTP traffic is transmitted in plain text:

```
HTTP (Plain Text):
Client: "POST /login username=john&password=secret123"
↓ (visible to anyone on network)
Server: "200 OK token=abc123"

HTTPS (Encrypted):
Client: "����#$%^&*()_+}{[]"
↓ (encrypted, unreadable)
Server: "(*&^%$#@!~`}{[]"
```

### Network Security Config

```xml
<!-- res/xml/network_security_config.xml -->
<network-security-config>
    
    <!-- Disable all HTTP traffic -->
    <base-config cleartextTrafficPermitted="false">
        <trust-anchors>
            <certificates src="system" />
        </trust-anchors>
    </base-config>
    
    <!-- Allow HTTP only in debug for localhost -->
    <debug-overrides>
        <domain-config cleartextTrafficPermitted="true">
            <domain includeSubdomains="true">localhost</domain>
            <domain includeSubdomains="true">10.0.2.2</domain>
        </domain-config>
    </debug-overrides>
    
</network-security-config>
```

```xml
<!-- AndroidManifest.xml -->
<application
    android:networkSecurityConfig="@xml/network_security_config">
</application>
```

---

## Certificate Pinning

### What is Certificate Pinning?

Prevents Man-in-the-Middle attacks even if a Certificate Authority is compromised:

```
Without Pinning:
Attacker's Fake Certificate (signed by compromised CA)
    ↓
App trusts it ❌
    ↓
MITM successful, data stolen

With Pinning:
Attacker's Fake Certificate
    ↓
App checks pin: "This is not my server's certificate!"
    ↓
Connection refused ✅
    ↓
Attack prevented
```

### Network Security Config Pinning

```xml
<!-- res/xml/network_security_config.xml -->
<network-security-config>
    
    <domain-config>
        <domain includeSubdomains="true">api.yourbank.com</domain>
        
        <pin-set expiration="2027-01-01">
            <!-- Primary certificate -->
            <pin digest="SHA-256">AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=</pin>
            
            <!-- Backup certificate (for rotation) -->
            <pin digest="SHA-256">BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=</pin>
        </pin-set>
    </domain-config>
    
</network-security-config>
```

### Get Certificate Pin

```bash
# Get SHA-256 hash of your server's certificate
openssl s_client -connect api.yourbank.com:443 | \
  openssl x509 -pubkey -noout | \
  openssl rsa -pubin -outform der | \
  openssl dgst -sha256 -binary | \
  openssl enc -base64
```

### OkHttp Certificate Pinning

For more flexibility:

```kotlin
val certificatePinner = CertificatePinner.Builder()
    .add("api.yourbank.com", "sha256/AAAAAAAAAAAAAAAAAAAAAA==")
    .add("api.yourbank.com", "sha256/BBBBBBBBBBBBBBBBBBBBBB==")  // Backup
    .build()

val okHttpClient = OkHttpClient.Builder()
    .certificatePinner(certificatePinner)
    .connectTimeout(30, TimeUnit.SECONDS)
    .readTimeout(30, TimeUnit.SECONDS)
    .build()

// Use with Retrofit
val retrofit = Retrofit.Builder()
    .baseUrl("https://api.yourbank.com")
    .client(okHttpClient)
    .addConverterFactory(GsonConverterFactory.create())
    .build()
```

### Handling Pinning Failures

```kotlin
class SafeApiClient {
    
    fun createClient(): OkHttpClient {
        return OkHttpClient.Builder()
            .certificatePinner(createPinner())
            .addInterceptor { chain ->
                try {
                    chain.proceed(chain.request())
                } catch (e: SSLPeerUnverifiedException) {
                    // Certificate pinning failed
                    Log.e("Security", "Certificate pinning failed", e)
                    
                    // Alert backend
                    reportSecurityIncident("cert_pinning_failure")
                    
                    throw SecurityException("Connection security failed")
                }
            }
            .build()
    }
    
    private fun createPinner(): CertificatePinner {
        return CertificatePinner.Builder()
            .add("api.yourbank.com", "sha256/primary_cert_hash==")
            .add("api.yourbank.com", "sha256/backup_cert_hash==")
            .build()
    }
}
```

### Certificate Rotation Strategy

```
Current Certificate (expires 2026-06-01):
- Pin: AAAAAAAAAA...
- Status: Active

New Certificate (valid from 2026-05-01):
- Pin: BBBBBBBBBB...
- Status: Backup

Timeline:
2026-04-01: Deploy app with both pins
2026-05-01: Switch server to new certificate
2026-06-01: Old certificate expires
2026-07-01: Remove old pin from app

This gives 3 months overlap for users to update
```

---

## SSL/TLS Best Practices

### What to Do

```kotlin
// CORRECT SSL/TLS configuration
val connectionSpec = ConnectionSpec.Builder(ConnectionSpec.MODERN_TLS)
    .tlsVersions(TlsVersion.TLS_1_2, TlsVersion.TLS_1_3)
    .cipherSuites(
        CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        CipherSuite.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        CipherSuite.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
    )
    .build()

val client = OkHttpClient.Builder()
    .connectionSpecs(listOf(connectionSpec))
    .build()
```

### What NEVER to Do

```kotlin
// NEVER DO THIS - Trusts all certificates!
val trustAllCerts = arrayOf<TrustManager>(
    object : X509TrustManager {
        override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) {}
        override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {}
        override fun getAcceptedIssuers(): Array<X509Certificate> = arrayOf()
    }
)

val sslContext = SSLContext.getInstance("TLS")
sslContext.init(null, trustAllCerts, SecureRandom())

// This makes your app completely insecure!
```

---

# Part 4: Code Protection

## R8/ProGuard Obfuscation

### What is Obfuscation?

Transforms readable code into difficult-to-understand code:

```kotlin
// Before obfuscation (readable)
class PaymentProcessor {
    fun processPayment(amount: Double, cardNumber: String): Boolean {
        val encrypted = encryptCardNumber(cardNumber)
        return sendToServer(amount, encrypted)
    }
}

// After obfuscation (difficult to read)
class a {
    fun a(b: Double, c: String): Boolean {
        val d = b(c)
        return c(b, d)
    }
}
```

### Enable R8

```gradle
// build.gradle.kts
android {
    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
        }
    }
}
```

### ProGuard Rules

```proguard
# proguard-rules.pro

# Keep application class
-keep public class * extends android.app.Application

# Obfuscate everything else aggressively
-repackageclasses ''
-allowaccessmodification

# Remove all logging
-assumenosideeffects class android.util.Log {
    public static *** d(...);
    public static *** v(...);
    public static *** i(...);
    public static *** w(...);
    public static *** e(...);
}

# Keep data classes for serialization
-keep @kotlinx.serialization.Serializable class * { *; }

# Keep Retrofit interfaces
-keep interface * {
    @retrofit2.http.* <methods>;
}

# Keep Room entities
-keep @androidx.room.Entity class *
-keep @androidx.room.Dao class *

# Aggressive optimization
-optimizationpasses 5
-mergeinterfacesaggressively
-overloadaggressively

# Rename everything possible
-obfuscationdictionary dictionary.txt
-classobfuscationdictionary dictionary.txt
-packageobfuscationdictionary dictionary.txt
```

### Custom Obfuscation Dictionary

```
# dictionary.txt (use confusing names)
a
b
c
aa
ab
ac
ba
bb
bc
O0
O1
l1
```

---

## Native Code (NDK)

### Why Use Native Code?

Secrets in native code are harder to extract:

```
Java/Kotlin Secrets:
APK → Decompile with JADX → Read strings in 5 minutes

Native (NDK) Secrets:
APK → Extract .so file → Disassemble → Analyze ARM/x86 → Hours of work
```

### Native Implementation

```cpp
// native-lib.cpp
#include <jni.h>
#include <string>

// Obfuscate string at compile time
extern "C" JNIEXPORT jstring JNICALL
Java_com_yourapp_security_SecurityConfig_getApiKey(
    JNIEnv* env,
    jobject /* this */) {
    
    // Even better: XOR encode the string
    const char encoded[] = {0x73, 0x6b, 0x5f, 0x6c, 0x69, 0x76, 0x65, 0x5f};
    char decoded[9];
    
    for (int i = 0; i < 8; i++) {
        decoded[i] = encoded[i] ^ 0x42;  // XOR decode
    }
    decoded[8] = '\0';
    
    return env->NewStringUTF(decoded);
}
```

```kotlin
// Kotlin usage
object SecurityConfig {
    init {
        System.loadLibrary("native-lib")
    }
    
    external fun getApiKey(): String
}

// Usage
val apiKey = SecurityConfig.getApiKey()
```

### CMakeLists.txt

```cmake
cmake_minimum_required(VERSION 3.18.1)

project("nativesecurity")

add_library(
    native-lib
    SHARED
    native-lib.cpp
)

find_library(
    log-lib
    log
)

target_link_libraries(
    native-lib
    ${log-lib}
)
```

```gradle
// build.gradle.kts
android {
    defaultConfig {
        externalNativeBuild {
            cmake {
                cppFlags += "-std=c++17"
            }
        }
    }
    
    externalNativeBuild {
        cmake {
            path = file("src/main/cpp/CMakeLists.txt")
            version = "3.18.1"
        }
    }
}
```

---

## String Encryption

### StringCare Plugin

Encrypts strings at compile-time:

```gradle
// build.gradle.kts
plugins {
    id("io.github.stringcare") version "5.0.0"
}

stringcare {
    obfuscate = true
    encryptLogEnabled = false
}
```

```kotlin
// Usage - string is encrypted in APK
val apiKey = "sk_live_1234567890abcdef".reveal()  // Decrypts at runtime
```

### Manual String Obfuscation

```kotlin
object ObfuscatedStrings {
    
    // Base64 encoded string
    private const val ENCODED_API_KEY = "c2tfbGl2ZV8xMjM0NTY3ODkwYWJjZGVm"
    
    fun getApiKey(): String {
        return String(Base64.decode(ENCODED_API_KEY, Base64.DEFAULT))
    }
    
    // XOR encoded string
    private val ENCODED_SECRET = byteArrayOf(
        0x1b, 0x0f, 0x1f, 0x09, 0x08, 0x1d
    )
    
    fun getSecret(): String {
        val key = 0x42
        return String(ENCODED_SECRET.map { (it.toInt() xor key).toByte() }.toByteArray())
    }
}
```

---

## Root/Emulator Detection

### Root Detection

```kotlin
object RootDetector {
    
    fun isDeviceRooted(): Boolean {
        return checkRootBinaries() || 
               checkSuperuserApk() || 
               checkRootCloakingApps() ||
               checkBuildTags()
    }
    
    private fun checkRootBinaries(): Boolean {
        val paths = arrayOf(
            "/system/app/Superuser.apk",
            "/sbin/su",
            "/system/bin/su",
            "/system/xbin/su",
            "/data/local/xbin/su",
            "/data/local/bin/su",
            "/system/sd/xbin/su",
            "/system/bin/failsafe/su",
            "/data/local/su"
        )
        
        return paths.any { File(it).exists() }
    }
    
    private fun checkSuperuserApk(): Boolean {
        val packages = arrayOf(
            "com.noshufou.android.su",
            "com.thirdparty.superuser",
            "eu.chainfire.supersu",
            "com.koushikdutta.superuser"
        )
        
        val pm = context.packageManager
        return packages.any {
            try {
                pm.getPackageInfo(it, 0)
                true
            } catch (e: PackageManager.NameNotFoundException) {
                false
            }
        }
    }
    
    private fun checkRootCloakingApps(): Boolean {
        val packages = arrayOf(
            "com.devadvance.rootcloak",
            "com.devadvance.rootcloakplus",
            "de.robv.android.xposed.installer",
            "com.saurik.substrate",
            "com.zachspong.temprootremovejb",
            "com.amphoras.hidemyroot",
            "com.amphoras.hidemyrootadfree",
            "com.formyhm.hiderootPremium",
            "com.formyhm.hideroot"
        )
        
        val pm = context.packageManager
        return packages.any {
            try {
                pm.getPackageInfo(it, 0)
                true
            } catch (e: PackageManager.NameNotFoundException) {
                false
            }
        }
    }
    
    private fun checkBuildTags(): Boolean {
        return Build.TAGS?.contains("test-keys") == true
    }
}
```

### Emulator Detection

```kotlin
object EmulatorDetector {
    
    fun isEmulator(): Boolean {
        return checkBasicEmulatorProperties() ||
               checkAdvancedEmulatorProperties() ||
               checkEmulatorFiles()
    }
    
    private fun checkBasicEmulatorProperties(): Boolean {
        return Build.FINGERPRINT.contains("generic") ||
               Build.MODEL.contains("Emulator") ||
               Build.MODEL.contains("Android SDK") ||
               Build.MANUFACTURER.contains("Genymotion") ||
               Build.HARDWARE.contains("goldfish") ||
               Build.HARDWARE.contains("ranchu") ||
               Build.PRODUCT.contains("sdk") ||
               Build.PRODUCT.contains("emulator")
    }
    
    private fun checkAdvancedEmulatorProperties(): Boolean {
        val suspiciousValues = mapOf(
            "ro.hardware" to listOf("goldfish", "ranchu"),
            "ro.kernel.qemu" to listOf("1"),
            "ro.product.device" to listOf("generic"),
            "ro.serialno" to listOf("unknown")
        )
        
        return suspiciousValues.any { (key, values) ->
            val prop = getSystemProperty(key)
            values.any { prop?.contains(it, ignoreCase = true) == true }
        }
    }
    
    private fun checkEmulatorFiles(): Boolean {
        val emulatorFiles = arrayOf(
            "/dev/socket/qemud",
            "/dev/qemu_pipe",
            "/system/lib/libc_malloc_debug_qemu.so",
            "/sys/qemu_trace",
            "/system/bin/qemu-props"
        )
        
        return emulatorFiles.any { File(it).exists() }
    }
    
    private fun getSystemProperty(key: String): String? {
        return try {
            val process = Runtime.getRuntime().exec("getprop $key")
            process.inputStream.bufferedReader().readText().trim()
        } catch (e: Exception) {
            null
        }
    }
}
```

### Handling Detection

```kotlin
class SecurityChecker(private val context: Context) {
    
    fun performSecurityChecks() {
        val issues = mutableListOf<SecurityIssue>()
        
        if (RootDetector.isDeviceRooted()) {
            issues.add(SecurityIssue.ROOTED_DEVICE)
        }
        
        if (EmulatorDetector.isEmulator()) {
            issues.add(SecurityIssue.EMULATOR)
        }
        
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.M) {
            issues.add(SecurityIssue.OLD_OS_VERSION)
        }
        
        when {
            issues.isEmpty() -> {
                // All good, proceed normally
            }
            
            issues.contains(SecurityIssue.ROOTED_DEVICE) -> {
                showRootWarningDialog()
                // Limit functionality or continue with warning
            }
            
            issues.contains(SecurityIssue.EMULATOR) -> {
                // Log but allow (for development)
                if (!BuildConfig.DEBUG) {
                    showEmulatorWarning()
                }
            }
        }
    }
    
    private fun showRootWarningDialog() {
        AlertDialog.Builder(context)
            .setTitle("Security Warning")
            .setMessage("Your device appears to be rooted. This may compromise the security of your data.")
            .setPositiveButton("I Understand") { dialog, _ ->
                dialog.dismiss()
            }
            .setNegativeButton("Exit App") { _, _ ->
                exitProcess(0)
            }
            .setCancelable(false)
            .show()
    }
}

enum class SecurityIssue {
    ROOTED_DEVICE,
    EMULATOR,
    OLD_OS_VERSION,
    DEBUGGABLE_APP
}
```

---

# Part 5: Authentication & Authorization

## Biometric Authentication

### BiometricPrompt Implementation

```kotlin
class BiometricAuthManager(private val activity: FragmentActivity) {
    
    fun authenticate(
        title: String = "Authenticate",
        subtitle: String = "Verify your identity",
        onSuccess: () -> Unit,
        onError: (String) -> Unit
    ) {
        // Check if biometric is available
        val biometricManager = BiometricManager.from(activity)
        
        when (biometricManager.canAuthenticate(BIOMETRIC_STRONG)) {
            BiometricManager.BIOMETRIC_SUCCESS -> {
                showBiometricPrompt(title, subtitle, onSuccess, onError)
            }
            
            BiometricManager.BIOMETRIC_ERROR_NO_HARDWARE -> {
                onError("No biometric hardware available")
            }
            
            BiometricManager.BIOMETRIC_ERROR_HW_UNAVAILABLE -> {
                onError("Biometric hardware unavailable")
            }
            
            BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED -> {
                onError("No biometric credentials enrolled")
            }
        }
    }
    
    private fun showBiometricPrompt(
        title: String,
        subtitle: String,
        onSuccess: () -> Unit,
        onError: (String) -> Unit
    ) {
        val executor = ContextCompat.getMainExecutor(activity)
        
        val biometricPrompt = BiometricPrompt(
            activity,
            executor,
            object : BiometricPrompt.AuthenticationCallback() {
                
                override fun onAuthenticationSucceeded(
                    result: BiometricPrompt.AuthenticationResult
                ) {
                    super.onAuthenticationSucceeded(result)
                    onSuccess()
                }
                
                override fun onAuthenticationError(
                    errorCode: Int,
                    errString: CharSequence
                ) {
                    super.onAuthenticationError(errorCode, errString)
                    onError(errString.toString())
                }
                
                override fun onAuthenticationFailed() {
                    super.onAuthenticationFailed()
                    // Don't call onError here, user can retry
                }
            }
        )
        
        val promptInfo = BiometricPrompt.PromptInfo.Builder()
            .setTitle(title)
            .setSubtitle(subtitle)
            .setNegativeButtonText("Use password")
            .setAllowedAuthenticators(
                BIOMETRIC_STRONG or DEVICE_CREDENTIAL
            )
            .build()
        
        biometricPrompt.authenticate(promptInfo)
    }
}

// Usage
val authManager = BiometricAuthManager(this)

authManager.authenticate(
    title = "Payment Authorization",
    subtitle = "Confirm payment of R$ 1,000.00",
    onSuccess = {
        processPayment()
    },
    onError = { error ->
        showError(error)
    }
)
```

### Biometric with Crypto

Bind biometric authentication to cryptographic operations:

```kotlin
class CryptoAuthManager(private val activity: FragmentActivity) {
    
    private val cipher: Cipher by lazy {
        Cipher.getInstance(
            "${KeyProperties.KEY_ALGORITHM_AES}/" +
            "${KeyProperties.BLOCK_MODE_CBC}/" +
            "${KeyProperties.ENCRYPTION_PADDING_PKCS7}"
        )
    }
    
    private fun getOrCreateKey(): SecretKey {
        val keyStore = KeyStore.getInstance("AndroidKeyStore").apply {
            load(null)
        }
        
        if (!keyStore.containsAlias(KEY_ALIAS)) {
            val keyGenerator = KeyGenerator.getInstance(
                KeyProperties.KEY_ALGORITHM_AES,
                "AndroidKeyStore"
            )
            
            val keyGenSpec = KeyGenParameterSpec.Builder(
                KEY_ALIAS,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_CBC)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_PKCS7)
                .setUserAuthenticationRequired(true)
                .setInvalidatedByBiometricEnrollment(true)
                .build()
            
            keyGenerator.init(keyGenSpec)
            keyGenerator.generateKey()
        }
        
        return keyStore.getKey(KEY_ALIAS, null) as SecretKey
    }
    
    fun encryptWithBiometric(
        data: String,
        onSuccess: (EncryptedData) -> Unit,
        onError: (String) -> Unit
    ) {
        try {
            val key = getOrCreateKey()
            cipher.init(Cipher.ENCRYPT_MODE, key)
            
            val promptInfo = BiometricPrompt.PromptInfo.Builder()
                .setTitle("Authenticate to encrypt")
                .setNegativeButtonText("Cancel")
                .setAllowedAuthenticators(BIOMETRIC_STRONG)
                .build()
            
            val cryptoObject = BiometricPrompt.CryptoObject(cipher)
            
            val biometricPrompt = BiometricPrompt(
                activity,
                ContextCompat.getMainExecutor(activity),
                object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(
                        result: BiometricPrompt.AuthenticationResult
                    ) {
                        val authenticatedCipher = result.cryptoObject?.cipher
                        if (authenticatedCipher != null) {
                            val encrypted = authenticatedCipher.doFinal(
                                data.toByteArray(Charsets.UTF_8)
                            )
                            
                            onSuccess(
                                EncryptedData(
                                    ciphertext = Base64.encodeToString(encrypted, Base64.NO_WRAP),
                                    iv = Base64.encodeToString(authenticatedCipher.iv, Base64.NO_WRAP)
                                )
                            )
                        }
                    }
                    
                    override fun onAuthenticationError(
                        errorCode: Int,
                        errString: CharSequence
                    ) {
                        onError(errString.toString())
                    }
                }
            )
            
            biometricPrompt.authenticate(promptInfo, cryptoObject)
            
        } catch (e: Exception) {
            onError(e.message ?: "Encryption failed")
        }
    }
    
    companion object {
        private const val KEY_ALIAS = "biometric_encryption_key"
    }
}

data class EncryptedData(val ciphertext: String, val iv: String)
```

---

## OAuth 2.0 & Token Management

### Token Manager

```kotlin
class TokenManager(
    private val authApi: AuthApi,
    private val secureStorage: SecureTokenStorage
) {
    
    suspend fun getValidAccessToken(): Result<String> {
        val accessToken = secureStorage.getAccessToken()
        
        // Check if token exists
        if (accessToken == null) {
            return Result.failure(Exception("No token available"))
        }
        
        // Check if token is expired
        if (secureStorage.isTokenExpired()) {
            return refreshAccessToken()
        }
        
        return Result.success(accessToken)
    }
    
    private suspend fun refreshAccessToken(): Result<String> {
        val refreshToken = secureStorage.getRefreshToken()
            ?: return Result.failure(Exception("No refresh token"))
        
        return try {
            val response = authApi.refreshToken(
                RefreshTokenRequest(refreshToken)
            )
            
            // Save new tokens
            secureStorage.saveTokens(
                accessToken = response.accessToken,
                refreshToken = response.refreshToken,
                expiryMillis = System.currentTimeMillis() + response.expiresIn * 1000
            )
            
            Result.success(response.accessToken)
            
        } catch (e: HttpException) {
            if (e.code() == 401) {
                // Refresh token invalid, user must re-authenticate
                secureStorage.clearAllTokens()
                Result.failure(Exception("Session expired, please login again"))
            } else {
                Result.failure(e)
            }
        } catch (e: Exception) {
            Result.failure(e)
        }
    }
    
    suspend fun login(username: String, password: String): Result<Unit> {
        return try {
            val response = authApi.login(
                LoginRequest(username, password)
            )
            
            secureStorage.saveTokens(
                accessToken = response.accessToken,
                refreshToken = response.refreshToken,
                expiryMillis = System.currentTimeMillis() + response.expiresIn * 1000
            )
            
            Result.success(Unit)
            
        } catch (e: Exception) {
            Result.failure(e)
        }
    }
    
    suspend fun logout() {
        try {
            val token = secureStorage.getAccessToken()
            if (token != null) {
                authApi.logout(token)
            }
        } finally {
            secureStorage.clearAllTokens()
        }
    }
}
```

### Automatic Token Refresh Interceptor

```kotlin
class AuthInterceptor(
    private val tokenManager: TokenManager
) : Interceptor {
    
    override fun intercept(chain: Interceptor.Chain): Response {
        val originalRequest = chain.request()
        
        // Get valid token (refreshes if needed)
        val token = runBlocking {
            tokenManager.getValidAccessToken().getOrNull()
        }
        
        if (token == null) {
            // No token, let request fail
            return chain.proceed(originalRequest)
        }
        
        // Add token to request
        val authenticatedRequest = originalRequest.newBuilder()
            .header("Authorization", "Bearer $token")
            .build()
        
        val response = chain.proceed(authenticatedRequest)
        
        // If 401, token might have expired during request
        if (response.code == 401) {
            response.close()
            
            // Try to refresh token
            val refreshedToken = runBlocking {
                tokenManager.refreshAccessToken().getOrNull()
            }
            
            if (refreshedToken != null) {
                // Retry with new token
                val retryRequest = originalRequest.newBuilder()
                    .header("Authorization", "Bearer $refreshedToken")
                    .build()
                
                return chain.proceed(retryRequest)
            }
        }
        
        return response
    }
}
```

### JWT Token Parsing

```kotlin
object JwtParser {
    
    fun parseToken(token: String): JwtPayload? {
        return try {
            val parts = token.split(".")
            if (parts.size != 3) return null
            
            val payload = String(
                Base64.decode(parts[1], Base64.URL_SAFE or Base64.NO_WRAP)
            )
            
            val json = JSONObject(payload)
            
            JwtPayload(
                userId = json.optString("sub"),
                email = json.optString("email"),
                exp = json.optLong("exp"),
                iat = json.optLong("iat")
            )
        } catch (e: Exception) {
            null
        }
    }
    
    fun isTokenExpired(token: String): Boolean {
        val payload = parseToken(token) ?: return true
        val now = System.currentTimeMillis() / 1000
        return now > payload.exp
    }
}

data class JwtPayload(
    val userId: String,
    val email: String,
    val exp: Long,
    val iat: Long
)
```

---

## Session Security

### Auto-Logout on Inactivity

```kotlin
class SessionManager(private val tokenManager: TokenManager) {
    
    private var lastActivityTime = System.currentTimeMillis()
    private val inactivityTimeout = 5 * 60 * 1000L  // 5 minutes
    
    private val handler = Handler(Looper.getMainLooper())
    private val checkInactivityRunnable = object : Runnable {
        override fun run() {
            checkInactivity()
            handler.postDelayed(this, 30_000)  // Check every 30 seconds
        }
    }
    
    fun startMonitoring() {
        handler.post(checkInactivityRunnable)
    }
    
    fun stopMonitoring() {
        handler.removeCallbacks(checkInactivityRunnable)
    }
    
    fun recordActivity() {
        lastActivityTime = System.currentTimeMillis()
    }
    
    private fun checkInactivity() {
        val inactiveTime = System.currentTimeMillis() - lastActivityTime
        
        if (inactiveTime >= inactivityTimeout) {
            // User inactive for too long, logout
            CoroutineScope(Dispatchers.IO).launch {
                tokenManager.logout()
                
                withContext(Dispatchers.Main) {
                    // Navigate to login screen
                    notifyInactivityTimeout()
                }
            }
        }
    }
    
    private fun notifyInactivityTimeout() {
        // Send broadcast or use navigation component
        // to navigate to login screen
    }
}

// In base Activity/Fragment
abstract class BaseActivity : AppCompatActivity() {
    
    private val sessionManager: SessionManager by inject()
    
    override fun onResume() {
        super.onResume()
        sessionManager.startMonitoring()
    }
    
    override fun onPause() {
        super.onPause()
        sessionManager.stopMonitoring()
    }
    
    override fun onUserInteraction() {
        super.onUserInteraction()
        sessionManager.recordActivity()
    }
}
```

---

# Part 6: Runtime Security

## Screen Security

### Prevent Screenshots

```kotlin
class SecureActivity : AppCompatActivity() {
    
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        
        // Prevent screenshots and screen recording
        window.setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE
        )
        
        setContentView(R.layout.activity_secure)
    }
}
```

### Secure Composables

```kotlin
@Composable
fun SecureScreen() {
    val view = LocalView.current
    
    DisposableEffect(Unit) {
        val window = (view.context as? Activity)?.window
        
        // Set secure flag
        window?.setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE
        )
        
        onDispose {
            // Remove secure flag when leaving screen
            window?.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
        }
    }
    
    // Your secure content here
    SensitiveContent()
}
```

### Obscure App Switcher Preview

```kotlin
class SensitiveActivity : AppCompatActivity() {
    
    override fun onPause() {
        super.onPause()
        
        // Show blank screen in app switcher
        window.setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE
        )
    }
    
    override fun onResume() {
        super.onResume()
        
        // Remove flag when app is active
        window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
    }
}
```

---

## Data Minimization

### Only Send What's Needed

```kotlin
// Bad - sending unnecessary PII
data class UserUpdateRequest(
    val userId: String,
    val name: String,
    val email: String,
    val phone: String,
    val cpf: String,          // Unnecessary
    val birthDate: String,    // Unnecessary
    val address: String,      // Unnecessary
    val motherName: String    // Unnecessary
)

// Good - minimal data
data class UserUpdateRequest(
    val userId: String,
    val name: String,
    val email: String
)
```

### Tokenize Sensitive Data

```kotlin
// Bad - sending card details
data class PaymentRequest(
    val amount: Double,
    val cardNumber: String,      // Never send this!
    val cvv: String,             // Never send this!
    val expiryDate: String       // Never send this!
)

// Good - using payment token
data class PaymentRequest(
    val amount: Double,
    val paymentToken: String     // Tokenized by backend
)

// How to get payment token:
suspend fun tokenizeCard(card: CardDetails): String {
    // Call backend to tokenize card
    val response = paymentApi.tokenizeCard(card)
    return response.token
}

// Then use token for payment
suspend fun makePayment(amount: Double, token: String) {
    paymentApi.processPayment(
        PaymentRequest(amount, token)
    )
}
```

### Mask Sensitive Data in UI

```kotlin
@Composable
fun CreditCardDisplay(cardNumber: String) {
    val maskedNumber = cardNumber.takeLast(4).padStart(cardNumber.length, '*')
    
    Text(text = maskedNumber)  // Shows: ************1234
}

@Composable
fun CpfDisplay(cpf: String) {
    val masked = "***.***.***-${cpf.takeLast(2)}"
    
    Text(text = masked)  // Shows: ***.***.***.12
}
```

---

# Part 7: Input Validation & Injection Prevention

## SQL Injection Prevention

### Never Use Raw Queries

```kotlin
// DANGEROUS - SQL Injection vulnerability
fun searchUsers(query: String): List<User> {
    val sql = "SELECT * FROM users WHERE name = '$query'"
    return database.rawQuery(sql)
}

// Attack example:
searchUsers("'; DROP TABLE users; --")
// Executes: SELECT * FROM users WHERE name = ''; DROP TABLE users; --'
```

### Use Room Parameterized Queries

```kotlin
@Dao
interface UserDao {
    
    // SAFE - Room escapes parameters automatically
    @Query("SELECT * FROM users WHERE name = :query")
    suspend fun searchUsers(query: String): List<User>
    
    // SAFE - Multiple parameters
    @Query("SELECT * FROM users WHERE name = :name AND age > :minAge")
    suspend fun searchUsersFiltered(name: String, minAge: Int): List<User>
    
    // SAFE - IN clause
    @Query("SELECT * FROM users WHERE id IN (:userIds)")
    suspend fun getUsersByIds(userIds: List<String>): List<User>
}
```

---

## WebView Security

### Secure Configuration

```kotlin
class SecureWebViewClient : WebViewClient() {
    
    fun configureWebView(webView: WebView) {
        webView.settings.apply {
            // JavaScript - disable unless needed
            javaScriptEnabled = false
            
            // File access - disable
            allowFileAccess = false
            allowContentAccess = false
            allowFileAccessFromFileURLs = false
            allowUniversalAccessFromFileURLs = false
            
            // Mixed content - block
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.LOLLIPOP) {
                mixedContentMode = WebSettings.MIXED_CONTENT_NEVER_ALLOW
            }
            
            // Safe Browsing - enable
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                safeBrowsingEnabled = true
            }
            
            // Geolocation - disable
            setGeolocationEnabled(false)
            
            // DOM storage - disable unless needed
            domStorageEnabled = false
        }
        
        // Set WebViewClient to intercept URLs
        webView.webViewClient = this
    }
    
    override fun shouldOverrideUrlLoading(
        view: WebView,
        request: WebResourceRequest
    ): Boolean {
        val url = request.url.toString()
        
        // Whitelist trusted domains
        val trustedDomains = listOf(
            "https://yourapp.com",
            "https://api.yourapp.com"
        )
        
        return if (trustedDomains.any { url.startsWith(it) }) {
            false  // Allow
        } else {
            // Open in external browser or block
            true  // Block
        }
    }
}
```

### JavaScript Bridge Security

If you must enable JavaScript:

```kotlin
class SecureWebViewWithJS : AppCompatActivity() {
    
    @JavascriptInterface
    fun sendMessage(message: String) {
        // Validate and sanitize input
        val sanitized = sanitize(message)
        
        // Process safely
        processMes sage(sanitized)
    }
    
    private fun configureWebView(webView: WebView) {
        webView.settings.javaScriptEnabled = true
        
        // Only add interface if really needed
        webView.addJavascriptInterface(this, "AndroidBridge")
        
        // Load only trusted content
        webView.loadUrl("https://trusted-domain.com/page.html")
    }
    
    private fun sanitize(input: String): String {
        return input
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace("\"", "&quot;")
            .replace("'", "&#x27;")
            .replace("/", "&#x2F;")
    }
}
```

---

## Deep Link Validation

### Validate Deep Link Parameters

```kotlin
class DeepLinkActivity : AppCompatActivity() {
    
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        
        val data = intent.data
        if (data != null) {
            handleDeepLink(data)
        }
    }
    
    private fun handleDeepLink(uri: Uri) {
        // Validate scheme
        if (uri.scheme != "https" && uri.scheme != "yourapp") {
            Log.w("Security", "Invalid deep link scheme: ${uri.scheme}")
            finish()
            return
        }
        
        // Validate host
        if (uri.host != "yourapp.com") {
            Log.w("Security", "Invalid deep link host: ${uri.host}")
            finish()
            return
        }
        
        // Validate and sanitize parameters
        val userId = uri.getQueryParameter("user_id")
        val action = uri.getQueryParameter("action")
        
        if (userId != null && action != null) {
            // Validate format
            if (!isValidUserId(userId)) {
                Log.w("Security", "Invalid user ID format")
                finish()
                return
            }
            
            // Validate action against whitelist
            if (!isValidAction(action)) {
                Log.w("Security", "Invalid action: $action")
                finish()
                return
            }
            
            // Process safely
            processDeepLink(userId, action)
        }
    }
    
    private fun isValidUserId(userId: String): Boolean {
        // UUID format
        return userId.matches(
            Regex("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
        )
    }
    
    private fun isValidAction(action: String): Boolean {
        val allowedActions = setOf(
            "view_profile",
            "view_transaction",
            "open_settings"
        )
        
        return action in allowedActions
    }
}
```

---

# Part 8: Additional Security Measures

## Secure Logging

### Production Logging Strategy

```kotlin
object SecureLog {
    
    private const val TAG_PREFIX = "SecureApp"
    
    fun d(tag: String, message: String) {
        if (BuildConfig.DEBUG) {
            Log.d("$TAG_PREFIX:$tag", message)
        }
    }
    
    fun i(tag: String, message: String) {
        if (BuildConfig.DEBUG) {
            Log.i("$TAG_PREFIX:$tag", message)
        }
    }
    
    fun w(tag: String, message: String, throwable: Throwable? = null) {
        if (BuildConfig.DEBUG) {
            if (throwable != null) {
                Log.w("$TAG_PREFIX:$tag", message, throwable)
            } else {
                Log.w("$TAG_PREFIX:$tag", message)
            }
        }
    }
    
    fun e(tag: String, message: String, throwable: Throwable? = null) {
        val sanitized = sanitizeErrorMessage(message)
        
        if (throwable != null) {
            Log.e("$TAG_PREFIX:$tag", sanitized, throwable)
        } else {
            Log.e("$TAG_PREFIX:$tag", sanitized)
        }
        
        // Send to crash reporting (without sensitive data)
        reportToBackend(tag, sanitized)
    }
    
    // NEVER call this, even in debug
    fun sensitive(tag: String, data: String) {
        // Intentionally empty
        // Forces developer to think twice
    }
    
    private fun sanitizeErrorMessage(message: String): String {
        return message
            .replace(Regex("token[=:]\\s*\\S+"), "token=***")
            .replace(Regex("password[=:]\\s*\\S+"), "password=***")
            .replace(Regex("key[=:]\\s*\\S+"), "key=***")
            .replace(Regex("\\d{3}\\.\\d{3}\\.\\d{3}-\\d{2}"), "***.***.***-**")
            .replace(Regex("\\d{4}[\\s-]?\\d{4}[\\s-]?\\d{4}[\\s-]?\\d{4}"), "****-****-****-****")
    }
    
    private fun reportToBackend(tag: String, message: String) {
        // Send to your analytics/monitoring service
        // Firebase Crashlytics, Sentry, etc.
    }
}
```

---

## Dependency Security

### Keep Dependencies Updated

```gradle
// Use Gradle version catalog
// gradle/libs.versions.toml
[versions]
security-crypto = "1.1.0-alpha06"
biometric = "1.2.0-alpha05"
okhttp = "4.12.0"

[libraries]
androidx-security-crypto = { group = "androidx.security", name = "security-crypto", version.ref = "security-crypto" }
androidx-biometric = { group = "androidx.biometric", name = "biometric", version.ref = "biometric" }
okhttp = { group = "com.squareup.okhttp3", name = "okhttp", version.ref = "okhttp" }
```

### Scan for Vulnerabilities

```bash
# Add OWASP Dependency Check plugin
./gradlew dependencyCheckAnalyze

# Or use Snyk
snyk test

# Or use GitHub Dependabot
# (automatically scans and creates PRs)
```

### Remove Unused Dependencies

```gradle
// Build with dependency analysis
./gradlew buildHealth

// Remove unused dependencies
dependencies {
    // Remove anything you don't actually use
    // implementation("com.some:unused-library:1.0.0")  ❌
}
```

---

## Permissions Management

### Request Only What's Needed

```kotlin
// Bad - requesting everything
<uses-permission android:name="android.permission.CAMERA" />
<uses-permission android:name="android.permission.ACCESS_FINE_LOCATION" />
<uses-permission android:name="android.permission.READ_CONTACTS" />
<uses-permission android:name="android.permission.READ_SMS" />
<uses-permission android:name="android.permission.RECORD_AUDIO" />

// Good - only what's necessary
<uses-permission android:name="android.permission.INTERNET" />
<uses-permission android:name="android.permission.ACCESS_NETWORK_STATE" />
```

### Runtime Permissions

```kotlin
class PermissionManager(private val activity: Activity) {
    
    private val permissionLauncher = (activity as ComponentActivity)
        .registerForActivityResult(
            ActivityResultContracts.RequestPermission()
        ) { isGranted ->
            if (isGranted) {
                onPermissionGranted()
            } else {
                onPermissionDenied()
            }
        }
    
    fun requestCameraPermission() {
        when {
            // Already granted
            ContextCompat.checkSelfPermission(
                activity,
                Manifest.permission.CAMERA
            ) == PackageManager.PERMISSION_GRANTED -> {
                onPermissionGranted()
            }
            
            // Show rationale
            activity.shouldShowRequestPermissionRationale(
                Manifest.permission.CAMERA
            ) -> {
                showRationaleDialog()
            }
            
            // Request permission
            else -> {
                permissionLauncher.launch(Manifest.permission.CAMERA)
            }
        }
    }
    
    private fun showRationaleDialog() {
        AlertDialog.Builder(activity)
            .setTitle("Camera Permission")
            .setMessage("We need camera access to scan documents")
            .setPositiveButton("OK") { _, _ ->
                permissionLauncher.launch(Manifest.permission.CAMERA)
            }
            .setNegativeButton("Cancel", null)
            .show()
    }
    
    private fun onPermissionGranted() {
        // Proceed with camera
    }
    
    private fun onPermissionDenied() {
        // Handle denial gracefully
        Toast.makeText(
            activity,
            "Camera permission required",
            Toast.LENGTH_SHORT
        ).show()
    }
}
```

---

# Part 9: Testing & Validation

## Security Testing Tools

| Tool | Purpose | Usage |
|------|---------|-------|
| MobSF | Static & dynamic analysis | Upload APK, get security report |
| JADX | APK decompilation | Check for hardcoded secrets |
| Frida | Runtime instrumentation | Hook functions, bypass checks |
| Burp Suite | Traffic interception | Analyze API calls, test MITM |
| QARK | Automated security scanner | Find common vulnerabilities |
| APKTool | APK disassembly | Extract resources, manifests |

---

## MobSF (Mobile Security Framework)

### Setup with Docker

```bash
# Install MobSF
docker pull opensecurity/mobile-security-framework-mobsf

# Run MobSF
docker run -it -p 8000:8000 \
    opensecurity/mobile-security-framework-mobsf:latest

# Access at http://localhost:8000
```

### What MobSF Checks

1. **Hardcoded secrets**: API keys, passwords
2. **Insecure storage**: SharedPreferences, SQLite
3. **Network security**: HTTP usage, certificate pinning
4. **Code quality**: ProGuard, code vulnerabilities
5. **Permissions**: Excessive permissions
6. **Binary analysis**: Native code issues
7. **Manifest analysis**: Exported components

---

## Penetration Testing Checklist

### 1. Static Analysis

```bash
# Decompile APK
jadx-gui app-release.apk

# Check for:
✓ Hardcoded API keys
✓ Hardcoded passwords
✓ Hardcoded encryption keys
✓ Debug logs with sensitive data
✓ Backup enabled in manifest
✓ Exported components
```

### 2. Network Analysis

```bash
# Setup Burp Suite proxy
adb shell settings put global http_proxy 192.168.1.100:8080

# Test:
✓ Certificate pinning (should fail with custom CA)
✓ API authentication
✓ Data encryption in transit
✓ Sensitive data in URLs
✓ HTTP usage (should be blocked)
```

### 3. Storage Analysis

```bash
# Pull app data
adb root
adb pull /data/data/com.yourapp /tmp/app_data

# Check:
✓ SharedPreferences (should be encrypted)
✓ Database files (should be encrypted)
✓ Files contain sensitive data (should be encrypted)
✓ External storage usage (should have no secrets)
```

### 4. Runtime Analysis

```bash
# Use Frida to hook functions
frida -U -f com.yourapp -l hook_script.js

# Test:
✓ Root detection bypass
✓ Biometric bypass
✓ Certificate pinning bypass
✓ Debug detection bypass
```

### 5. Authentication Testing

```
✓ Brute force protection
✓ Session timeout
✓ Token expiration
✓ Biometric fallback
✓ Password complexity
```

---

## OWASP Mobile Top 10

| # | Vulnerability | Android Mitigation |
|---|---------------|-------------------|
| M1 | Improper Platform Usage | Follow Android security best practices |
| M2 | Insecure Data Storage | Encrypted DataStore + Android Keystore |
| M3 | Insecure Communication | HTTPS + Certificate Pinning |
| M4 | Insecure Authentication | BiometricPrompt + OAuth 2.0 |
| M5 | Insufficient Cryptography | Android Keystore + AES-GCM |
| M6 | Insecure Authorization | Backend validation, proper permission checks |
| M7 | Client Code Quality | R8 obfuscation, static analysis, code review |
| M8 | Code Tampering | Root detection, SafetyNet/Play Integrity |
| M9 | Reverse Engineering | R8 + ProGuard + NDK + String encryption |
| M10 | Extraneous Functionality | Remove debug code, logs, test endpoints |

---

## Security Checklist

### Before Release

**Data Storage:**
- [ ] Sensitive data encrypted (DataStore)
- [ ] Cryptographic keys in Android Keystore
- [ ] Database encrypted (SQLCipher)
- [ ] No secrets in SharedPreferences
- [ ] No secrets in external storage
- [ ] No sensitive data in logs

**Network:**
- [ ] All traffic uses HTTPS
- [ ] Certificate pinning configured
- [ ] Network Security Config present
- [ ] No custom TrustManagers
- [ ] Hostname verification enabled

**Code Protection:**
- [ ] R8/ProGuard enabled
- [ ] Obfuscation rules configured
- [ ] No hardcoded secrets
- [ ] NDK for sensitive constants
- [ ] Debug logging removed

**Authentication:**
- [ ] Biometric authentication working
- [ ] OAuth 2.0 implemented
- [ ] Token refresh mechanism
- [ ] Session timeout configured
- [ ] Secure token storage

**Testing:**
- [ ] MobSF scan passed
- [ ] No secrets in decompiled APK
- [ ] Certificate pinning tested
- [ ] Root detection tested
- [ ] Penetration testing done

---

# Part 10: Interview Preparation

## Common Security Questions

### Q1: "What do you do to secure your Android app?"

**Answer:**

"I implement defense-in-depth with multiple security layers:

**Code level**: R8 obfuscation with aggressive settings, no hardcoded secrets, production logs removed via ProGuard.

**Data storage**: Encrypted DataStore for tokens and sensitive preferences, Android Keystore for cryptographic keys, SQLCipher for database encryption.

**Network**: HTTPS-only via Network Security Config, certificate pinning for production APIs, proper SSL/TLS configuration.

**Authentication**: BiometricPrompt for sensitive operations, OAuth 2.0 with short-lived access tokens and refresh token rotation, secure token storage.

**Runtime**: Root detection with appropriate warnings, emulator detection for fraud prevention, FLAG_SECURE on sensitive screens, session timeout with auto-logout.

**Data minimization**: Only send necessary data in API requests, tokenize payment information, mask sensitive data in UI.

Most importantly, I understand that mobile security is about making attacks difficult and protecting user data, but ultimate validation must happen on the backend. Never trust the client."

### Q2: "How do you store authentication tokens?"

**Answer:**

```kotlin
// Use Encrypted DataStore
private val Context.secureDataStore by preferencesDataStore(
    name = "auth_tokens"
)

suspend fun saveToken(token: String) {
    val key = stringPreferencesKey("access_token")
    dataStore.edit { prefs ->
        prefs[key] = token
    }
}

// Keys stored in Android Keystore
// Data encrypted automatically
// Sync API with coroutines
```

"Never use plain SharedPreferences for tokens. Always use Encrypted DataStore or EncryptedSharedPreferences backed by Android Keystore."

### Q3: "How do you prevent reverse engineering?"

**Answer:**

"Multiple layers:

1. **R8/ProGuard**: Obfuscate code, remove debug symbols
2. **NDK**: Store sensitive constants in native code
3. **String encryption**: Encrypt API keys at compile-time
4. **Root detection**: Detect compromised devices
5. **Code integrity**: Play Integrity API

But I'm realistic - determined attackers can bypass these. The goal is to raise the bar high enough that it's not worth their effort. Real secrets never go in mobile apps."

### Q4: "What is certificate pinning and why use it?"

**Answer:**

"Certificate pinning prevents MITM attacks by validating the server's certificate against a known value. Even if an attacker compromises a CA or installs their own certificate, the app rejects connections that don't match the pinned certificate.

Implementation:
```xml
<domain-config>
    <domain>api.yourapp.com</domain>
    <pin-set>
        <pin digest="SHA-256">cert_hash==</pin>
        <pin digest="SHA-256">backup_hash==</pin>
    </pin-set>
</domain-config>
```

Critical for banking/financial apps. Always include a backup pin for certificate rotation."

### Q5: "Android Keystore vs Encrypted DataStore?"

**Answer:**

"Different purposes:

**Android Keystore**: 
- Stores cryptographic keys ONLY
- Hardware-backed when available
- Keys never leave secure environment
- Cannot be extracted even from rooted device
- Use for: Encryption keys, signing keys

**Encrypted DataStore**:
- Stores actual data (tokens, preferences)
- Uses keys from Android Keystore for encryption
- Replacement for SharedPreferences
- Use for: Auth tokens, sensitive user data

They work together: Keystore provides keys, DataStore stores encrypted data."

### Q6: "How do you detect rooted devices?"

**Answer:**

```kotlin
fun isRooted(): Boolean {
    return checkRootBinaries() ||    // /system/xbin/su
           checkSuperuserApk() ||     // Root management apps
           checkBuildTags() ||         // test-keys
           checkRootCloakingApps()     // Xposed, Magisk
}
```

"But detection is a cat-and-mouse game. Root hiding tools exist. Instead of blocking rooted users entirely, I:
1. Warn users about security risks
2. Limit sensitive features (payments)
3. Increase backend monitoring
4. Use Play Integrity API

Never rely solely on client-side checks."

### Q7: "How do you handle sensitive data in logs?"

**Answer:**

```kotlin
// Never log sensitive data
object SecureLog {
    fun d(tag: String, message: String) {
        if (BuildConfig.DEBUG) {
            Log.d(tag, message)
        }
    }
    
    // Remove via ProGuard in production:
    // -assumenosideeffects class android.util.Log {
    //     public static *** d(...);
    // }
}

// Sanitize errors
private fun sanitize(message: String): String {
    return message
        .replace(Regex("token[=:]\\s*\\S+"), "token=***")
        .replace(Regex("\\d{3}\\.\\d{3}\\.\\d{3}-\\d{2}"), "***")
}
```

"Debug logs suppressed in release builds via ProGuard. Error logs sanitized before sending to crash reporting. Never log passwords, tokens, CPF, credit cards."

---

## Best Practices Summary

### Defense in Depth

```
Application Layer
├── Code Obfuscation (R8/ProGuard)
├── String Encryption (StringCare)
└── Native Code (NDK)

Data Layer
├── Encrypted DataStore (tokens, prefs)
├── Android Keystore (encryption keys)
└── SQLCipher (database)

Network Layer
├── HTTPS Only
├── Certificate Pinning
└── Network Security Config

Authentication Layer
├── BiometricPrompt
├── OAuth 2.0
└── Token Management

Runtime Layer
├── Root Detection
├── Emulator Detection
└── Tamper Detection

UI Layer
├── FLAG_SECURE
├── Data Masking
└── Session Timeout
```

### Golden Rules

1. **Never trust the client** - Always validate on backend
2. **Never hardcode secrets** - Use Keystore, BuildConfig, or remote config
3. **Never log sensitive data** - Remove in production, sanitize errors
4. **Never use HTTP** - Always HTTPS with certificate pinning
5. **Never store plain text** - Encrypt everything sensitive
6. **Never skip obfuscation** - R8/ProGuard is mandatory
7. **Never over-collect** - Data minimization principle
8. **Never skip testing** - MobSF, penetration testing, code review

### Critical for Banking/Finance Apps

- [ ] Biometric authentication for sensitive operations
- [ ] Certificate pinning (both NetworkSecurityConfig and OkHttp)
- [ ] All sensitive data encrypted (DataStore + Keystore + SQLCipher)
- [ ] Payment tokenization (never send card details)
- [ ] Root detection with appropriate warnings
- [ ] Session timeout and auto-logout
- [ ] FLAG_SECURE on all screens showing sensitive data
- [ ] Comprehensive obfuscation (R8 + NDK)
- [ ] No PII in logs or analytics
- [ ] Regular security audits and penetration testing

---

## Resources

### Official Documentation

- [Android Security Best Practices](https://developer.android.com/topic/security/best-practices)
- [Android App Security](https://developer.android.com/privacy-and-security/security-tips)
- [Android Keystore System](https://developer.android.com/training/articles/keystore)
- [Network Security Config](https://developer.android.com/training/articles/security-config)

### Security Standards

- [OWASP Mobile Top 10](https://owasp.org/www-project-mobile-top-10/)
- [OWASP Mobile Security Testing Guide](https://owasp.org/www-project-mobile-security-testing-guide/)
- [NIST Mobile Security](https://www.nist.gov/itl/applied-cybersecurity/mobile-security)

### Tools

- [MobSF](https://github.com/MobSF/Mobile-Security-Framework-MobSF)
- [JADX](https://github.com/skylot/jadx)
- [Frida](https://frida.re/)
- [Burp Suite](https://portswigger.net/burp)
- [APKTool](https://ibotpeaches.github.io/Apktool/)

---

**Remember**: Security is not a feature you add at the end. It's a fundamental architectural concern that must be considered from day one. Every line of code is a potential attack surface.

Stay paranoid. Stay secure. 🔐
