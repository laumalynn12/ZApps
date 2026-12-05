# Keep app entry points only; default rules cover the rest.
-keep class com.zapp.app.MainActivity { *; }
-keep class * implements android.view.LayoutInflater$Factory2 { *; }
-keep class * implements android.view.LayoutInflater$Factory { *; }

# The native library calls these by name through JNI.
-keep class com.zapp.app.il2cpp.** { *; }
-keep class com.zapp.app.re.** { *; }

# apksig uses reflection on ASN.1/PKCS#7 annotated fields and constructors.
-keepattributes *Annotation*,Signature,InnerClasses,EnclosingMethod
-keep class com.android.apksig.** { *; }
-keep interface com.android.tools.smali.dexlib2.iface.** { *; }

# Optional desktop/AWT references inside binary resource and signing libs.
-dontwarn com.reandroid.**
-dontwarn com.android.apksig.**
-dontwarn javax.naming.**
-dontwarn java.lang.management.**
-dontwarn javax.annotation.**
-dontwarn org.checkerframework.**
-dontwarn com.google.errorprone.**
-dontwarn com.google.j2objc.**
-dontwarn sun.misc.Unsafe

