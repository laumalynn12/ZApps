# Keep app entry points only; default rules cover the rest.
-keep class com.zapp.app.MainActivity { *; }

# The native dumper calls these by name through JNI.
-keep class com.zapp.app.il2cpp.** { *; }

# Optional desktop/AWT references inside binary resource and signing libs.
-dontwarn com.reandroid.**
-dontwarn com.android.apksig.**
-dontwarn javax.naming.**
-dontwarn java.lang.management.**

