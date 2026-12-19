# Keep kotlinx.serialization DTOs, enums, companions, and generated serializers
-keepattributes *Annotation*, InnerClasses
-dontnote kotlinx.serialization.AnnotationsKt

-keepclassmembers class com.pcon.app.model.** {
    *** Companion;
}
-keepclasseswithmembers class com.pcon.app.model.** {
    kotlinx.serialization.KSerializer serializer(...);
}
-keep,includedescriptorclasses class com.pcon.app.model.**$$serializer { *; }
-keep enum com.pcon.app.model.** { *; }

# Keep Android entrypoints (Activity, Quick Settings Tile, AppWidgetProvider)
-keep class com.pcon.app.MainActivity { *; }
-keep class com.pcon.app.tiles.PconWakeTileService { *; }
-keep class com.pcon.app.widget.PconTacticalWidget { *; }
-keep class com.pcon.app.widget.WidgetActionActivity { *; }

# Keep OkHttp / Conscrypt optional warnings quiet
-dontwarn okhttp3.**
-dontwarn okio.**
-dontwarn org.conscrypt.**
-dontwarn org.bouncycastle.**
-dontwarn org.openjsse.**
