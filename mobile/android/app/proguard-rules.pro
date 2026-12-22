# OpenTiara Android Companion R8 / ProGuard keep rules

-keepattributes *Annotation*,Signature,InnerClasses,EnclosingMethod

# Keep ZXing QR camera scanner views and decoders
-keep class com.journeyapps.barcodescanner.** { *; }
-keep class com.google.zxing.** { *; }
-dontwarn com.google.zxing.**
-dontwarn com.journeyapps.barcodescanner.**

# Keep Android manifest components and crypto entrypoints
-keep class dev.opentiara.companion.MainActivity { *; }
-keep class dev.opentiara.companion.PocketInboxActivity { *; }
-keep class dev.opentiara.companion.QrScanActivity { *; }
-keep class dev.opentiara.companion.BlindSmsReceiver { *; }
-keep class dev.opentiara.companion.BlindNotificationListenerService { *; }
-keep class dev.opentiara.companion.DebugTestSmsReceiver { *; }
