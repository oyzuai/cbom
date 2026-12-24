-keep class ex.app.Vault
-dontwarn org.bouncycastle.**
# All that was planted stays, under other names.
-keep,allowobfuscation class ex.Planted { *; }
