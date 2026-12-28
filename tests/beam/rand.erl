-module(m).
-compile(export_all).
-compile(nowarn_export_all).
f(H)->crypto:strong_rand_bytes(H).
