-module(m).
-compile(export_all).
-compile(nowarn_export_all).
f()->crypto:generate_key(mlkem768,[]).
