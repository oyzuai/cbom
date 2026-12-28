-module(m).
-compile(export_all).
-compile(nowarn_export_all).
f(K)->crypto:crypto_one_time(des_ede3_cbc,K,K,K,true).
