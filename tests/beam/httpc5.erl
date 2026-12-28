-module(m).
-compile(export_all).
-compile(nowarn_export_all).
f()->httpc:request("http://a").
