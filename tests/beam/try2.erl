-module(m).
-compile(export_all).
-compile(nowarn_export_all).
f(X)->F=fun crypto:hash/2,try F(md5,X) catch _:_->ok end.
