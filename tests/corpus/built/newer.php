<?php
FFI::cdef('void *EVP_SIGNATURE_fetch(void *, const char *, const char *);', 'libcrypto.so.3')->EVP_SIGNATURE_fetch(null, 'ML-DSA-87', null);
