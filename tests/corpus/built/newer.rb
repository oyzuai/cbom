require 'openssl'
OpenSSL::PKey.generate_key('SLH-DSA-SHA2-128s')
OpenSSL::PKey.generate_key('ML-KEM-1024')
