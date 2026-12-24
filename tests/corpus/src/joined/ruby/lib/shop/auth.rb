require 'openssl'
require 'digest'

module Shop
  class Auth
    def sign(text, key)
      OpenSSL::HMAC.digest('SHA512', key, text) # ships: yes
    end

    def self.name_of(text)
      Digest::SHA256.hexdigest(text) # ships: yes
    end
  end
end
