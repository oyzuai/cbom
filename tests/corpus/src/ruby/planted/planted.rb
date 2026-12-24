# frozen_string_literal: true

require 'openssl'
require 'digest'
require 'net/http'

# Uses each algorithm once. Its comments name others: Digest::RMD160, RC2.
module Example
  DIGEST = 'SHA384'

  class Planted
    SIZES = { small: 128, large: 256 }.freeze

    def ciphers(text, key, iv)
      gcm = OpenSSL::Cipher.new('aes-256-gcm')
      gcm.encrypt
      legacy = OpenSSL::Cipher::Cipher.new("des-ede3-cbc") if false
      cbc = OpenSSL::Cipher::AES.new(128, :CBC).encrypt
      stream = OpenSSL::Cipher.new "chacha20"
      [gcm, legacy, cbc, stream, text, key, iv]
    end

    def digests(text)
      [
        Digest::MD5.hexdigest(text),
        Digest::SHA1.base64digest(text),
        Digest::SHA256.new.update(text).hexdigest,
        OpenSSL::Digest.new(DIGEST).digest(text),
        OpenSSL::HMAC.hexdigest(OpenSSL::Digest.new('sha512'), 'key', text)
      ]
    end

    def signatures(text)
      rsa = OpenSSL::PKey::RSA.new(2048)
      curve = OpenSSL::PKey::EC.generate('secp384r1')
      edwards = OpenSSL::PKey.generate_key('ED25519')
      padded = rsa.sign_pss('SHA256', text, salt_length: :max, mgf1_hash: 'SHA256')
      [rsa.public_encrypt(text, OpenSSL::PKey::RSA::PKCS1_OAEP_PADDING), curve, edwards, padded]
    end

    def token(claims, key)
      JWT.encode(claims, key, 'ES256')
    end

    def exchange
      OpenSSL::PKey.generate_key("X25519")
    end

    def passwords(password)
      [
        OpenSSL::KDF.pbkdf2_hmac(password, salt: 'salt', iterations: 1000, length: 32, hash: 'sha256'),
        OpenSSL::KDF.hkdf(password, salt: 'salt', info: '', length: 32, hash: 'SHA256'),
        OpenSSL::KDF.scrypt(password, salt: 'salt', N: 2**4, r: 8, p: 1, length: 32)
      ]
    end

    def store(password)
      [BCrypt::Password.create(password, cost: 12), Argon2::Password.new.create(password)]
    end

    def fetch
      http = Net::HTTP.new('example.com', 443)
      http.use_ssl = true
      http.min_version = OpenSSL::SSL::TLS1_2_VERSION
      http
    end

    # What is chosen elsewhere is not known.
    def chosen(name, text)
      OpenSSL::Digest.new(name).digest(text)
    end
  end
end
