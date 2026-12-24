# Names cryptography and uses none: Digest::MD5.hexdigest('a')
module Clean
  # A class of its own by the name of a library's.
  class Digest
    def self.hexdigest(text)
      text.reverse
    end
  end

  HELP = "Call Digest::MD5.hexdigest or OpenSSL::Cipher.new('aes-256-gcm')"

  def self.texts(name)
    plain = %q(OpenSSL::Digest.new('SHA256'))
    text = <<~TEXT
      Digest::SHA1.hexdigest('a') of #{name}
      Digest::SHA256.hexdigest('b')
    TEXT
    [HELP, plain, text, Digest.hexdigest(name), name =~ /Digest::MD5.hexdigest(1)/, name.length / 2]
  end
end
__END__
Digest::MD5.hexdigest('a')
