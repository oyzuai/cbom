require 'digest'

module Acme
  def self.sign(text)
    Digest::RMD160.hexdigest(text)
  end
end
